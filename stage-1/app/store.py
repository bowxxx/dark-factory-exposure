from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from bisect import insort
from typing import Any

from .models import (
    Advisory,
    ApiError,
    Deployment,
    Exposure,
    VerTuple,
    fix_offset,
    parse_criticality,
    parse_day,
    parse_id,
    parse_nonempty_str,
    parse_pkg,
    parse_ranges,
    parse_version_str,
    parse_windows,
    require_exact_dict,
    require_subset_dict,
    validation_error,
    version_in_any_range,
)
from .planner import compute_plan_upgrades

EXPORT_FORMAT = "exposure-stage1-export-v1"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {val}")


def parse_json_body(raw_bytes: bytes) -> Any:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_error("Request body must be valid UTF-8") from exc
    if not text:
        raise validation_error("Request body must not be empty")
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except ValueError as exc:
        raise validation_error(f"Malformed JSON body: {exc}") from exc


class ExposureStore:
    def __init__(self, data_dir: str) -> None:
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "exposure.db")
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            self.db_path, check_same_thread=False, isolation_level=None
        )
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=FULL;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()
        self._load_all()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS teams (
                team_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS active_tokens (
                token TEXT PRIMARY KEY,
                caller_id TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS used_tokens (
                token TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS deployments (
                deployment_id TEXT PRIMARY KEY,
                team_id TEXT NOT NULL,
                criticality INTEGER NOT NULL,
                windows_json TEXT NOT NULL,
                last_scan_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS deployment_packages (
                deployment_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                PRIMARY KEY (deployment_id, package)
            );
            CREATE TABLE IF NOT EXISTS releases (
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                day INTEGER NOT NULL,
                PRIMARY KEY (package, version)
            );
            CREATE TABLE IF NOT EXISTS advisories (
                advisory_id TEXT PRIMARY KEY,
                package TEXT NOT NULL,
                ranges_json TEXT NOT NULL,
                severity INTEGER NOT NULL,
                likelihood INTEGER NOT NULL,
                published_day INTEGER NOT NULL,
                exploited_day INTEGER
            );
            CREATE TABLE IF NOT EXISTS exposures (
                deployment_id TEXT NOT NULL,
                advisory_id TEXT NOT NULL,
                package TEXT NOT NULL,
                version TEXT NOT NULL,
                opened_day INTEGER NOT NULL,
                fix_by INTEGER NOT NULL,
                PRIMARY KEY (deployment_id, advisory_id)
            );
            CREATE TABLE IF NOT EXISTS plans (
                day INTEGER PRIMARY KEY,
                slots INTEGER NOT NULL,
                upgrades_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                caller_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                body_canonical TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_json TEXT NOT NULL,
                PRIMARY KEY (caller_id, idempotency_key)
            );
            """
        )

    def _load_all(self) -> None:
        cur = self.conn.cursor()

        row = cur.execute("SELECT v FROM meta WHERE k = 'highest_accepted_day'").fetchone()
        self.highest_accepted_day: int = int(row[0]) if row else 0

        self.teams: set[str] = {
            r[0] for r in cur.execute("SELECT team_id FROM teams").fetchall()
        }
        self.active_tokens: dict[str, str] = {}
        self.caller_to_token: dict[str, str] = {}
        for tok, cid in cur.execute("SELECT token, caller_id FROM active_tokens").fetchall():
            self.active_tokens[tok] = cid
            self.caller_to_token[cid] = tok

        self.used_tokens: set[str] = {
            r[0] for r in cur.execute("SELECT token FROM used_tokens").fetchall()
        }

        self.deployments: dict[str, Deployment] = {}
        for d_id, t_id, crit, win_json, last_scan in cur.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day FROM deployments"
        ).fetchall():
            self.deployments[d_id] = Deployment(
                deployment_id=d_id,
                team_id=t_id,
                criticality=crit,
                windows=json.loads(win_json),
                last_scan_day=last_scan,
                packages={},
            )

        for d_id, pkg, ver_str in cur.execute(
            "SELECT deployment_id, package, version FROM deployment_packages"
        ).fetchall():
            _, v_tup = parse_version_str(ver_str)
            self.deployments[d_id].packages[pkg] = (ver_str, v_tup)

        self.releases: dict[tuple[str, str], int] = {}
        self.releases_by_pkg: dict[str, list[tuple[VerTuple, str]]] = {}
        for pkg, ver_str, day in cur.execute(
            "SELECT package, version, day FROM releases"
        ).fetchall():
            _, v_tup = parse_version_str(ver_str)
            self.releases[(pkg, ver_str)] = day
            self.releases_by_pkg.setdefault(pkg, []).append((v_tup, ver_str))
        for lst in self.releases_by_pkg.values():
            lst.sort()

        self.advisories: dict[str, Advisory] = {}
        self.advisories_by_pkg: dict[str, list[Advisory]] = {}
        for a_id, pkg, r_json, sev, lik, pub_day, exp_day in cur.execute(
            "SELECT advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day FROM advisories"
        ).fetchall():
            raw_ranges = json.loads(r_json)
            _, tup_ranges = parse_ranges(raw_ranges)
            adv = Advisory(
                advisory_id=a_id,
                package=pkg,
                ranges_raw=raw_ranges,
                ranges_tup=tup_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pub_day,
                exploited_day=exp_day,
            )
            self.advisories[a_id] = adv
            self.advisories_by_pkg.setdefault(pkg, []).append(adv)

        self.exposures: dict[tuple[str, str], Exposure] = {}
        for d_id, a_id, pkg, ver_str, opened_day, fix_by in cur.execute(
            "SELECT deployment_id, advisory_id, package, version, opened_day, fix_by FROM exposures"
        ).fetchall():
            self.exposures[(d_id, a_id)] = Exposure(
                deployment_id=d_id,
                advisory_id=a_id,
                package=pkg,
                version=ver_str,
                opened_day=opened_day,
                fix_by=fix_by,
            )

        self.plans: dict[int, dict[str, Any]] = {}
        for day, slots, upg_json in cur.execute(
            "SELECT day, slots, upgrades_json FROM plans"
        ).fetchall():
            self.plans[day] = {
                "day": day,
                "slots": slots,
                "upgrades": json.loads(upg_json),
            }

        self.idempotency: dict[tuple[str, str], tuple[str, str, str, int, Any]] = {}
        for cid, key, method, path, body_can, status_code, resp_json in cur.execute(
            "SELECT caller_id, idempotency_key, method, path, body_canonical, status_code, response_json FROM idempotency"
        ).fetchall():
            self.idempotency[(cid, key)] = (
                method,
                path,
                body_can,
                status_code,
                json.loads(resp_json),
            )

    @staticmethod
    def _caller_role(caller_id: str) -> tuple[str, str | None]:
        if caller_id in ("feed", "scanner", "ops"):
            return caller_id, None
        if caller_id.startswith("team:"):
            return "team", caller_id[5:]
        raise RuntimeError(f"Invalid caller_id: {caller_id}")

    def _authenticate_locked(self, auth_header: str | None) -> tuple[str, str, str | None]:
        if not auth_header:
            raise ApiError(401, "unauthenticated", "Missing Authorization header")
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
            raise ApiError(401, "unauthenticated", "Invalid Authorization header")
        token = parts[1]
        caller_id = self.active_tokens.get(token)
        if caller_id is None:
            raise ApiError(401, "unauthenticated", "Unknown or expired token")
        role, team_id = self._caller_role(caller_id)
        return caller_id, role, team_id

    def _record_idempotency_db(
        self,
        caller_id: str,
        key: str,
        method: str,
        path: str,
        body_can: str,
        status_code: int,
        resp_dict: dict[str, Any],
    ) -> None:
        self.conn.execute(
            "INSERT INTO idempotency (caller_id, idempotency_key, method, path, body_canonical, status_code, response_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (caller_id, key, method, path, body_can, status_code, canonical_json(resp_dict)),
        )

    # ---------- Test endpoints ----------

    def reset(self, raw_bytes: bytes) -> None:
        body = parse_json_body(raw_bytes)
        require_exact_dict(
            body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
        )
        feed_tok = parse_nonempty_str(body["feed_token"], "feed_token")
        scanner_tok = parse_nonempty_str(body["scanner_token"], "scanner_token")
        ops_tok = parse_nonempty_str(body["ops_token"], "ops_token")

        if type(body["teams"]) is not list:
            raise validation_error("teams must be a list")
        if type(body["deployments"]) is not list:
            raise validation_error("deployments must be a list")

        seen_tokens: set[str] = {feed_tok, scanner_tok, ops_tok}
        if len(seen_tokens) != 3:
            raise validation_error("feed_token, scanner_token, and ops_token must be unique")

        new_teams: set[str] = set()
        new_active_tokens: dict[str, str] = {
            feed_tok: "feed",
            scanner_tok: "scanner",
            ops_tok: "ops",
        }
        new_caller_to_token: dict[str, str] = {
            "feed": feed_tok,
            "scanner": scanner_tok,
            "ops": ops_tok,
        }

        for idx, t in enumerate(body["teams"]):
            t_obj = require_exact_dict(t, {"team_id", "token"}, f"teams[{idx}]")
            t_id = parse_id(t_obj["team_id"], f"teams[{idx}].team_id")
            t_tok = parse_nonempty_str(t_obj["token"], f"teams[{idx}].token")
            if t_id in new_teams:
                raise validation_error(f"Duplicate team_id: {t_id}")
            if t_tok in seen_tokens:
                raise validation_error("All tokens must be unique")
            seen_tokens.add(t_tok)
            new_teams.add(t_id)
            cid = f"team:{t_id}"
            new_active_tokens[t_tok] = cid
            new_caller_to_token[cid] = t_tok

        new_deployments: dict[str, Deployment] = {}
        for idx, d in enumerate(body["deployments"]):
            d_obj = require_exact_dict(
                d, {"deployment_id", "team_id", "criticality", "windows"}, f"deployments[{idx}]"
            )
            d_id = parse_id(d_obj["deployment_id"], f"deployments[{idx}].deployment_id")
            t_id = parse_id(d_obj["team_id"], f"deployments[{idx}].team_id")
            if d_id in new_deployments:
                raise validation_error(f"Duplicate deployment_id: {d_id}")
            if t_id not in new_teams:
                raise validation_error(f"Unknown team_id in deployment {d_id}: {t_id}")
            crit = parse_criticality(d_obj["criticality"])
            wins = parse_windows(d_obj["windows"])
            new_deployments[d_id] = Deployment(
                deployment_id=d_id,
                team_id=t_id,
                criticality=crit,
                windows=wins,
                last_scan_day=None,
                packages={},
            )

        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta",
                    "teams",
                    "active_tokens",
                    "used_tokens",
                    "deployments",
                    "deployment_packages",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")

                self.conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('highest_accepted_day', '0')"
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(t_id,) for t_id in new_teams],
                )
                self.conn.executemany(
                    "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                    list(new_active_tokens.items()),
                )
                self.conn.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(tok,) for tok in seen_tokens],
                )
                self.conn.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, NULL)",
                    [
                        (d.deployment_id, d.team_id, d.criticality, canonical_json(d.windows))
                        for d in new_deployments.values()
                    ],
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            self.highest_accepted_day = 0
            self.teams = new_teams
            self.active_tokens = new_active_tokens
            self.caller_to_token = new_caller_to_token
            self.used_tokens = seen_tokens
            self.deployments = new_deployments
            self.releases = {}
            self.releases_by_pkg = {}
            self.advisories = {}
            self.advisories_by_pkg = {}
            self.exposures = {}
            self.plans = {}
            self.idempotency = {}

    def export_state(self) -> dict[str, Any]:
        with self._lock:
            data = {
                "highest_accepted_day": self.highest_accepted_day,
                "teams": sorted(self.teams),
                "active_tokens": dict(self.active_tokens),
                "used_tokens": sorted(self.used_tokens),
                "deployments": [
                    self.deployments[d_id].to_dict()
                    for d_id in sorted(self.deployments.keys())
                ],
                "releases": [
                    {"package": pkg, "version": ver_str, "day": day}
                    for (pkg, ver_str), day in sorted(self.releases.items())
                ],
                "advisories": [
                    self.advisories[a_id].to_dict()
                    for a_id in sorted(self.advisories.keys())
                ],
                "exposures": [
                    {
                        "deployment_id": exp.deployment_id,
                        "advisory_id": exp.advisory_id,
                        "package": exp.package,
                        "version": exp.version,
                        "opened_day": exp.opened_day,
                        "fix_by": exp.fix_by,
                    }
                    for (_, _), exp in sorted(self.exposures.items())
                ],
                "plans": [
                    self.plans[day] for day in sorted(self.plans.keys())
                ],
                "idempotency": [
                    {
                        "caller_id": cid,
                        "key": key,
                        "method": method,
                        "path": path,
                        "body_canonical": body_can,
                        "status_code": status_code,
                        "response": resp_dict,
                    }
                    for (cid, key), (method, path, body_can, status_code, resp_dict) in sorted(
                        self.idempotency.items()
                    )
                ],
            }
            checksum = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
            return {"format": EXPORT_FORMAT, "data": data, "checksum": checksum}

    def import_state(self, raw_bytes: bytes) -> None:
        doc = parse_json_body(raw_bytes)
        require_exact_dict(doc, {"format", "data", "checksum"}, "export")
        if doc["format"] != EXPORT_FORMAT or type(doc["checksum"]) is not str or type(doc["data"]) is not dict:
            raise validation_error("Invalid export document")

        data = doc["data"]
        expected_checksum = hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()
        if doc["checksum"] != expected_checksum:
            raise validation_error("Export document checksum mismatch")

        require_exact_dict(
            data,
            {
                "highest_accepted_day",
                "teams",
                "active_tokens",
                "used_tokens",
                "deployments",
                "releases",
                "advisories",
                "exposures",
                "plans",
                "idempotency",
            },
            "data",
        )

        highest_day = parse_day(data["highest_accepted_day"], "highest_accepted_day")

        if type(data["teams"]) is not list:
            raise validation_error("teams must be a list")
        new_teams: set[str] = set()
        for t in data["teams"]:
            t_id = parse_id(t, "team_id")
            if t_id in new_teams:
                raise validation_error("duplicate team_id")
            new_teams.add(t_id)

        if type(data["used_tokens"]) is not list:
            raise validation_error("used_tokens must be a list")
        new_used_tokens: set[str] = set()
        for tok in data["used_tokens"]:
            t_str = parse_nonempty_str(tok, "used_token")
            new_used_tokens.add(t_str)

        if type(data["active_tokens"]) is not dict:
            raise validation_error("active_tokens must be an object")
        new_active_tokens: dict[str, str] = {}
        new_caller_to_token: dict[str, str] = {}
        for tok, cid in data["active_tokens"].items():
            t_str = parse_nonempty_str(tok, "active_token")
            if type(cid) is not str:
                raise validation_error("caller_id must be a string")
            if cid in ("feed", "scanner", "ops"):
                pass
            elif cid.startswith("team:") and cid[5:] in new_teams:
                pass
            else:
                raise validation_error(f"Invalid caller_id: {cid}")
            if t_str not in new_used_tokens:
                raise validation_error("active token missing from used_tokens")
            if cid in new_caller_to_token:
                raise validation_error(f"duplicate active token for {cid}")
            new_active_tokens[t_str] = cid
            new_caller_to_token[cid] = t_str

        # Note: if service was reset before export, all callers have tokens; if never reset, active_tokens is empty.
        if new_active_tokens or new_teams:
            for req_cid in ("feed", "scanner", "ops"):
                if req_cid not in new_caller_to_token:
                    raise validation_error(f"missing active token for {req_cid}")
            for t_id in new_teams:
                if f"team:{t_id}" not in new_caller_to_token:
                    raise validation_error(f"missing active token for team:{t_id}")

        if type(data["releases"]) is not list:
            raise validation_error("releases must be a list")
        new_releases: dict[tuple[str, str], int] = {}
        new_releases_by_pkg: dict[str, list[tuple[VerTuple, str]]] = {}
        for idx, r in enumerate(data["releases"]):
            r_obj = require_exact_dict(r, {"package", "version", "day"}, f"releases[{idx}]")
            pkg = parse_pkg(r_obj["package"])
            ver_str, ver_tup = parse_version_str(r_obj["version"])
            r_day = parse_day(r_obj["day"])
            if (pkg, ver_str) in new_releases:
                raise validation_error("duplicate release")
            new_releases[(pkg, ver_str)] = r_day
            new_releases_by_pkg.setdefault(pkg, []).append((ver_tup, ver_str))
        for lst in new_releases_by_pkg.values():
            lst.sort()

        if type(data["deployments"]) is not list:
            raise validation_error("deployments must be a list")
        new_deployments: dict[str, Deployment] = {}
        for idx, d in enumerate(data["deployments"]):
            d_obj = require_exact_dict(
                d,
                {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
                f"deployments[{idx}]",
            )
            d_id = parse_id(d_obj["deployment_id"], "deployment_id")
            t_id = parse_id(d_obj["team_id"], "team_id")
            if d_id in new_deployments or t_id not in new_teams:
                raise validation_error("invalid deployment reference")
            crit = parse_criticality(d_obj["criticality"])
            wins = parse_windows(d_obj["windows"])
            last_scan = d_obj["last_scan_day"]
            if last_scan is not None:
                last_scan = parse_day(last_scan, "last_scan_day")
            if type(d_obj["packages"]) is not list:
                raise validation_error("packages must be a list")
            pkgs_map: dict[str, tuple[str, VerTuple]] = {}
            for p_item in d_obj["packages"]:
                p_obj = require_exact_dict(p_item, {"package", "version"}, "package")
                pkg = parse_pkg(p_obj["package"])
                ver_str, ver_tup = parse_version_str(p_obj["version"])
                if pkg in pkgs_map or (pkg, ver_str) not in new_releases:
                    raise validation_error("invalid deployment package")
                pkgs_map[pkg] = (ver_str, ver_tup)
            new_deployments[d_id] = Deployment(
                deployment_id=d_id,
                team_id=t_id,
                criticality=crit,
                windows=wins,
                last_scan_day=last_scan,
                packages=pkgs_map,
            )

        if type(data["advisories"]) is not list:
            raise validation_error("advisories must be a list")
        new_advisories: dict[str, Advisory] = {}
        new_advisories_by_pkg: dict[str, list[Advisory]] = {}
        for idx, a in enumerate(data["advisories"]):
            a_obj = require_exact_dict(
                a,
                {
                    "advisory_id",
                    "package",
                    "ranges",
                    "severity",
                    "likelihood",
                    "published_day",
                    "exploited_day",
                },
                f"advisories[{idx}]",
            )
            a_id = parse_id(a_obj["advisory_id"], "advisory_id")
            if a_id in new_advisories:
                raise validation_error("duplicate advisory_id")
            pkg = parse_pkg(a_obj["package"])
            raw_ranges, tup_ranges = parse_ranges(a_obj["ranges"])
            sev = a_obj["severity"]
            lik = a_obj["likelihood"]
            if type(sev) is not int or not (0 <= sev <= 100):
                raise validation_error("invalid severity")
            if type(lik) is not int or not (0 <= lik <= 1000):
                raise validation_error("invalid likelihood")
            pub_day = parse_day(a_obj["published_day"], "published_day")
            exp_day = a_obj["exploited_day"]
            if exp_day is not None:
                exp_day = parse_day(exp_day, "exploited_day")
            adv = Advisory(
                advisory_id=a_id,
                package=pkg,
                ranges_raw=raw_ranges,
                ranges_tup=tup_ranges,
                severity=sev,
                likelihood=lik,
                published_day=pub_day,
                exploited_day=exp_day,
            )
            new_advisories[a_id] = adv
            new_advisories_by_pkg.setdefault(pkg, []).append(adv)

        if type(data["exposures"]) is not list:
            raise validation_error("exposures must be a list")
        new_exposures: dict[tuple[str, str], Exposure] = {}
        for idx, e in enumerate(data["exposures"]):
            e_obj = require_exact_dict(
                e,
                {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
                f"exposures[{idx}]",
            )
            d_id = parse_id(e_obj["deployment_id"], "deployment_id")
            a_id = parse_id(e_obj["advisory_id"], "advisory_id")
            pkg = parse_pkg(e_obj["package"])
            ver_str, _ = parse_version_str(e_obj["version"])
            opened_day = parse_day(e_obj["opened_day"], "opened_day")
            fix_by = parse_day(e_obj["fix_by"], "fix_by")
            if d_id not in new_deployments or a_id not in new_advisories or (d_id, a_id) in new_exposures:
                raise validation_error("invalid exposure reference")
            new_exposures[(d_id, a_id)] = Exposure(
                deployment_id=d_id,
                advisory_id=a_id,
                package=pkg,
                version=ver_str,
                opened_day=opened_day,
                fix_by=fix_by,
            )

        if type(data["plans"]) is not list:
            raise validation_error("plans must be a list")
        new_plans: dict[int, dict[str, Any]] = {}
        for idx, p in enumerate(data["plans"]):
            p_obj = require_exact_dict(p, {"day", "slots", "upgrades"}, f"plans[{idx}]")
            p_day = parse_day(p_obj["day"], "day")
            slots = p_obj["slots"]
            if type(slots) is not int or not (0 <= slots <= 1000) or p_day in new_plans:
                raise validation_error("invalid plan")
            if type(p_obj["upgrades"]) is not list:
                raise validation_error("invalid plan upgrades")
            upgs: list[dict[str, str]] = []
            for u in p_obj["upgrades"]:
                u_obj = require_exact_dict(u, {"deployment_id", "package", "version"}, "upgrade")
                ud = parse_id(u_obj["deployment_id"], "deployment_id")
                up = parse_pkg(u_obj["package"])
                uv, _ = parse_version_str(u_obj["version"])
                upgs.append({"deployment_id": ud, "package": up, "version": uv})
            new_plans[p_day] = {"day": p_day, "slots": slots, "upgrades": upgs}

        if type(data["idempotency"]) is not list:
            raise validation_error("idempotency must be a list")
        new_idem: dict[tuple[str, str], tuple[str, str, str, int, Any]] = {}
        for idx, item in enumerate(data["idempotency"]):
            i_obj = require_exact_dict(
                item,
                {"caller_id", "key", "method", "path", "body_canonical", "status_code", "response"},
                f"idempotency[{idx}]",
            )
            cid = parse_nonempty_str(i_obj["caller_id"], "caller_id")
            key = parse_nonempty_str(i_obj["key"], "key")
            method = parse_nonempty_str(i_obj["method"], "method")
            path = parse_nonempty_str(i_obj["path"], "path")
            body_can = i_obj["body_canonical"]
            status_code = i_obj["status_code"]
            resp = i_obj["response"]
            if type(body_can) is not str or type(status_code) is not int or type(resp) is not dict:
                raise validation_error("invalid idempotency record")
            new_idem[(cid, key)] = (method, path, body_can, status_code, resp)

        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for tbl in (
                    "meta",
                    "teams",
                    "active_tokens",
                    "used_tokens",
                    "deployments",
                    "deployment_packages",
                    "releases",
                    "advisories",
                    "exposures",
                    "plans",
                    "idempotency",
                ):
                    self.conn.execute(f"DELETE FROM {tbl}")

                self.conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('highest_accepted_day', ?)",
                    (str(highest_day),),
                )
                self.conn.executemany(
                    "INSERT INTO teams (team_id) VALUES (?)",
                    [(t_id,) for t_id in new_teams],
                )
                self.conn.executemany(
                    "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                    list(new_active_tokens.items()),
                )
                self.conn.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(tok,) for tok in new_used_tokens],
                )
                self.conn.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) VALUES (?, ?, ?, ?, ?)",
                    [
                        (d.deployment_id, d.team_id, d.criticality, canonical_json(d.windows), d.last_scan_day)
                        for d in new_deployments.values()
                    ],
                )
                dep_pkg_rows = []
                for d in new_deployments.values():
                    for pkg, (v_str, _) in d.packages.items():
                        dep_pkg_rows.append((d.deployment_id, pkg, v_str))
                self.conn.executemany(
                    "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                    dep_pkg_rows,
                )
                self.conn.executemany(
                    "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                    [(pkg, v_str, r_day) for (pkg, v_str), r_day in new_releases.items()],
                )
                self.conn.executemany(
                    "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            a.advisory_id,
                            a.package,
                            canonical_json(a.ranges_raw),
                            a.severity,
                            a.likelihood,
                            a.published_day,
                            a.exploited_day,
                        )
                        for a in new_advisories.values()
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            e.deployment_id,
                            e.advisory_id,
                            e.package,
                            e.version,
                            e.opened_day,
                            e.fix_by,
                        )
                        for e in new_exposures.values()
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [
                        (p["day"], p["slots"], canonical_json(p["upgrades"]))
                        for p in new_plans.values()
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO idempotency (caller_id, idempotency_key, method, path, body_canonical, status_code, response_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (cid, key, m, p, bc, sc, canonical_json(resp))
                        for (cid, key), (m, p, bc, sc, resp) in new_idem.items()
                    ],
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            self.highest_accepted_day = highest_day
            self.teams = new_teams
            self.active_tokens = new_active_tokens
            self.caller_to_token = new_caller_to_token
            self.used_tokens = new_used_tokens
            self.deployments = new_deployments
            self.releases = new_releases
            self.releases_by_pkg = new_releases_by_pkg
            self.advisories = new_advisories
            self.advisories_by_pkg = new_advisories_by_pkg
            self.exposures = new_exposures
            self.plans = new_plans
            self.idempotency = new_idem

    # ---------- Read endpoints ----------

    def get_advisory(self, auth_header: str | None, advisory_id: str) -> dict[str, Any]:
        with self._lock:
            _, role, _ = self._authenticate_locked(auth_header)
            if role != "ops":
                raise ApiError(403, "forbidden", "Caller not allowed to read advisories")
            adv = self.advisories.get(advisory_id)
            if adv is None:
                raise ApiError(404, "not_found", f"Unknown advisory: {advisory_id}")
            return {"advisory": adv.to_dict()}

    def get_deployment(self, auth_header: str | None, deployment_id: str) -> dict[str, Any]:
        with self._lock:
            _, role, team_id = self._authenticate_locked(auth_header)
            if role not in ("ops", "team"):
                raise ApiError(403, "forbidden", "Caller not allowed to read deployments")
            dep = self.deployments.get(deployment_id)
            if dep is None or (role == "team" and dep.team_id != team_id):
                raise ApiError(404, "not_found", f"Unknown deployment: {deployment_id}")
            return {"deployment": dep.to_dict()}

    def get_exposures(
        self,
        auth_header: str | None,
        deployment_id_filter: str | None,
        limit: int,
        after_pair: tuple[str, str] | None,
        validate_query_fn: Any,
    ) -> dict[str, Any]:
        with self._lock:
            _, role, team_id = self._authenticate_locked(auth_header)
            if role not in ("ops", "team"):
                raise ApiError(403, "forbidden", "Caller not allowed to read exposures")

            # Check deployment_id filter existence/ownership before limit/after validation
            if deployment_id_filter is not None:
                dep = self.deployments.get(deployment_id_filter)
                if dep is None or (role == "team" and dep.team_id != team_id):
                    raise ApiError(404, "not_found", f"Unknown deployment: {deployment_id_filter}")

            # Validate limit and after (step 4)
            validate_query_fn()

            matching: list[tuple[str, str, Exposure]] = []
            for (d_id, a_id), exp in self.exposures.items():
                if deployment_id_filter is not None and d_id != deployment_id_filter:
                    continue
                if role == "team" and self.deployments[d_id].team_id != team_id:
                    continue
                if after_pair is not None and (d_id, a_id) <= after_pair:
                    continue
                matching.append((d_id, a_id, exp))

            matching.sort(key=lambda item: (item[0], item[1]))
            has_more = len(matching) > limit
            page = matching[:limit]
            h_day = self.highest_accepted_day
            return {
                "exposures": [
                    exp.to_dict(h_day, self.advisories[a_id])
                    for _, a_id, exp in page
                ],
                "has_more": has_more,
            }

    def get_summary(self, auth_header: str | None) -> dict[str, Any]:
        with self._lock:
            _, role, _ = self._authenticate_locked(auth_header)
            if role != "ops":
                raise ApiError(403, "forbidden", "Caller not allowed to read summary")
            h_day = self.highest_accepted_day
            open_cnt = len(self.exposures)
            overdue_cnt = 0
            exploited_cnt = 0
            risk_sum = 0
            for (d_id, a_id), exp in self.exposures.items():
                dep = self.deployments[d_id]
                adv = self.advisories[a_id]
                is_overdue = h_day > exp.fix_by
                is_exploited_flag = adv.exploited_day is not None
                is_exploited_weight = is_exploited_flag and adv.exploited_day <= h_day
                if is_overdue:
                    overdue_cnt += 1
                if is_exploited_flag:
                    exploited_cnt += 1
                risk_sum += (
                    dep.criticality
                    * adv.severity
                    * (10 if is_exploited_weight else 1)
                    * (5 if is_overdue else 1)
                )
            return {
                "day": h_day,
                "open_exposures": open_cnt,
                "overdue": overdue_cnt,
                "exploited_open": exploited_cnt,
                "risk": risk_sum,
            }

    # ---------- Idempotent mutating helper ----------

    def _run_idempotent_post(
        self,
        auth_header: str | None,
        allowed_roles: tuple[str, ...],
        method: str,
        path: str,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
        path_check_fn: Any,
        parse_and_validate_fn: Any,
        execute_fn: Any,
    ) -> tuple[int, dict[str, Any]]:
        with self._lock:
            # 1. Token
            caller_id, role, team_id = self._authenticate_locked(auth_header)
            # 2. Caller role
            if role not in allowed_roles:
                raise ApiError(403, "forbidden", "Caller not allowed for this endpoint")
            # 3. Path IDs
            path_check_fn(role, team_id)
            # 4. Body and Idempotency-Key
            if not idempotency_key_valid or idempotency_key is None:
                raise validation_error("Idempotency-Key header must be 1 to 200 characters")
            body = parse_json_body(raw_bytes)
            parsed = parse_and_validate_fn(body)
            body_can = canonical_json(body)

            # 5. Repeated key
            existing = self.idempotency.get((caller_id, idempotency_key))
            if existing is not None:
                ex_method, ex_path, ex_body_can, ex_status, ex_resp = existing
                if ex_method != method or ex_path != path or ex_body_can != body_can:
                    raise ApiError(
                        409,
                        "idempotency_key_reuse",
                        "Idempotency-Key reused with different request path or body",
                    )
                return ex_status, ex_resp

            # 6. stale_time
            req_day: int = parsed["day"]
            if req_day < self.highest_accepted_day:
                err = ApiError(
                    409,
                    "stale_time",
                    f"day {req_day} is below highest accepted day {self.highest_accepted_day}",
                )
                resp_dict = err.to_dict()
                self.conn.execute("BEGIN IMMEDIATE")
                try:
                    self._record_idempotency_db(
                        caller_id, idempotency_key, method, path, body_can, 409, resp_dict
                    )
                    self.conn.execute("COMMIT")
                except Exception:
                    self.conn.execute("ROLLBACK")
                    raise
                self.idempotency[(caller_id, idempotency_key)] = (
                    method,
                    path,
                    body_can,
                    409,
                    resp_dict,
                )
                return 409, resp_dict

            # 7. State preconditions and execution
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                status_code, resp_dict, apply_mem_fn = execute_fn(parsed)
                if status_code in (200, 201) and req_day > self.highest_accepted_day:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO meta (k, v) VALUES ('highest_accepted_day', ?)",
                        (str(req_day),),
                    )
                self._record_idempotency_db(
                    caller_id, idempotency_key, method, path, body_can, status_code, resp_dict
                )
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

            if status_code in (200, 201) and req_day > self.highest_accepted_day:
                self.highest_accepted_day = req_day
            if apply_mem_fn is not None:
                apply_mem_fn()
            self.idempotency[(caller_id, idempotency_key)] = (
                method,
                path,
                body_can,
                status_code,
                resp_dict,
            )
            return status_code, resp_dict

    # ---------- Mutating endpoints ----------

    def post_tokens(
        self,
        auth_header: str | None,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            return None

        def parse_validate(body: Any) -> dict[str, Any]:
            if type(body) is not dict:
                raise validation_error("body must be a JSON object")
            keys = set(body.keys())
            if keys == {"role", "token", "day"}:
                role_val = body["role"]
                if role_val not in ("feed", "scanner"):
                    raise validation_error("role must be 'feed' or 'scanner'")
                target_cid = role_val
                resp_inner = {"role": role_val}
            elif keys == {"team_id", "token", "day"}:
                t_id = parse_id(body["team_id"], "team_id")
                target_cid = f"team:{t_id}"
                resp_inner = {"team_id": t_id}
            else:
                raise validation_error(
                    "body must contain token, day, and exactly one of role or team_id"
                )
            tok = parse_nonempty_str(body["token"], "token")
            day = parse_day(body["day"], "day")
            resp_inner["day"] = day
            return {
                "day": day,
                "token": tok,
                "target_cid": target_cid,
                "resp_inner": resp_inner,
            }

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            target_cid = parsed["target_cid"]
            new_tok = parsed["token"]
            if target_cid.startswith("team:") and target_cid[5:] not in self.teams:
                err = ApiError(404, "not_found", f"Unknown team: {target_cid[5:]}")
                return 404, err.to_dict(), None
            if new_tok in self.used_tokens:
                err = ApiError(409, "token_taken", "Token is currently or was previously held")
                return 409, err.to_dict(), None

            old_tok = self.caller_to_token.get(target_cid)
            if old_tok is not None:
                self.conn.execute("DELETE FROM active_tokens WHERE token = ?", (old_tok,))
            self.conn.execute(
                "INSERT INTO active_tokens (token, caller_id) VALUES (?, ?)",
                (new_tok, target_cid),
            )
            self.conn.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_tok,))

            def apply_mem() -> None:
                if old_tok is not None:
                    self.active_tokens.pop(old_tok, None)
                self.active_tokens[new_tok] = target_cid
                self.caller_to_token[target_cid] = new_tok
                self.used_tokens.add(new_tok)

            return 200, {"token": parsed["resp_inner"]}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("ops",),
            "POST",
            "/tokens",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_releases(
        self,
        auth_header: str | None,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            return None

        def parse_validate(body: Any) -> dict[str, Any]:
            require_exact_dict(body, {"package", "version", "day"})
            pkg = parse_pkg(body["package"])
            ver_str, ver_tup = parse_version_str(body["version"])
            day = parse_day(body["day"])
            return {"package": pkg, "version": ver_str, "ver_tup": ver_tup, "day": day}

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            pkg = parsed["package"]
            ver_str = parsed["version"]
            ver_tup = parsed["ver_tup"]
            day = parsed["day"]
            if (pkg, ver_str) in self.releases:
                err = ApiError(
                    409, "already_released", f"Release {pkg} {ver_str} already exists"
                )
                return 409, err.to_dict(), None

            self.conn.execute(
                "INSERT INTO releases (package, version, day) VALUES (?, ?, ?)",
                (pkg, ver_str, day),
            )

            def apply_mem() -> None:
                self.releases[(pkg, ver_str)] = day
                lst = self.releases_by_pkg.setdefault(pkg, [])
                insort(lst, (ver_tup, ver_str))

            return (
                201,
                {"release": {"package": pkg, "version": ver_str, "day": day}},
                apply_mem,
            )

        return self._run_idempotent_post(
            auth_header,
            ("feed",),
            "POST",
            "/releases",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_advisories(
        self,
        auth_header: str | None,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            return None

        def parse_validate(body: Any) -> dict[str, Any]:
            require_exact_dict(
                body,
                {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            )
            a_id = parse_id(body["advisory_id"], "advisory_id")
            pkg = parse_pkg(body["package"])
            raw_ranges, tup_ranges = parse_ranges(body["ranges"])
            sev = body["severity"]
            lik = body["likelihood"]
            if type(sev) is not int or not (0 <= sev <= 100):
                raise validation_error("severity must be an integer from 0 to 100")
            if type(lik) is not int or not (0 <= lik <= 1000):
                raise validation_error("likelihood must be an integer from 0 to 1000")
            day = parse_day(body["day"])
            return {
                "advisory_id": a_id,
                "package": pkg,
                "ranges_raw": raw_ranges,
                "ranges_tup": tup_ranges,
                "severity": sev,
                "likelihood": lik,
                "day": day,
            }

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            a_id = parsed["advisory_id"]
            if a_id in self.advisories:
                err = ApiError(409, "already_exists", f"Advisory {a_id} already exists")
                return 409, err.to_dict(), None

            adv = Advisory(
                advisory_id=a_id,
                package=parsed["package"],
                ranges_raw=parsed["ranges_raw"],
                ranges_tup=parsed["ranges_tup"],
                severity=parsed["severity"],
                likelihood=parsed["likelihood"],
                published_day=parsed["day"],
                exploited_day=None,
            )

            self.conn.execute(
                "INSERT INTO advisories (advisory_id, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (
                    adv.advisory_id,
                    adv.package,
                    canonical_json(adv.ranges_raw),
                    adv.severity,
                    adv.likelihood,
                    adv.published_day,
                ),
            )

            new_exposures: list[Exposure] = []
            offset = fix_offset(adv.severity)
            for d_id, dep in self.deployments.items():
                pkg_entry = dep.packages.get(adv.package)
                if pkg_entry is None:
                    continue
                ver_str, ver_tup = pkg_entry
                if version_in_any_range(ver_tup, adv.ranges_tup):
                    new_exposures.append(
                        Exposure(
                            deployment_id=d_id,
                            advisory_id=adv.advisory_id,
                            package=adv.package,
                            version=ver_str,
                            opened_day=adv.published_day,
                            fix_by=adv.published_day + offset,
                        )
                    )

            if new_exposures:
                self.conn.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (e.deployment_id, e.advisory_id, e.package, e.version, e.opened_day, e.fix_by)
                        for e in new_exposures
                    ],
                )

            def apply_mem() -> None:
                self.advisories[adv.advisory_id] = adv
                self.advisories_by_pkg.setdefault(adv.package, []).append(adv)
                for e in new_exposures:
                    self.exposures[(e.deployment_id, e.advisory_id)] = e

            return 201, {"advisory": adv.to_dict()}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("feed",),
            "POST",
            "/advisories",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_advisory_exploited(
        self,
        auth_header: str | None,
        advisory_id: str,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            if advisory_id not in self.advisories:
                raise ApiError(404, "not_found", f"Unknown advisory: {advisory_id}")

        def parse_validate(body: Any) -> dict[str, Any]:
            require_exact_dict(body, {"day"})
            return {"day": parse_day(body["day"])}

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            adv = self.advisories[advisory_id]
            if adv.exploited_day is not None:
                err = ApiError(
                    409, "already_exploited", f"Advisory {advisory_id} already exploited"
                )
                return 409, err.to_dict(), None

            day = parsed["day"]
            self.conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (day, advisory_id),
            )
            resp_adv = adv.to_dict()
            resp_adv["exploited_day"] = day

            def apply_mem() -> None:
                adv.exploited_day = day

            return 200, {"advisory": resp_adv}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("feed",),
            "POST",
            f"/advisories/{advisory_id}/exploited",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_deployment_scans(
        self,
        auth_header: str | None,
        deployment_id: str,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            if deployment_id not in self.deployments:
                raise ApiError(404, "not_found", f"Unknown deployment: {deployment_id}")

        def parse_validate(body: Any) -> dict[str, Any]:
            require_exact_dict(body, {"day", "packages"})
            day = parse_day(body["day"])
            pkgs_raw = body["packages"]
            if type(pkgs_raw) is not list:
                raise validation_error("packages must be a list")
            new_pkgs: dict[str, tuple[str, VerTuple]] = {}
            for idx, item in enumerate(pkgs_raw):
                obj = require_exact_dict(item, {"package", "version"}, f"packages[{idx}]")
                pkg = parse_pkg(obj["package"], f"packages[{idx}].package")
                ver_str, ver_tup = parse_version_str(obj["version"], f"packages[{idx}].version")
                if pkg in new_pkgs:
                    raise validation_error(f"Duplicate package in scan: {pkg}")
                new_pkgs[pkg] = (ver_str, ver_tup)
            return {"day": day, "packages": new_pkgs}

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            day: int = parsed["day"]
            new_pkgs: dict[str, tuple[str, VerTuple]] = parsed["packages"]

            for pkg, (ver_str, _) in new_pkgs.items():
                if (pkg, ver_str) not in self.releases:
                    err = ApiError(
                        409, "unknown_release", f"Unknown release: {pkg} {ver_str}"
                    )
                    return 409, err.to_dict(), None

            dep = self.deployments[deployment_id]

            # Compute exposure delta
            to_delete: list[str] = []
            to_upsert: list[Exposure] = []

            # Existing open exposures for this deployment
            existing_adv_ids = [
                a_id for (d_id, a_id) in self.exposures.keys() if d_id == deployment_id
            ]
            for a_id in existing_adv_ids:
                adv = self.advisories[a_id]
                pkg_entry = new_pkgs.get(adv.package)
                if pkg_entry is not None and version_in_any_range(pkg_entry[1], adv.ranges_tup):
                    # Remains open with original opened_day and fix_by; version updates to current
                    old_exp = self.exposures[(deployment_id, a_id)]
                    if old_exp.version != pkg_entry[0]:
                        to_upsert.append(
                            Exposure(
                                deployment_id=deployment_id,
                                advisory_id=a_id,
                                package=adv.package,
                                version=pkg_entry[0],
                                opened_day=old_exp.opened_day,
                                fix_by=old_exp.fix_by,
                            )
                        )
                else:
                    to_delete.append(a_id)

            # Newly exposed advisories for packages in new_pkgs
            existing_set = set(existing_adv_ids)
            for pkg, (ver_str, ver_tup) in new_pkgs.items():
                for adv in self.advisories_by_pkg.get(pkg, ()):
                    if adv.advisory_id in existing_set:
                        continue
                    if version_in_any_range(ver_tup, adv.ranges_tup):
                        to_upsert.append(
                            Exposure(
                                deployment_id=deployment_id,
                                advisory_id=adv.advisory_id,
                                package=pkg,
                                version=ver_str,
                                opened_day=day,
                                fix_by=day + fix_offset(adv.severity),
                            )
                        )

            self.conn.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (day, deployment_id),
            )
            self.conn.execute(
                "DELETE FROM deployment_packages WHERE deployment_id = ?",
                (deployment_id,),
            )
            if new_pkgs:
                self.conn.executemany(
                    "INSERT INTO deployment_packages (deployment_id, package, version) VALUES (?, ?, ?)",
                    [(deployment_id, pkg, v_str) for pkg, (v_str, _) in new_pkgs.items()],
                )
            if to_delete:
                self.conn.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(deployment_id, a_id) for a_id in to_delete],
                )
            if to_upsert:
                self.conn.executemany(
                    "INSERT OR REPLACE INTO exposures (deployment_id, advisory_id, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (e.deployment_id, e.advisory_id, e.package, e.version, e.opened_day, e.fix_by)
                        for e in to_upsert
                    ],
                )

            resp_dep = Deployment(
                deployment_id=dep.deployment_id,
                team_id=dep.team_id,
                criticality=dep.criticality,
                windows=list(dep.windows),
                last_scan_day=day,
                packages=new_pkgs,
            ).to_dict()

            def apply_mem() -> None:
                dep.packages = new_pkgs
                dep.last_scan_day = day
                for a_id in to_delete:
                    self.exposures.pop((deployment_id, a_id), None)
                for e in to_upsert:
                    self.exposures[(deployment_id, e.advisory_id)] = e

            return 200, {"deployment": resp_dep}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("scanner",),
            "POST",
            f"/deployments/{deployment_id}/scans",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_deployment_changes(
        self,
        auth_header: str | None,
        deployment_id: str,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            if deployment_id not in self.deployments:
                raise ApiError(404, "not_found", f"Unknown deployment: {deployment_id}")

        def parse_validate(body: Any) -> dict[str, Any]:
            require_subset_dict(body, {"day", "criticality", "windows"}, {"day"})
            if "criticality" not in body and "windows" not in body:
                raise validation_error("change must include criticality and/or windows")
            day = parse_day(body["day"])
            crit = parse_criticality(body["criticality"]) if "criticality" in body else None
            wins = parse_windows(body["windows"]) if "windows" in body else None
            return {"day": day, "criticality": crit, "windows": wins}

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            dep = self.deployments[deployment_id]
            new_crit = parsed["criticality"] if parsed["criticality"] is not None else dep.criticality
            new_wins = parsed["windows"] if parsed["windows"] is not None else list(dep.windows)

            self.conn.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (new_crit, canonical_json(new_wins), deployment_id),
            )

            resp_dep = Deployment(
                deployment_id=dep.deployment_id,
                team_id=dep.team_id,
                criticality=new_crit,
                windows=new_wins,
                last_scan_day=dep.last_scan_day,
                packages=dep.packages,
            ).to_dict()

            def apply_mem() -> None:
                dep.criticality = new_crit
                dep.windows = new_wins

            return 200, {"deployment": resp_dep}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("ops",),
            "POST",
            f"/deployments/{deployment_id}/changes",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )

    def post_plans(
        self,
        auth_header: str | None,
        idempotency_key: str | None,
        idempotency_key_valid: bool,
        raw_bytes: bytes,
    ) -> tuple[int, dict[str, Any]]:
        def path_check(_role: str, _team_id: str | None) -> None:
            return None

        def parse_validate(body: Any) -> dict[str, Any]:
            require_exact_dict(body, {"day", "slots"})
            day = parse_day(body["day"])
            slots = body["slots"]
            if type(slots) is not int or not (0 <= slots <= 1000):
                raise validation_error("slots must be an integer from 0 to 1000")
            return {"day": day, "slots": slots}

        def execute(parsed: dict[str, Any]) -> tuple[int, dict[str, Any], Any]:
            day: int = parsed["day"]
            slots: int = parsed["slots"]
            if day in self.plans:
                err = ApiError(409, "already_planned", f"Plan already exists for day {day}")
                return 409, err.to_dict(), None

            upgrades = compute_plan_upgrades(
                plan_day=day,
                slots=slots,
                deployments=self.deployments,
                advisories_by_pkg=self.advisories_by_pkg,
                releases_by_pkg=self.releases_by_pkg,
                open_exposures=self.exposures.values(),
            )
            plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}

            self.conn.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (day, slots, canonical_json(upgrades)),
            )

            def apply_mem() -> None:
                self.plans[day] = plan_obj

            return 201, {"plan": plan_obj}, apply_mem

        return self._run_idempotent_post(
            auth_header,
            ("ops",),
            "POST",
            "/plans",
            idempotency_key,
            idempotency_key_valid,
            raw_bytes,
            path_check,
            parse_validate,
            execute,
        )
