from __future__ import annotations

import concurrent.futures
import copy
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from typing import Any


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ServiceProcess:
    def __init__(self, stage_dir: str, data_dir: str, port: int | None = None) -> None:
        self.stage_dir = stage_dir
        self.data_dir = data_dir
        self.port = port or _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        env = os.environ.copy()
        env["PORT"] = str(self.port)
        env["DATA_DIR"] = self.data_dir
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(self.stage_dir, "main.py")],
            cwd=self.stage_dir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(
                    f"Server exited early ({self.proc.returncode}): {out!r} {err!r}"
                )
            try:
                status, _ = self.request("GET", "/health")
                if status == 200:
                    return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("Server did not become healthy in time")

    def kill_sigkill(self) -> None:
        if self.proc and self.proc.poll() is None:
            os.kill(self.proc.pid, signal.SIGKILL)
            self.proc.wait(timeout=5)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def request(
        self,
        method: str,
        path: str,
        token: str | None = None,
        body: Any = None,
        raw_body: bytes | None = None,
        idem_key: str | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
        if extra_headers:
            headers.update(extra_headers)
        payload: bytes | None = None
        if raw_body is not None:
            payload = raw_body
            headers.setdefault("Content-Type", "application/json")
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            if not data:
                return resp.status, None
            return resp.status, json.loads(data.decode("utf-8"))
        finally:
            conn.close()


class Stage1BlackBoxTests(unittest.TestCase):
    STAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="exposure_s1_")
        self.data_dir = os.path.join(self.tmp_dir, "data")
        self.srv = ServiceProcess(self.STAGE_DIR, self.data_dir)
        self.srv.start()

    def tearDown(self) -> None:
        self.srv.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def reset_default(self) -> None:
        st, _ = self.srv.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [
                    {"team_id": "t1", "token": "tok-t1"},
                    {"team_id": "t2", "token": "tok-t2"},
                ],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [1, 4]},
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        )
        self.assertEqual(st, 204)

    def test_health_and_reset_validation(self) -> None:
        st, body = self.srv.request("GET", "/health")
        self.assertEqual(st, 200)
        self.assertIsInstance(body, dict)

        self.reset_default()

        bad_resets = [
            {},
            {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "a", "ops_token": "c"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "missing", "criticality": 1, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": True, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": []}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [1, 1]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t"}], "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [7]}], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
            {"teams": [{"team_id": "t1", "token": "t", "extra": 1}], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"},
        ]
        for bad in bad_resets:
            st, err = self.srv.request("POST", "/_test/reset", body=bad)
            self.assertEqual(st, 422, f"Expected 422 for {bad}, got {st} {err}")
            self.assertEqual(err["error"]["code"], "validation_failed")

        # Existing state untouched after failed resets
        st, dep = self.srv.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(dep["deployment"]["deployment_id"], "d1")

    def test_check_order_and_validation(self) -> None:
        self.reset_default()

        # 1. Token checked first (401)
        st, err = self.srv.request("POST", "/deployments/unknown/scans", raw_body=b"{bad")
        self.assertEqual(st, 401)
        self.assertEqual(err["error"]["code"], "unauthenticated")

        # 2. Role checked second (403) even when path ID missing and body invalid
        st, err = self.srv.request(
            "POST", "/deployments/unknown/scans", token="tok-feed", raw_body=b"{bad"
        )
        self.assertEqual(st, 403)
        self.assertEqual(err["error"]["code"], "forbidden")

        # 3. Path ID checked third (404) even when Idempotency-Key missing and body invalid
        st, err = self.srv.request(
            "POST", "/deployments/unknown/scans", token="tok-scanner", raw_body=b"{bad"
        )
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # Other team's deployment is 404 to a team, not 403
        st, err = self.srv.request("GET", "/deployments/d2", token="tok-t1")
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # 4. Missing Idempotency-Key / bad body -> 422
        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            body={"package": "libz", "version": "1.0.0", "day": 0},
        )
        self.assertEqual(st, 422)
        self.assertEqual(err["error"]["code"], "validation_failed")

        # NaN rejected
        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="k-nan",
            raw_body=b'{"package": "libz", "version": "1.0.0", "day": NaN}',
        )
        self.assertEqual(st, 422)

        # Boolean day rejected
        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="k-bool",
            body={"package": "libz", "version": "1.0.0", "day": True},
        )
        self.assertEqual(st, 422)

        # Bad version strings rejected
        for bad_v in ["01.0.0", "1.02.0", "1.0", "1.0.0.0", "1000000000.0.0", "1.0.0\n", "v1.0.0"]:
            st, _ = self.srv.request(
                "POST",
                "/releases",
                token="tok-feed",
                idem_key=f"k-badv-{bad_v!r}",
                body={"package": "libz", "version": bad_v, "day": 0},
            )
            self.assertEqual(st, 422, f"bad_v {bad_v!r}")

        # Bad package names rejected
        for bad_p in ["", "-libz", "Libz", "lib_z", "a" * 65, "libz\n"]:
            st, _ = self.srv.request(
                "POST",
                "/releases",
                token="tok-feed",
                idem_key=f"k-badp-{len(bad_p)}",
                body={"package": bad_p, "version": "1.0.0", "day": 0},
            )
            self.assertEqual(st, 422, f"bad_p {bad_p!r}")

        # Advance highest_accepted_day to 10
        st, _ = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-1",
            body={"package": "libz", "version": "1.0.0", "day": 10},
        )
        self.assertEqual(st, 201)

        # Replay of rel-1 works, and reuse with different body -> 409 idempotency_key_reuse
        st, body = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-1",
            body={"package": "libz", "version": "1.0.0", "day": 10},
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["version"], "1.0.0")

        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-1",
            body={"package": "libz", "version": "1.0.1", "day": 10},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "idempotency_key_reuse")

        # 6. stale_time check & stored refusal replay
        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-stale",
            body={"package": "libz", "version": "1.1.0", "day": 5},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "stale_time")

        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-stale",
            body={"package": "libz", "version": "1.1.0", "day": 5},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "stale_time")

        st, err = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="rel-stale",
            body={"package": "libz", "version": "1.1.0", "day": 10},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "idempotency_key_reuse")

    def test_tokens_rotation_and_idempotency_across_rotation(self) -> None:
        self.reset_default()

        # Feed makes a release with tok-feed
        st, _ = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="feed-k1",
            body={"package": "libz", "version": "1.0.0", "day": 2},
        )
        self.assertEqual(st, 201)

        # Invalid POST /tokens variants -> 422
        for bad in [
            {"role": "ops", "token": "new", "day": 3},
            {"role": "feed", "team_id": "t1", "token": "new", "day": 3},
            {"token": "new", "day": 3},
            {"team_id": "t1", "token": "", "day": 3},
        ]:
            st, _ = self.srv.request(
                "POST", "/tokens", token="tok-ops", idem_key=f"bad-{id(bad)}", body=bad
            )
            self.assertEqual(st, 422)

        # Unknown team -> 404 (and stored in idempotency!)
        st, err = self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="tok-unknown-team",
            body={"team_id": "no-such-team", "token": "tok-x", "day": 3},
        )
        self.assertEqual(st, 404)
        self.assertEqual(err["error"]["code"], "not_found")

        # Token taken (active or previously held) -> 409
        st, err = self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="tok-taken-1",
            body={"role": "feed", "token": "tok-ops", "day": 3},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "token_taken")

        # Rotate feed token
        st, body = self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="tok-rot-feed",
            body={"role": "feed", "token": "tok-feed-v2", "day": 4},
        )
        self.assertEqual(st, 200)
        self.assertEqual(body, {"token": {"role": "feed", "day": 4}})

        # Old feed token is now 401 and cannot be reused even after rotation
        st, _ = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="feed-k2",
            body={"package": "libz", "version": "1.1.0", "day": 4},
        )
        self.assertEqual(st, 401)

        st, err = self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="tok-reuse-old",
            body={"role": "scanner", "token": "tok-feed", "day": 5},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "token_taken")

        # New feed token replays caller's earlier idempotency key even at earlier day!
        st, body = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed-v2",
            idem_key="feed-k1",
            body={"package": "libz", "version": "1.0.0", "day": 2},
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["release"]["day"], 2)

        # Rotate team token
        st, body = self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="tok-rot-t1",
            body={"team_id": "t1", "token": "tok-t1-v2", "day": 6},
        )
        self.assertEqual(st, 200)
        self.assertEqual(body, {"token": {"team_id": "t1", "day": 6}})
        st, _ = self.srv.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 401)
        st, _ = self.srv.request("GET", "/deployments/d1", token="tok-t1-v2")
        self.assertEqual(st, 200)

    def test_exposures_lifecycle_pagination_summary_and_changes(self) -> None:
        self.reset_default()

        # Releases: 1.0.0, 1.9.0, 1.10.0, 2.0.0
        for idx, ver in enumerate(["1.0.0", "1.9.0", "1.10.0", "2.0.0"]):
            st, _ = self.srv.request(
                "POST",
                "/releases",
                token="tok-feed",
                idem_key=f"r-{idx}",
                body={"package": "libz", "version": ver, "day": 0},
            )
            self.assertEqual(st, 201)

        # Before first scan: last_scan_day is null
        st, dep = self.srv.request("GET", "/deployments/d1", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertIsNone(dep["deployment"]["last_scan_day"])
        self.assertEqual(dep["deployment"]["packages"], [])

        # Unreleased package in scan -> 409 unknown_release
        st, err = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s-bad",
            body={"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "unknown_release")

        # Duplicate package in scan -> 422
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s-dup",
            body={
                "day": 1,
                "packages": [
                    {"package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.9.0"},
                ],
            },
        )
        self.assertEqual(st, 422)

        # Scan d1 with libz 1.9.0 on day 2
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s1",
            body={"day": 2, "packages": [{"package": "libz", "version": "1.9.0"}]},
        )
        self.assertEqual(st, 200)

        # Publish advisory A1 (sev=95 -> fix_by = +7) covering [1.0.0, 1.10.0) on day 4
        # Opens exposure on d1 immediately on day 4 with fix_by = 11!
        st, body = self.srv.request(
            "POST",
            "/advisories",
            token="tok-feed",
            idem_key="a1",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.10.0"}],
                "severity": 95,
                "likelihood": 500,
                "day": 4,
            },
        )
        self.assertEqual(st, 201)
        self.assertEqual(body["advisory"]["published_day"], 4)
        self.assertIsNone(body["advisory"]["exploited_day"])

        # Publish advisory A2 (sev=70 -> +30) on unreleased pkg 'curl' on day 4
        st, _ = self.srv.request(
            "POST",
            "/advisories",
            token="tok-feed",
            idem_key="a2",
            body={
                "advisory_id": "A2",
                "package": "curl",
                "ranges": [{"introduced": None, "fixed": "8.0.0"}],
                "severity": 70,
                "likelihood": 100,
                "day": 4,
            },
        )
        self.assertEqual(st, 201)

        # Scan d1 with libz 1.0.0 on day 6: still exposed to A1 -> opened_day=4, fix_by=11 unchanged!
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s2",
            body={"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(st, 200)
        st, exps = self.srv.request("GET", "/exposures", token="tok-t1")
        self.assertEqual(st, 200)
        self.assertEqual(len(exps["exposures"]), 1)
        self.assertEqual(exps["exposures"][0]["opened_day"], 4)
        self.assertEqual(exps["exposures"][0]["fix_by"], 11)
        self.assertEqual(exps["exposures"][0]["version"], "1.0.0")
        self.assertFalse(exps["exposures"][0]["overdue"])

        # Change d1 criticality to 5 on day 7 -> fix_by stays 11!
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/changes",
            token="tok-ops",
            idem_key="c1",
            body={"day": 7, "criticality": 5},
        )
        self.assertEqual(st, 200)

        # Exploit A1 on day 12 -> highest_accepted_day = 12 > 11 (overdue=True, exploited=True)
        st, _ = self.srv.request(
            "POST",
            "/advisories/A1/exploited",
            token="tok-feed",
            idem_key="ex1",
            body={"day": 12},
        )
        self.assertEqual(st, 200)

        st, summary = self.srv.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        # 5 * 95 * 10 * 5 = 23750
        self.assertEqual(
            summary,
            {
                "day": 12,
                "open_exposures": 1,
                "overdue": 1,
                "exploited_open": 1,
                "risk": 5 * 95 * 10 * 5,
            },
        )

        # Scan d1 with empty packages -> closes exposure
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s3",
            body={"day": 13, "packages": []},
        )
        self.assertEqual(st, 200)
        st, exps = self.srv.request("GET", "/exposures", token="tok-ops")
        self.assertEqual(exps["exposures"], [])

        # Re-open on day 14 -> new opened_day=14, fix_by=21
        st, _ = self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s4",
            body={"day": 14, "packages": [{"package": "libz", "version": "1.9.0"}]},
        )
        self.assertEqual(st, 200)
        st, exps = self.srv.request("GET", "/exposures", token="tok-ops")
        self.assertEqual(exps["exposures"][0]["opened_day"], 14)
        self.assertEqual(exps["exposures"][0]["fix_by"], 21)

        # Also scan d2 so we can test pagination and team isolation
        st, _ = self.srv.request(
            "POST",
            "/deployments/d2/scans",
            token="tok-scanner",
            idem_key="s5",
            body={"day": 14, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.assertEqual(st, 200)

        # Pagination: limit=1, after
        st, p1 = self.srv.request("GET", "/exposures?limit=1", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertTrue(p1["has_more"])
        self.assertEqual(p1["exposures"][0]["deployment_id"], "d1")

        st, p2 = self.srv.request("GET", "/exposures?limit=1&after=d1/A1", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertFalse(p2["has_more"])
        self.assertEqual(p2["exposures"][0]["deployment_id"], "d2")

        # Team t1 cannot filter by d2 -> 404
        st, err = self.srv.request("GET", "/exposures?deployment_id=d2", token="tok-t1")
        self.assertEqual(st, 404)

        # Invalid limit/after -> 422
        for q in ["limit=0", "limit=501", "limit=abc", "after=d1", "after=d1/A1/x"]:
            st, _ = self.srv.request("GET", f"/exposures?{q}", token="tok-ops")
            self.assertEqual(st, 422, f"Expected 422 for {q}")

    def test_plans_and_beats_baseline_quarter_loss(self) -> None:
        # Scenario where §14 baseline is suboptimal:
        # d1 (windows=[0], crit=3) runs pkgA 1.0.0 exposed to A1 ([1.0.0, 1.1.0), sev=50) and A2 ([1.0.0, 1.2.0), sev=50)
        # Releases: pkgA 1.1.0, 1.2.0
        # d2 (windows=[0,1,2,3,4,5,6], crit=3) runs pkgB 1.0.0 exposed to B1 ([1.0.0, 1.1.0), sev=60)
        # With slots=1 on day 0:
        # §14 upgrades d2 pkgB->1.1.0 on day 0 (weight 180 > 150) and leaves d1 with 2 exposures (300/day) for 7 days!
        # Our planner upgrades d1 pkgA->1.2.0 on day 0 (closing BOTH A1 and A2, saving 300*7=2100!), then d2 on day 1!
        st, _ = self.srv.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": "tok-t1"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                    {
                        "deployment_id": "d2",
                        "team_id": "t1",
                        "criticality": 3,
                        "windows": [0, 1, 2, 3, 4, 5, 6],
                    },
                ],
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
        )
        self.assertEqual(st, 204)

        for k, (pkg, ver) in enumerate(
            [
                ("pkga", "1.0.0"),
                ("pkga", "1.1.0"),
                ("pkga", "1.2.0"),
                ("pkgb", "1.0.0"),
                ("pkgb", "1.1.0"),
            ]
        ):
            st, _ = self.srv.request(
                "POST",
                "/releases",
                token="tok-feed",
                idem_key=f"rel-{k}",
                body={"package": pkg, "version": ver, "day": 0},
            )
            self.assertEqual(st, 201)

        for k, (aid, pkg, fixed, sev) in enumerate(
            [
                ("A1", "pkga", "1.1.0", 50),
                ("A2", "pkga", "1.2.0", 50),
                ("B1", "pkgb", "1.1.0", 60),
            ]
        ):
            st, _ = self.srv.request(
                "POST",
                "/advisories",
                token="tok-feed",
                idem_key=f"adv-{k}",
                body={
                    "advisory_id": aid,
                    "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": fixed}],
                    "severity": sev,
                    "likelihood": 100,
                    "day": 0,
                },
            )
            self.assertEqual(st, 201)

        self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="sd1",
            body={"day": 0, "packages": [{"package": "pkga", "version": "1.0.0"}]},
        )
        self.srv.request(
            "POST",
            "/deployments/d2/scans",
            token="tok-scanner",
            idem_key="sd2",
            body={"day": 0, "packages": [{"package": "pkgb", "version": "1.0.0"}]},
        )

        st, plan_resp = self.srv.request(
            "POST",
            "/plans",
            token="tok-ops",
            idem_key="p0",
            body={"day": 0, "slots": 1},
        )
        self.assertEqual(st, 201)
        upgrades = plan_resp["plan"]["upgrades"]
        self.assertEqual(
            upgrades, [{"deployment_id": "d1", "package": "pkga", "version": "1.2.0"}]
        )

        # Duplicate plan for same day -> 409 already_planned
        st, err = self.srv.request(
            "POST",
            "/plans",
            token="tok-ops",
            idem_key="p0-dup",
            body={"day": 0, "slots": 1},
        )
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "already_planned")

        # Plan modified nothing a deployment runs (§1 rule 1)
        st, dep1 = self.srv.request("GET", "/deployments/d1", token="tok-ops")
        self.assertEqual(dep1["deployment"]["packages"][0]["version"], "1.0.0")

    def test_sigkill_durability_and_export_import(self) -> None:
        self.reset_default()

        self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="r1",
            body={"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="r2",
            body={"package": "libz", "version": "1.2.0", "day": 1},
        )
        self.srv.request(
            "POST",
            "/advisories",
            token="tok-feed",
            idem_key="a1",
            body={
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 80,
                "likelihood": 200,
                "day": 2,
            },
        )
        self.srv.request(
            "POST",
            "/deployments/d1/scans",
            token="tok-scanner",
            idem_key="s1",
            body={"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
        )
        self.srv.request(
            "POST",
            "/tokens",
            token="tok-ops",
            idem_key="trot",
            body={"role": "feed", "token": "tok-feed-new", "day": 5},
        )
        self.srv.request(
            "POST",
            "/plans",
            token="tok-ops",
            idem_key="p5",
            body={"day": 7, "slots": 5},
        )

        st, export_before = self.srv.request("GET", "/_test/export")
        self.assertEqual(st, 200)
        st, summary_before = self.srv.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)

        # Abrupt SIGKILL and restart on new port with same data_dir
        self.srv.kill_sigkill()
        self.srv = ServiceProcess(self.STAGE_DIR, self.data_dir)
        self.srv.start()

        # Old feed token still invalid, new feed token works
        st, _ = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed",
            idem_key="r3",
            body={"package": "libz", "version": "1.3.0", "day": 7},
        )
        self.assertEqual(st, 401)
        st, _ = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed-new",
            idem_key="r3",
            body={"package": "libz", "version": "1.3.0", "day": 7},
        )
        self.assertEqual(st, 201)

        # Idempotency replay survives SIGKILL (even below highest_accepted_day=7)
        st, rep = self.srv.request(
            "POST",
            "/releases",
            token="tok-feed-new",
            idem_key="r1",
            body={"package": "libz", "version": "1.0.0", "day": 1},
        )
        self.assertEqual(st, 201)
        self.assertEqual(rep["release"]["day"], 1)

        # Export & import round-trip
        # Reject invalid import docs and preserve state
        tampered = copy.deepcopy(export_before)
        tampered["data"]["highest_accepted_day"] = 999
        for bad_doc in [{}, {"teams": []}, tampered]:
            st, err = self.srv.request("POST", "/_test/import", body=bad_doc)
            self.assertEqual(st, 422)
            self.assertEqual(err["error"]["code"], "validation_failed")

        # Reset to empty, then import export_before
        st, _ = self.srv.request(
            "POST",
            "/_test/reset",
            body={
                "teams": [],
                "deployments": [],
                "feed_token": "f0",
                "scanner_token": "s0",
                "ops_token": "o0",
            },
        )
        self.assertEqual(st, 204)
        st, _ = self.srv.request("POST", "/_test/import", body=export_before)
        self.assertEqual(st, 204)

        st, summary_after = self.srv.request("GET", "/summary", token="tok-ops")
        self.assertEqual(st, 200)
        self.assertEqual(summary_after, summary_before)

    def test_concurrency_50_in_flight_and_scale_latency(self) -> None:
        # Max scale: 20 teams, 300 deployments, 100 packages, 3000 releases, 600 advisories, 30 pkgs/deployment
        teams = [{"team_id": f"t{i}", "token": f"tok-t{i}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20}",
                "criticality": (i % 5) + 1,
                "windows": [0, 1, 2, 3, 4, 5, 6] if i % 2 == 0 else [0, 3],
            }
            for i in range(300)
        ]
        t0 = time.perf_counter()
        st, _ = self.srv.request(
            "POST",
            "/_test/reset",
            body={
                "teams": teams,
                "deployments": deployments,
                "feed_token": "tok-feed",
                "scanner_token": "tok-scanner",
                "ops_token": "tok-ops",
            },
            timeout=10.0,
        )
        self.assertEqual(st, 204)
        self.assertLess(time.perf_counter() - t0, 10.0)

        # 50 concurrent releases (seed 100 packages * 30 releases = 3000 releases in parallel batches of 50)
        def do_rel(idx: int) -> int:
            pkg = f"pkg{idx // 30:03d}"
            ver = f"1.{idx % 30}.0"
            st_c, _ = self.srv.request(
                "POST",
                "/releases",
                token="tok-feed",
                idem_key=f"rel-{idx}",
                body={"package": pkg, "version": ver, "day": 0},
            )
            return st_c

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            # First test exact 50 concurrent requests firing together
            statuses = list(pool.map(do_rel, range(50)))
            self.assertTrue(all(s == 201 for s in statuses))
            # Seed remaining 2950 releases
            statuses2 = list(pool.map(do_rel, range(50, 3000)))
            self.assertTrue(all(s == 201 for s in statuses2))

        # 600 advisories
        def do_adv(idx: int) -> int:
            pkg = f"pkg{idx % 100:03d}"
            st_c, _ = self.srv.request(
                "POST",
                "/advisories",
                token="tok-feed",
                idem_key=f"adv-{idx}",
                body={
                    "advisory_id": f"A{idx:03d}",
                    "package": pkg,
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.20.0"}],
                    "severity": (idx * 7) % 101,
                    "likelihood": (idx * 13) % 1001,
                    "day": 1,
                },
            )
            return st_c

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            adv_statuses = list(pool.map(do_adv, range(600)))
            self.assertTrue(all(s == 201 for s in adv_statuses))

        # 300 scans with 30 packages each
        pkgs_30 = [{"package": f"pkg{j:03d}", "version": "1.5.0"} for j in range(30)]

        def do_scan(i: int) -> int:
            st_c, _ = self.srv.request(
                "POST",
                f"/deployments/d{i:03d}/scans",
                token="tok-scanner",
                idem_key=f"scan-{i}",
                body={"day": 2, "packages": pkgs_30},
            )
            return st_c

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            scan_statuses = list(pool.map(do_scan, range(300)))
            self.assertTrue(all(s == 200 for s in scan_statuses))

        # Verify plan, summary, exposures, and export/import latency
        t1 = time.perf_counter()
        st, plan = self.srv.request(
            "POST",
            "/plans",
            token="tok-ops",
            idem_key="plan-scale",
            body={"day": 3, "slots": 500},
        )
        plan_dt = time.perf_counter() - t1
        self.assertEqual(st, 201)
        self.assertLess(plan_dt, 1.0, f"Plan took {plan_dt:.3f}s")
        self.assertEqual(len(plan["plan"]["upgrades"]), 150)  # half of 300 deployments have window 3

        t2 = time.perf_counter()
        st, summary = self.srv.request("GET", "/summary", token="tok-ops")
        sum_dt = time.perf_counter() - t2
        self.assertEqual(st, 200)
        self.assertLess(sum_dt, 1.0)
        self.assertGreater(summary["open_exposures"], 0)

        # 50 concurrent mixed GETs
        def do_get(i: int) -> int:
            if i % 2 == 0:
                s, _ = self.srv.request("GET", "/summary", token="tok-ops")
            else:
                s, _ = self.srv.request("GET", "/exposures?limit=100", token="tok-ops")
            return s

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            get_statuses = list(pool.map(do_get, range(50)))
            self.assertTrue(all(s == 200 for s in get_statuses))

        st, exp_doc = self.srv.request("GET", "/_test/export", timeout=10.0)
        self.assertEqual(st, 200)
        t3 = time.perf_counter()
        st, _ = self.srv.request("POST", "/_test/import", body=exp_doc, timeout=10.0)
        imp_dt = time.perf_counter() - t3
        self.assertEqual(st, 204)
        self.assertLess(imp_dt, 10.0, f"Import took {imp_dt:.3f}s")


if __name__ == "__main__":
    unittest.main(verbosity=2)
