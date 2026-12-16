from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VER_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

MAX_SQLITE_INT = (1 << 63) - 1

VerTuple = tuple[int, int, int]
RangeTuple = tuple[VerTuple | None, VerTuple | None]


class ApiError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def is_strict_int(v: Any) -> bool:
    return type(v) is int


def require_exact_dict(v: Any, keys: set[str], label: str = "body") -> dict[str, Any]:
    if type(v) is not dict:
        raise validation_error(f"{label} must be a JSON object")
    actual = set(v.keys())
    if actual != keys:
        missing = sorted(keys - actual)
        extra = sorted(actual - keys)
        parts = []
        if missing:
            parts.append(f"missing keys: {', '.join(missing)}")
        if extra:
            parts.append(f"unknown keys: {', '.join(extra)}")
        raise validation_error(f"{label} invalid keys ({'; '.join(parts)})")
    return v


def require_subset_dict(
    v: Any, allowed_keys: set[str], required_keys: set[str], label: str = "body"
) -> dict[str, Any]:
    if type(v) is not dict:
        raise validation_error(f"{label} must be a JSON object")
    actual = set(v.keys())
    extra = sorted(actual - allowed_keys)
    if extra:
        raise validation_error(f"{label} contains unknown keys: {', '.join(extra)}")
    missing = sorted(required_keys - actual)
    if missing:
        raise validation_error(f"{label} missing required keys: {', '.join(missing)}")
    return v


def parse_id(v: Any, field: str) -> str:
    if type(v) is not str or not ID_RE.fullmatch(v):
        raise validation_error(f"{field} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return v


def parse_pkg(v: Any, field: str = "package") -> str:
    if type(v) is not str or not PKG_RE.fullmatch(v):
        raise validation_error(f"{field} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return v


def parse_version_str(v: Any, field: str = "version") -> tuple[str, VerTuple]:
    if type(v) is not str:
        raise validation_error(f"{field} must be a version string")
    m = VER_RE.fullmatch(v)
    if not m:
        raise validation_error(f"{field} must be MAJOR.MINOR.PATCH")
    return v, (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_day(v: Any, field: str = "day") -> int:
    if type(v) is not int or v < 0 or v > MAX_SQLITE_INT:
        raise validation_error(f"{field} must be an integer >= 0")
    return v


def parse_nonempty_str(v: Any, field: str) -> str:
    if type(v) is not str or len(v) == 0:
        raise validation_error(f"{field} must be a non-empty string")
    return v


def parse_criticality(v: Any) -> int:
    if type(v) is not int or not (1 <= v <= 5):
        raise validation_error("criticality must be an integer from 1 to 5")
    return v


def parse_windows(v: Any) -> list[int]:
    if type(v) is not list or len(v) == 0:
        raise validation_error("windows must be a non-empty list")
    seen: set[int] = set()
    out: list[int] = []
    for item in v:
        if type(item) is not int or not (0 <= item <= 6):
            raise validation_error("windows items must be integers from 0 to 6")
        if item in seen:
            raise validation_error("windows must contain distinct integers")
        seen.add(item)
        out.append(item)
    return out


def parse_ranges(v: Any) -> tuple[list[dict[str, str | None]], list[RangeTuple]]:
    if type(v) is not list or not (1 <= len(v) <= 10):
        raise validation_error("ranges must be a list of 1 to 10 range objects")
    raw_list: list[dict[str, str | None]] = []
    tuple_list: list[RangeTuple] = []
    for idx, item in enumerate(v):
        obj = require_exact_dict(item, {"introduced", "fixed"}, f"ranges[{idx}]")
        intro_raw = obj["introduced"]
        fixed_raw = obj["fixed"]
        intro_tup: VerTuple | None = None
        fixed_tup: VerTuple | None = None
        if intro_raw is not None:
            intro_raw, intro_tup = parse_version_str(intro_raw, f"ranges[{idx}].introduced")
        if fixed_raw is not None:
            fixed_raw, fixed_tup = parse_version_str(fixed_raw, f"ranges[{idx}].fixed")
        if intro_tup is not None and fixed_tup is not None and not (intro_tup < fixed_tup):
            raise validation_error(f"ranges[{idx}].introduced must be older than fixed")
        raw_list.append({"introduced": intro_raw, "fixed": fixed_raw})
        tuple_list.append((intro_tup, fixed_tup))
    return raw_list, tuple_list


def fix_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def version_in_range(ver: VerTuple, rt: RangeTuple) -> bool:
    intro, fixed = rt
    if intro is not None and ver < intro:
        return False
    if fixed is not None and ver >= fixed:
        return False
    return True


def version_in_any_range(ver: VerTuple, ranges: list[RangeTuple]) -> bool:
    return any(version_in_range(ver, rt) for rt in ranges)


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges_raw: list[dict[str, str | None]]
    ranges_tup: list[RangeTuple]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "package": self.package,
            "ranges": [dict(r) for r in self.ranges_raw],
            "severity": self.severity,
            "likelihood": self.likelihood,
            "published_day": self.published_day,
            "exploited_day": self.exploited_day,
        }


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    last_scan_day: int | None
    packages: dict[str, tuple[str, VerTuple]]  # pkg -> (ver_str, ver_tuple)

    def to_dict(self) -> dict[str, Any]:
        sorted_pkgs = [
            {"package": pkg, "version": self.packages[pkg][0]}
            for pkg in sorted(self.packages.keys())
        ]
        return {
            "deployment_id": self.deployment_id,
            "team_id": self.team_id,
            "criticality": self.criticality,
            "windows": list(self.windows),
            "packages": sorted_pkgs,
            "last_scan_day": self.last_scan_day,
        }


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int

    def to_dict(self, highest_accepted_day: int, advisory: Advisory) -> dict[str, Any]:
        return {
            "deployment_id": self.deployment_id,
            "advisory_id": self.advisory_id,
            "package": self.package,
            "version": self.version,
            "opened_day": self.opened_day,
            "fix_by": self.fix_by,
            "exploited": advisory.exploited_day is not None,
            "overdue": highest_accepted_day > self.fix_by,
        }
