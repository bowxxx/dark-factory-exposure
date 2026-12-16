from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Iterable

from .models import Advisory, Deployment, Exposure, VerTuple, fix_offset, version_in_any_range


@dataclass
class _PackageIndex:
    pkg_advs: list[Advisory]
    adv_idx_by_id: dict[str, int]
    mask_versions: list[tuple[int, list[VerTuple], list[str]]]


def _build_package_index(
    pkg_advs: list[Advisory], pkg_rels: list[tuple[VerTuple, str]]
) -> _PackageIndex:
    adv_idx_by_id = {adv.advisory_id: idx for idx, adv in enumerate(pkg_advs)}
    by_mask: dict[int, tuple[list[VerTuple], list[str]]] = {}
    for v_tup, v_str in pkg_rels:
        mask = 0
        for idx, adv in enumerate(pkg_advs):
            if version_in_any_range(v_tup, adv.ranges_tup):
                mask |= 1 << idx
        entry = by_mask.get(mask)
        if entry is None:
            by_mask[mask] = ([v_tup], [v_str])
        else:
            entry[0].append(v_tup)
            entry[1].append(v_str)
    mask_versions = [(mask, v_tups, v_strs) for mask, (v_tups, v_strs) in by_mask.items()]
    return _PackageIndex(
        pkg_advs=pkg_advs,
        adv_idx_by_id=adv_idx_by_id,
        mask_versions=mask_versions,
    )


def _next_window_delta(plan_day: int, windows_set: set[int]) -> int:
    for delta in range(1, 8):
        if ((plan_day + delta) % 7) in windows_set:
            return delta
    return 7


def _exposure_horizon_loss(
    criticality: int,
    severity: int,
    exploited: bool,
    fix_by: int,
    plan_day: int,
    horizon_days: int,
) -> tuple[int, int]:
    exp_mult = 10 if exploited else 1
    base = criticality * severity * exp_mult
    today_w = base * (5 if plan_day > fix_by else 1)
    # Count how many days t in [plan_day, plan_day + horizon_days - 1] have t > fix_by
    end_day = plan_day + horizon_days  # exclusive
    if fix_by < plan_day:
        overdue_days = horizon_days
    elif fix_by >= end_day - 1:
        overdue_days = 0
    else:
        overdue_days = (end_day - 1) - fix_by
    normal_days = horizon_days - overdue_days
    total = base * (normal_days + 5 * overdue_days)
    return today_w, total


def compute_plan_upgrades(
    plan_day: int,
    slots: int,
    deployments: dict[str, Deployment],
    advisories_by_pkg: dict[str, list[Advisory]],
    releases_by_pkg: dict[str, list[tuple[VerTuple, str]]],
    open_exposures: Iterable[Exposure],
) -> list[dict[str, str]]:
    if slots <= 0:
        return []

    day_mod = plan_day % 7
    eligible_deps: dict[str, Deployment] = {}
    for d_id, dep in deployments.items():
        if day_mod in dep.windows:
            eligible_deps[d_id] = dep

    if not eligible_deps:
        return []

    grouped: dict[tuple[str, str], list[Exposure]] = {}
    for exp in open_exposures:
        if exp.deployment_id in eligible_deps:
            grouped.setdefault((exp.deployment_id, exp.package), []).append(exp)

    if not grouped:
        return []

    pkg_indices: dict[str, _PackageIndex] = {}
    win_delta_cache: dict[str, int] = {}

    # (neg_horizon_saved, neg_today_saved, neg_closed_cnt, deployment_id, package, version_str)
    candidates: list[tuple[int, int, int, str, str, str]] = []

    for (d_id, pkg), exp_list in grouped.items():
        pkg_rels = releases_by_pkg.get(pkg)
        if not pkg_rels:
            continue
        dep = eligible_deps[d_id]
        cur_pair = dep.packages.get(pkg)
        if cur_pair is None:
            continue
        cur_ver_tup = cur_pair[1]

        # Quick check: is there any release strictly newer than current?
        if pkg_rels[-1][0] <= cur_ver_tup:
            continue

        p_idx = pkg_indices.get(pkg)
        if p_idx is None:
            p_idx = _build_package_index(advisories_by_pkg.get(pkg, []), pkg_rels)
            pkg_indices[pkg] = p_idx

        horizon_days = win_delta_cache.get(d_id)
        if horizon_days is None:
            horizon_days = _next_window_delta(plan_day, set(dep.windows))
            win_delta_cache[d_id] = horizon_days

        open_mask = 0
        open_by_bit: dict[int, Exposure] = {}
        base_today = 0
        base_horizon = 0
        for exp in exp_list:
            bit_idx = p_idx.adv_idx_by_id[exp.advisory_id]
            open_mask |= 1 << bit_idx
            open_by_bit[bit_idx] = exp
            adv = p_idx.pkg_advs[bit_idx]
            exploited = adv.exploited_day is not None and adv.exploited_day <= plan_day
            t_w, h_w = _exposure_horizon_loss(
                dep.criticality, adv.severity, exploited, exp.fix_by, plan_day, horizon_days
            )
            base_today += t_w
            base_horizon += h_w

        best_score: tuple[int, int, int, VerTuple] | None = None
        best_v_str: str | None = None

        for mask, v_tups, v_strs in p_idx.mask_versions:
            closed_mask = open_mask & ~mask
            if closed_mask == 0:
                continue
            pos = bisect_right(v_tups, cur_ver_tup)
            if pos >= len(v_tups):
                continue
            cand_tup = v_tups[pos]
            cand_str = v_strs[pos]

            after_today = 0
            after_horizon = 0

            # Remaining open exposures keep their original fix_by
            rem_mask = open_mask & mask
            while rem_mask:
                lsb = rem_mask & -rem_mask
                bit_idx = lsb.bit_length() - 1
                rem_mask ^= lsb
                exp = open_by_bit[bit_idx]
                adv = p_idx.pkg_advs[bit_idx]
                exploited = adv.exploited_day is not None and adv.exploited_day <= plan_day
                t_w, h_w = _exposure_horizon_loss(
                    dep.criticality, adv.severity, exploited, exp.fix_by, plan_day, horizon_days
                )
                after_today += t_w
                after_horizon += h_w

            # Newly opened exposures on cand_tup get fix_by = plan_day + fix_offset(severity)
            new_mask = mask & ~open_mask
            while new_mask:
                lsb = new_mask & -new_mask
                bit_idx = lsb.bit_length() - 1
                new_mask ^= lsb
                adv = p_idx.pkg_advs[bit_idx]
                exploited = adv.exploited_day is not None and adv.exploited_day <= plan_day
                new_fix_by = plan_day + fix_offset(adv.severity)
                t_w, h_w = _exposure_horizon_loss(
                    dep.criticality, adv.severity, exploited, new_fix_by, plan_day, horizon_days
                )
                after_today += t_w
                after_horizon += h_w

            saved_horizon = base_horizon - after_horizon
            saved_today = base_today - after_today
            closed_cnt = closed_mask.bit_count()

            # Higher saved_horizon, higher saved_today, higher closed_cnt, then older cand_tup
            score = (-saved_horizon, -saved_today, -closed_cnt, cand_tup)
            if best_score is None or score < best_score:
                best_score = score
                best_v_str = cand_str

        if best_score is not None and best_v_str is not None:
            neg_h, neg_t, neg_c, _ = best_score
            candidates.append((neg_h, neg_t, neg_c, d_id, pkg, best_v_str))

    candidates.sort()
    return [
        {"deployment_id": d_id, "package": pkg, "version": v_str}
        for _, _, _, d_id, pkg, v_str in candidates[:slots]
    ]
