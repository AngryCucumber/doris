#!/usr/bin/env python3
# Copyright (c) 2026
# 厦门市美亚柏科信息安全研究所有限公司
# Xiamen Meiya Pico Information Security Research Institute Co., Ltd.
# SPDX-License-Identifier: LicenseRef-MassDB-Commercial
# Use is governed by LICENSE-MASSDB.txt and a separate agreement with the company.
# Upstream and third-party components retain their respective licenses.

"""Exhaustive bounded state-space model checker for MassDB SQL core invariants.

Explores 100% of reachable states (BFS) for six critical distributed/concurrent
protocols introduced or modified after Apache Doris 4.0.5:
  1. LicenseManager commit / uncertainCommit / replay / failover liveness & safety
  2. LicenseClock multi-node failover, repair epoch isolation & rollback bounds
  3. MetaJsonHeader 4.1 two-phase image gate upgrade protocol
  4. Env.StorageMediumMapCache generation-fenced publication & expired SSD cooldown
  5. ReportHandler sharded queue & reportVersion monotonicity (+ chunk monoid)
  6. MySQLJdbcExecutor session-variable negotiation under transparent reconnect

For each protocol, verifies the fixed design across every reachable state and
optionally verifies that injecting each historical bug yields a minimal
counterexample trace (proving non-vacuity of every safety/liveness check).
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import sys
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class ModelResult:
    name: str
    states_explored: int
    transitions_explored: int
    passed: bool
    violated_invariant: Optional[str] = None
    counterexample: Tuple[str, ...] = ()


def run_bfs(
    name: str,
    initial_states: Sequence[object],
    transitions_fn: Callable[[object], Iterable[Tuple[str, object]]],
    safety_fn: Callable[[object], Optional[str]],
    liveness_fn: Optional[Callable[[Set[object], Dict[object, List[Tuple[str, object]]]], Optional[Tuple[str, object]]]] = None,
) -> ModelResult:
    visited: Set[object] = set()
    parent: Dict[object, Tuple[Optional[object], str]] = {}
    graph: Dict[object, List[Tuple[str, object]]] = {}
    queue: deque[object] = deque()
    transitions_count = 0

    for init in initial_states:
        if init not in visited:
            visited.add(init)
            parent[init] = (None, "INIT")
            queue.append(init)

    def reconstruct(state: object) -> Tuple[str, ...]:
        trace: List[str] = []
        cur: Optional[object] = state
        while cur is not None:
            prev, action = parent[cur]
            trace.append(f"{action} -> {cur}")
            cur = prev
        trace.reverse()
        return tuple(trace)

    while queue:
        state = queue.popleft()
        violation = safety_fn(state)
        if violation is not None:
            return ModelResult(
                name=name,
                states_explored=len(visited),
                transitions_explored=transitions_count,
                passed=False,
                violated_invariant=violation,
                counterexample=reconstruct(state),
            )
        edges: List[Tuple[str, object]] = []
        for action, nxt in transitions_fn(state):
            transitions_count += 1
            edges.append((action, nxt))
            if nxt not in visited:
                visited.add(nxt)
                parent[nxt] = (state, action)
                queue.append(nxt)
        graph[state] = edges

    if liveness_fn is not None:
        live_violation = liveness_fn(visited, graph)
        if live_violation is not None:
            inv_name, bad_state = live_violation
            return ModelResult(
                name=name,
                states_explored=len(visited),
                transitions_explored=transitions_count,
                passed=False,
                violated_invariant=inv_name,
                counterexample=reconstruct(bad_state),
            )

    return ModelResult(
        name=name,
        states_explored=len(visited),
        transitions_explored=transitions_count,
        passed=True,
    )


# ---------------------------------------------------------------------------
# Model 1: LicenseManager Commit / Replay / UncertainCommit / Failover
# ---------------------------------------------------------------------------
# Journal entry: (deployment_id, version, payload_tag, activated)
# Node state: (dep, applied_ver, activated, uncertain_ver, uncertain_tag, pending_ver, pending_tag, complete)
def check_license_manager(
    bug_same_as_only: bool = False,
    bug_no_clear_uncertain_on_promotion: bool = False,
) -> ModelResult:
    MAX_VER = 3

    def node_apply(node: tuple, entry: tuple) -> tuple:
        dep, ver, act, unc_v, unc_t, pend_v, pend_t, _ = node
        e_dep, e_ver, e_tag, e_act = entry
        reset = e_dep != dep
        if reset:
            # Only INITIALIZE (ver==1) resets foreign deployment
            if e_ver != 1:
                return node
            dep = e_dep
            ver = 0
            act = False
        else:
            if e_ver <= ver:
                return node
            if act and not e_act:
                return node

        if bug_same_as_only:
            clears_unc = unc_v == 0 or reset or (e_ver == unc_v and e_tag == unc_t)
            clears_pend = pend_v == 0 or reset or (e_ver == pend_v and e_tag == pend_t)
        else:
            clears_unc = unc_v == 0 or reset or (e_ver == unc_v and e_tag == unc_t) or e_ver >= unc_v
            clears_pend = pend_v == 0 or reset or (e_ver == pend_v and e_tag == pend_t) or e_ver >= pend_v

        next_unc_v, next_unc_t = (0, 0) if clears_unc else (unc_v, unc_t)
        next_pend_v, next_pend_t = (0, 0) if clears_pend else (pend_v, pend_t)
        complete = (next_unc_v == 0) and (next_pend_v == 0)
        return (dep, e_ver, e_act, next_unc_v, next_unc_t, next_pend_v, next_pend_t, complete)

    # Initial: deployment 1, version 1 committed & applied on both FE0 (leader) and FE1
    init_journal = ((1, 1, 1, False),)
    init_node = (1, 1, False, 0, 0, 0, 0, True)
    # State: (leader_idx, journal_tuple, node0, node1)
    initial = (0, init_journal, init_node, init_node)

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        leader, journal, n0, n1 = state
        nodes = [n0, n1]
        l_node = nodes[leader]
        l_dep, l_ver, l_act, l_unc_v, _, l_pend_v, _, _ = l_node

        # Leader commits next version if not blocked and below MAX_VER
        if l_unc_v == 0 and l_pend_v == 0 and l_ver < MAX_VER:
            next_v = l_ver + 1
            # Ensure journal does not already have (l_dep, next_v)
            if all(not (e[0] == l_dep and e[1] == next_v) for e in journal):
                for tag in (1, 2):
                    next_act = l_act or (tag == 2)
                    entry = (l_dep, next_v, tag, next_act)
                    # Case A: durable commit + local apply succeeds
                    new_journal = journal + (entry,)
                    new_nodes = list(nodes)
                    new_nodes[leader] = node_apply(l_node, entry)
                    yield (f"COMMIT_OK(fe{leader},v={next_v},t={tag})",
                           (leader, new_journal, new_nodes[0], new_nodes[1]))
                    # Case B: journal committed, but timed out before ack -> uncertainCommit set
                    new_nodes_u = list(nodes)
                    new_nodes_u[leader] = (l_dep, l_ver, l_act, next_v, tag, 0, 0, False)
                    yield (f"COMMIT_UNCERTAIN_COMMITTED(fe{leader},v={next_v},t={tag})",
                           (leader, new_journal, new_nodes_u[0], new_nodes_u[1]))
                    # Case C: journal failed/aborted after timeout -> uncertainCommit set, journal unchanged
                    yield (f"COMMIT_UNCERTAIN_ABORTED(fe{leader},v={next_v},t={tag})",
                           (leader, journal, new_nodes_u[0], new_nodes_u[1]))
                    # Case D: journal committed, local apply failed -> committedPendingApply set
                    new_nodes_p = list(nodes)
                    new_nodes_p[leader] = (l_dep, l_ver, l_act, 0, 0, next_v, tag, False)
                    yield (f"COMMIT_PENDING_APPLY(fe{leader},v={next_v},t={tag})",
                           (leader, new_journal, new_nodes_p[0], new_nodes_p[1]))

        # Any node replays any journal entry (including out-of-order / gap-tolerant replay)
        for idx in (0, 1):
            for entry in journal:
                updated = node_apply(nodes[idx], entry)
                if updated != nodes[idx]:
                    new_nodes = list(nodes)
                    new_nodes[idx] = updated
                    yield (f"REPLAY(fe{idx},v={entry[1]},t={entry[2]})",
                           (leader, journal, new_nodes[0], new_nodes[1]))

        # Failover to other FE after BDBJE replays full committed journal tail on the promoted node.
        # On promotion into a fresh term, any still-unreplayed pre-promotion uncertainCommit was never
        # committed to the quorum tail and is cleared in onMasterStart().
        other = 1 - leader
        latest = journal[-1]
        if nodes[other][0] == latest[0] and nodes[other][1] == latest[1]:
            promoted = nodes[other]
            if not bug_no_clear_uncertain_on_promotion and promoted[3] != 0:
                p_dep, p_ver, p_act, _, _, p_pend_v, p_pend_t, _ = promoted
                promoted = (p_dep, p_ver, p_act, 0, 0, p_pend_v, p_pend_t, p_pend_v == 0)
            new_nodes = list(nodes)
            new_nodes[other] = promoted
            if promoted[7]:
                yield (f"FAILOVER(to=fe{other})", (other, journal, new_nodes[0], new_nodes[1]))

    def safety(state: tuple) -> Optional[str]:
        _, journal, n0, n1 = state
        # S2: Unique (deployment, version) in journal
        seen_dv: Set[Tuple[int, int]] = set()
        for dep, ver, _, _ in journal:
            if (dep, ver) in seen_dv:
                return "S2_DUPLICATE_JOURNAL_VERSION"
            seen_dv.add((dep, ver))
        # S1: Every node's applied version <= max journal version of its deployment
        for idx, n in enumerate((n0, n1)):
            dep, ver, _, unc_v, _, pend_v, _, complete = n
            if complete and (unc_v != 0 or pend_v != 0):
                return f"S1_COMPLETE_WHILE_BLOCKED_FE{idx}"
            max_j = max((e[1] for e in journal if e[0] == dep), default=0)
            if ver > max_j:
                return f"S1_APPLIED_AHEAD_OF_JOURNAL_FE{idx}"
        return None

    def liveness(visited: Set[object], graph: Dict[object, List[Tuple[str, object]]]) -> Optional[Tuple[str, object]]:
        # L1: From EVERY reachable state where some node is blocked (complete == False) and
        # the cluster can still advance (or replay committed entries), there MUST exist a path
        # to a state where both nodes are complete == True (unless journal already at MAX_VER
        # with an aborted uncertainCommit at MAX_VER+1, where we allow one more commit in real life).
        # Compute reverse reachability from all fully-recovered states (n0.complete and n1.complete).
        good: Set[object] = {s for s in visited if s[2][7] and s[3][7]}
        rev: Dict[object, List[object]] = {s: [] for s in visited}
        for u, edges in graph.items():
            for _, v in edges:
                rev[v].append(u)
        can_recover: Set[object] = set(good)
        q = deque(good)
        while q:
            cur = q.popleft()
            for prev in rev[cur]:
                if prev not in can_recover:
                    can_recover.add(prev)
                    q.append(prev)
        for s in visited:
            if s not in can_recover:
                # Exclude artificial MAX_VER boundary where leader aborted at MAX_VER and cannot commit MAX_VER+1
                _, journal, n0, n1 = s
                max_j = max(e[1] for e in journal)
                if max_j == MAX_VER and any((not n[7]) and n[3] == MAX_VER for n in (n0, n1)):
                    # Even here, if the SAME version was committed by another leader with a DIFFERENT tag,
                    # bug_same_as_only traps it permanently regardless of MAX_VER!
                    has_diff_tag_committed = any(
                        (not n[7]) and n[3] > 0 and any(e[1] == n[3] and e[2] != n[4] for e in journal)
                        for n in (n0, n1)
                    )
                    if not has_diff_tag_committed:
                        continue
                return ("L1_PERMANENT_LICENSE_NOT_READY_TRAP", s)
        return None

    tag = "LicenseManager"
    if bug_same_as_only:
        tag += "(bug_same_as_only)"
    if bug_no_clear_uncertain_on_promotion:
        tag += "(bug_no_clear_uncertain_on_promotion)"
    return run_bfs(
        tag,
        [initial],
        transitions,
        safety,
        liveness,
    )


# ---------------------------------------------------------------------------
# Model 2: LicenseClock Multi-Node Failover, Repair Epoch & Pending Promotion
# ---------------------------------------------------------------------------
# Discrete time units (0..6). Startup wall jump = +4 (future RTC).
# Pending certificate becomes valid at t=4 (future renewal).
# State: (epoch, committed_hw, active_valid_from, pending_promoted,
#         leader_confirmed, leader_admission, leader_settled, leader_pending_gen,
#         follower_confirmed, follower_admission, follower_wall_rogue,
#         inflight_agree_gen)
def check_license_clock(
    bug_inverted_fresh_anchor: bool = False,
    bug_promote_with_admission: bool = False,
    bug_stale_peer_agree: bool = False,
) -> ModelResult:
    # Real time is t=1; future pending renewal starts at t=4; rogue wall clock is at t=5.
    # Initial: epoch=0, hw=1, active_valid_from=0, pending_promoted=False
    # Leader starts at t=1 (settled=False with unconfirmed boot wall=5 -> admission=5, confirmed=1)
    # Follower has confirmed=1, admission=1, rogue wall=5
    initial = (
        0,      # epoch
        1,      # committed_hw
        False,  # pending_promoted (prematurely promoted at real time < 4!)
        1,      # leader_confirmed
        5,      # leader_admission (startup candidate wall=5, unconfirmed)
        False,  # leader_settled
        1,      # leader_pending_gen (current forward candidate generation)
        1,      # follower_confirmed
        1,      # follower_admission
        True,   # follower_wall_rogue (wall=5 while real time=1)
        0,      # inflight_agree_gen (0 = none; >0 = async AGREE probe started for that gen)
    )

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        (epoch, hw, promoted, l_conf, l_adm, l_settled, l_pgen,
         f_conf, f_adm, f_rogue, inflight_gen) = state

        # 1. Maintenance tries to promote pending certificate (valid_from=4)
        promo_time = l_adm if bug_promote_with_admission else l_conf
        if not promoted and promo_time >= 4:
            yield ("PROMOTE_PENDING", (
                epoch, hw, True, l_conf, l_adm, l_settled, l_pgen,
                f_conf, f_adm, f_rogue, inflight_gen))

        # 2. Monotonic tick (+1) up to t=2 (real time never reaches 4 in this scenario)
        if l_conf < 2:
            nl_conf = l_conf + 1
            nl_adm = max(l_adm, nl_conf)
            yield ("LEADER_TICK", (
                epoch, max(hw, nl_conf), promoted, nl_conf, nl_adm, l_settled, l_pgen,
                max(f_conf, max(hw, nl_conf)), max(f_adm, max(hw, nl_conf)), f_rogue, inflight_gen))

        # 3. Start async peer AGREE probe for current pending generation
        if inflight_gen == 0 and l_pgen < 2:
            yield ("START_PEER_PROBE", (
                epoch, hw, promoted, l_conf, l_adm, l_settled, l_pgen,
                f_conf, f_adm, f_rogue, l_pgen))

        # 4. Forward candidate changes (new rogue jump creates gen=2 at wall=6)
        if l_pgen == 1:
            yield ("NEW_FORWARD_CANDIDATE", (
                epoch, hw, promoted, l_conf, max(l_adm, 6), l_settled, 2,
                f_conf, f_adm, f_rogue, inflight_gen))

        # 5. Async peer AGREE verdict returns
        if inflight_gen > 0:
            if bug_stale_peer_agree or inflight_gen == l_pgen:
                # Only if candidate was gen==2 (rogue jump) does stale AGREE confirm jump to 6!
                new_conf = 6 if l_pgen == 2 else l_conf
                yield ("PEER_AGREE_ARRIVES", (
                    epoch, max(hw, new_conf), promoted, new_conf, max(l_adm, new_conf),
                    True, l_pgen, f_conf, f_adm, f_rogue, 0))
            else:
                # Stale verdict discarded safely
                yield ("PEER_AGREE_STALE_DROPPED", (
                    epoch, hw, promoted, l_conf, l_adm, l_settled, l_pgen,
                    f_conf, f_adm, f_rogue, 0))

        # 6. Clock repair ticket commits epoch + 1 with corrected_time = 1
        if epoch == 0:
            corrected = 1
            new_epoch = 1
            # Leader resets to corrected=1
            nl_conf = corrected
            nl_adm = corrected
            # Follower applies repair epoch with its rogue wall=5
            f_wall = 5 if f_rogue else 1
            if bug_inverted_fresh_anchor:
                # Historical bug: startup=False took max(wall, corrected) -> poisoned!
                nf_conf = max(f_wall, corrected)
                nf_adm = nf_conf
            else:
                # Fixed: repair epoch strictly ignores local wall clock
                nf_conf = corrected
                nf_adm = corrected
            yield ("CLOCK_REPAIR_EPOCH_1", (
                new_epoch, corrected, promoted, nl_conf, nl_adm, True, l_pgen,
                nf_conf, nf_adm, f_rogue, 0))

        # 7. Failover after repair: follower becomes leader and writes watermark
        if epoch == 1 and f_conf > hw:
            yield ("FAILOVER_FOLLOWER_WRITES_WATERMARK", (
                epoch, f_conf, promoted, f_conf, f_adm, True, l_pgen,
                l_conf, l_adm, f_rogue, 0))

    def safety(state: tuple) -> Optional[str]:
        (epoch, hw, promoted, l_conf, l_adm, _, _, f_conf, f_adm, _, _) = state
        if l_adm < l_conf or f_adm < f_conf:
            return "C2_ADMISSION_BELOW_CONFIRMED"
        if promoted:
            return "C3_UNCONFIRMED_BOOT_CLOCK_PROMOTED_FUTURE_PENDING"
        if hw >= 4:
            return "C3_UNCONFIRMED_JUMP_ENTERED_PERSISTED_WATERMARK"
        if epoch >= 1 and (f_conf > 2 or hw > 2):
            return "C4_ROGUE_FOLLOWER_CONTAMINATED_REPAIR_EPOCH"
        return None

    tag = "LicenseClock"
    if bug_inverted_fresh_anchor:
        tag += "(bug_inverted_fresh_anchor)"
    if bug_promote_with_admission:
        tag += "(bug_promote_with_admission)"
    if bug_stale_peer_agree:
        tag += "(bug_stale_peer_agree)"
    return run_bfs(tag, [initial], transitions, safety)


# ---------------------------------------------------------------------------
# Model 3: MetaJsonHeader 4.1 Two-Phase Image Gate Upgrade Protocol
# ---------------------------------------------------------------------------
# Node binaries: 'L' (legacy MassDB 4.0.5), 'U' (upgraded with header gate)
# Image gate on disk: 'NONE', 'LEGACY_141', 'HEADER_V1'
# State: (bins_tuple_len3, license_active, loaded_header_gate, mode, last_image_gate)
def check_meta_header_gate(bug_skip_peer_probe: bool = False) -> ModelResult:
    def can_read(binary: str, gate: str) -> bool:
        if gate == "NONE":
            return True
        if binary == "UPSTREAM_405":
            return False  # Upstream rejects both LEGACY_141 (>140) and HEADER_V1 (strict Jackson unknown field)
        if binary == "L":
            return gate == "LEGACY_141"
        return True  # 'U' reads NONE, LEGACY_141, HEADER_V1

    def resolve_gate(bins: tuple, lic_active: bool, loaded_hdr: bool, mode: str) -> str:
        if not lic_active:
            return "NONE"
        if mode == "header":
            return "HEADER_V1"
        if mode == "legacy":
            return "LEGACY_141"
        # mode == 'auto'
        if loaded_hdr:
            return "HEADER_V1"
        if bug_skip_peer_probe or all(b == "U" for b in bins):
            return "HEADER_V1"
        return "LEGACY_141"

    # Initial: 3-node legacy licensed cluster, or fresh upgraded cluster
    initials = [
        (("L", "L", "L"), True, False, "auto", "LEGACY_141"),
        (("U", "U", "U"), False, False, "auto", "NONE"),
    ]

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        bins, lic_active, loaded_hdr, mode, last_img = state
        # 1. Rolling upgrade one FE from L -> U
        for i in range(len(bins)):
            if bins[i] == "L":
                nb = list(bins)
                nb[i] = "U"
                yield (f"UPGRADE_FE{i}", (tuple(nb), lic_active, loaded_hdr, mode, last_img))
        # 2. Activate license once at least all nodes are MassDB (L or U)
        if not lic_active:
            yield ("ACTIVATE_LICENSE", (bins, True, loaded_hdr, mode, last_img))
        # 3. Checkpoint written by an upgraded Master (exists if any 'U' in bins)
        if "U" in bins:
            next_gate = resolve_gate(bins, lic_active, loaded_hdr, mode)
            next_loaded_hdr = loaded_hdr or (next_gate == "HEADER_V1")
            if next_gate != last_img or next_loaded_hdr != loaded_hdr:
                yield (f"CHECKPOINT({next_gate})", (bins, lic_active, next_loaded_hdr, mode, next_gate))

    def safety(state: tuple) -> Optional[str]:
        bins, lic_active, loaded_hdr, mode, last_img = state
        # I1: Unmodified upstream 4.0.5 must NEVER accept a license-bearing image
        if lic_active and last_img != "NONE" and can_read("UPSTREAM_405", last_img):
            return "I1_UPSTREAM_ACCEPTED_LICENSE_IMAGE"
        # I2: Every currently running FE in the rolling-upgrade cluster must be able to read last_img
        for idx, b in enumerate(bins):
            if not can_read(b, last_img):
                return f"I2_ROLLING_UPGRADE_FE{idx}_{b}_CANNOT_READ_{last_img}"
        # I3: Once loaded_hdr is True in auto mode, must never regress to LEGACY_141
        if mode == "auto" and loaded_hdr and last_img == "LEGACY_141":
            return "I3_REGRESSED_FROM_HEADER_TO_141"
        return None

    return run_bfs(
        "MetaHeaderGate(bug_skip_peer_probe)" if bug_skip_peer_probe else "MetaHeaderGate",
        initials,
        transitions,
        safety,
    )


# ---------------------------------------------------------------------------
# Model 4: Env.StorageMediumMapCache Generation Fence & Expired SSD Transition
# ---------------------------------------------------------------------------
# Partition p1 starts SSD(expired=True), p2 starts SSD(expired=False).
# State: (p1_med, p2_med, gen, cache_meds_or_None, collector_state, sync_state)
# collector_state: None | ('SCANNED', start_gen, snap_p1, snap_p2, p1_was_expired)
def check_storage_medium_cache(bug_no_invalidate_on_mutated: bool = False) -> ModelResult:
    MAX_GEN = 3
    initial = ("SSD", "SSD", 0, None, None)

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        p1, p2, gen, cache, collector = state

        # 1. ALTER p2 -> HDD (unrelated partition alters medium, bumps gen, clears cache)
        if p2 == "SSD" and gen < MAX_GEN:
            yield ("ALTER_P2_HDD", (p1, "HDD", gen + 1, None, collector))

        # 2. ALTER p1 -> HDD explicitly (bumps gen, clears cache)
        if p1 == "SSD" and gen < MAX_GEN:
            yield ("ALTER_P1_HDD", ("HDD", p2, gen + 1, None, collector))

        # 3. Sync reader populates cache when cache is None (captures current p1, p2 cleanly, assuming tryWriteLock timed out on p1)
        if cache is None:
            yield ("SYNC_CACHE_FILL_TRYLOCK_MISS", (p1, p2, gen, (p1, p2), collector))

        # 4. PartitionInfoCollector starts scan at current gen
        if collector is None:
            p1_expired = (p1 == "SSD")
            yield ("COLLECTOR_SCAN", (p1, p2, gen, cache, (gen, p1, p2, p1_expired)))

        # 5. PartitionInfoCollector finishes applyExpiredStorageMediumTransitions + publish
        if collector is not None:
            c_gen, c_p1, c_p2, c_p1_exp = collector
            mutated = False
            next_p1 = p1
            out_p1 = c_p1
            if c_p1_exp and p1 == "SSD":
                next_p1 = "HDD"
                out_p1 = "HDD"
                mutated = True
            elif c_p1_exp:
                out_p1 = p1  # re-checked under writeLock
            if gen == c_gen:
                new_cache: Optional[Tuple[str, str]] = (out_p1, c_p2)
                new_gen = gen
            else:
                if (not bug_no_invalidate_on_mutated) and mutated:
                    new_cache = None
                    new_gen = min(MAX_GEN, gen + 1)
                else:
                    new_cache = cache
                    new_gen = gen
            yield ("COLLECTOR_PUBLISH", (next_p1, p2, new_gen, new_cache, None))

    def safety(state: tuple) -> Optional[str]:
        p1, p2, _, cache, _ = state
        if cache is not None:
            # M1: Cache must NEVER disagree with true committed medium of p2 (after ALTER)
            if cache[1] != p2:
                return "M1_STALE_ALTER_OVERWROTE_CACHE"
            # M2: Cache must NEVER hold stale SSD for p1 after p1 transitioned to HDD
            if p1 == "HDD" and cache[0] == "SSD":
                return "M2_STALE_EXPIRED_SSD_LINGERED_IN_CACHE"
        return None

    return run_bfs(
        "StorageMediumCache(bug_no_invalidate_on_mutated)" if bug_no_invalidate_on_mutated else "StorageMediumCache",
        [initial],
        transitions,
        safety,
    )


# ---------------------------------------------------------------------------
# Model 5: ReportHandler Sharded Queue & Version Monotonicity
# ---------------------------------------------------------------------------
# Single backend key (beId=-1, TABLET), queue capacity=1, versions in {1, 2, 3}.
# State: (map_has_key, map_ver, queue_has_key, max_seen_ver, last_consumed_ver)
def check_report_handler(
    bug_orphan_on_interrupt: bool = False,
    bug_no_version_monotonicity: bool = False,
) -> ModelResult:
    initial = (False, 0, False, 0, 0)

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        in_map, map_ver, in_q, max_enqueued_ver, last_consumed = state
        for v in (1, 2, 3):
            if not in_map:
                # Normal enqueue
                yield (f"ENQUEUE(v={v})", (True, v, True, max(max_enqueued_ver, v), last_consumed))
                # Interrupted during enqueue
                if bug_orphan_on_interrupt:
                    # Old bug: reportTasks.put() before queue.put() -> key left orphaned in map!
                    yield (f"ENQUEUE_INTERRUPTED(v={v})", (True, v, False, max_enqueued_ver, last_consumed))
                else:
                    # Fixed: non-blocking offer() inside lock; failed offer does not leave map entry
                    yield (f"ENQUEUE_OFFER_FAILED(v={v})", state)
            else:
                # Key already queued -> coalesce
                if bug_no_version_monotonicity:
                    yield (f"COALESCE(v={v})", (True, v, in_q, max_enqueued_ver, last_consumed))
                else:
                    if v >= map_ver:
                        yield (f"COALESCE(v={v})", (True, v, in_q, max(max_enqueued_ver, v), last_consumed))
        # Worker consumes from queue (resets while-queued watermark; tabletReport enforces backend version check)
        if in_q:
            yield ("WORKER_CONSUME", (False, 0, False, 0, max(last_consumed, map_ver)))

    def safety(state: tuple) -> Optional[str]:
        in_map, map_ver, in_q, max_enqueued_ver, _ = state
        # R1: Zero orphan keys in reportTasks
        if in_map != in_q:
            return "R1_ORPHAN_KEY_STARVATION"
        # R2: Queued version must never regress below highest version accepted while queued
        if in_map and map_ver < max_enqueued_ver:
            return "R2_OLDER_REPORT_VERSION_OVERWROTE_NEWER"
        return None

    tag = "ReportHandler"
    if bug_orphan_on_interrupt:
        tag += "(bug_orphan_on_interrupt)"
    if bug_no_version_monotonicity:
        tag += "(bug_no_version_monotonicity)"
    return run_bfs(tag, [initial], transitions, safety)


# ---------------------------------------------------------------------------
# Model 6: MySQLJdbcExecutor Session Escape Negotiation & Transparent Reconnect
# ---------------------------------------------------------------------------
# State: (server_kind, transparent_reconnect, ds_cache, conn_cached, server_escaped, probe_count, last_read_escaped)
def check_mysql_jdbc_session(bug_ignore_transparent_reconnect: bool = False) -> ModelResult:
    initials = [
        ("MASSDB", False, None, False, False, 0, None),
        ("MASSDB", True, None, False, False, 0, None),
        ("MYSQL", False, None, False, False, 0, None),
        ("MYSQL", True, None, False, False, 0, None),
    ]

    def transitions(state: tuple) -> Iterable[Tuple[str, tuple]]:
        srv, trec, ds_cache, conn_cached, srv_esc, probes, _ = state
        if probes >= 3:
            return

        # 1. Execute READ query on this pooled physical connection
        if ds_cache is False:
            yield ("READ_CACHED_UNSUPPORTED", (srv, trec, False, conn_cached, srv_esc, probes, srv_esc))
        elif (bug_ignore_transparent_reconnect or not trec) and conn_cached:
            yield ("READ_CACHED_CONN", (srv, trec, ds_cache, True, srv_esc, probes, srv_esc))
        else:
            # Sends SET SESSION enable_mysql_nested_string_json_escape = true
            if srv == "MASSDB":
                new_conn_cached = True if (bug_ignore_transparent_reconnect or not trec) else False
                yield ("READ_SET_SESSION_OK", (srv, trec, True, new_conn_cached, True, probes + 1, True))
            else:
                yield ("READ_SET_SESSION_UNSUPPORTED", (srv, trec, False, False, False, probes + 1, False))

        # 2. Server restarts / transparent reconnect resets server session state
        if trec and srv_esc:
            # Transparent reconnect keeps SAME physical Connection object (conn_cached unchanged!)
            yield ("TRANSPARENT_RECONNECT", (srv, trec, ds_cache, conn_cached, False, probes, None))
        elif (not trec) and srv_esc:
            # Non-transparent reconnect discards physical Connection -> new Connection (conn_cached=False)
            yield ("NEW_PHYSICAL_CONN", (srv, trec, ds_cache, False, False, probes, None))

    def safety(state: tuple) -> Optional[str]:
        srv, _, _, _, _, probes, last_read_esc = state
        # J1: On MassDB, EVERY completed READ must execute with server-side JSON escaping enabled
        if srv == "MASSDB" and last_read_esc is False:
            return "J1_MASSDB_READ_WITHOUT_JSON_ESCAPE_AFTER_RECONNECT"
        # J2: On plain MySQL, at most 1 probe statement is ever emitted per datasource
        if srv == "MYSQL" and probes > 1:
            return "J2_PLAIN_MYSQL_EXCESSIVE_PROBES"
        return None

    return run_bfs(
        "MySQLJdbcSession(bug_ignore_transparent_reconnect)"
        if bug_ignore_transparent_reconnect else "MySQLJdbcSession",
        initials,
        transitions,
        safety,
    )


def run_all_fixed_models() -> List[ModelResult]:
    return [
        check_license_manager(),
        check_license_clock(),
        check_meta_header_gate(),
        check_storage_medium_cache(),
        check_report_handler(),
        check_mysql_jdbc_session(),
    ]


def run_all_counterexample_mutations() -> List[ModelResult]:
    return [
        check_license_manager(bug_same_as_only=True),
        check_license_manager(bug_no_clear_uncertain_on_promotion=True),
        check_license_clock(bug_inverted_fresh_anchor=True),
        check_license_clock(bug_promote_with_admission=True),
        check_license_clock(bug_stale_peer_agree=True),
        check_meta_header_gate(bug_skip_peer_probe=True),
        check_storage_medium_cache(bug_no_invalidate_on_mutated=True),
        check_report_handler(bug_orphan_on_interrupt=True),
        check_report_handler(bug_no_version_monotonicity=True),
        check_mysql_jdbc_session(bug_ignore_transparent_reconnect=True),
    ]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    parser.add_argument(
        "--check-counterexamples",
        action="store_true",
        help="Also verify that every historical bug mutation yields a counterexample",
    )
    args = parser.parse_args(argv)

    fixed_results = run_all_fixed_models()
    mutation_results = run_all_counterexample_mutations() if args.check_counterexamples else []

    ok = all(r.passed for r in fixed_results) and all(not r.passed for r in mutation_results)

    if args.json:
        payload = {
            "fixed": [r.__dict__ for r in fixed_results],
            "counterexamples": [r.__dict__ for r in mutation_results],
            "all_verified": ok,
        }
        print(json.dumps(payload, indent=2))
    else:
        print("=== Formal Bounded State-Space Model Checking (Fixed Protocols) ===")
        for r in fixed_results:
            status = "PROVED" if r.passed else f"FAILED({r.violated_invariant})"
            print(f"  [{status}] {r.name}: {r.states_explored} reachable states, {r.transitions_explored} transitions")
            if not r.passed:
                for step in r.counterexample:
                    print(f"      {step}")
        if mutation_results:
            print("=== Non-Vacuity Verification (Pre-Fix Bug Counterexamples) ===")
            for r in mutation_results:
                status = "COUNTEREXAMPLE_FOUND" if not r.passed else "UNEXPECTED_PASS"
                print(
                    f"  [{status}] {r.name}: violated={r.violated_invariant} "
                    f"(trace_len={len(r.counterexample)}, states={r.states_explored})"
                )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
