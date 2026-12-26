#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ANTSDR-E310 Single-Board Classic Bluetooth BR/EDR Real-Time Hopping Tracker (Stage 5D):
  - Exact Bluetooth Core Spec Vol 2 Part B Section 2.6 Connection Hop Kernel
    (79-ch Basic + AFH remapping + Same-Channel Slave rule)
  - 2-Profile (48-ch: 2422/2462 MHz) band-switching hysteresis
    hysteresis sub-band selector matching firmware `pfb_hop_tracker.c`
  - Vectorized NumPy CLK[27:7] solver (~0.3 s across all 2,097,152 states!)
  - Instant FHS lock + LMP_set_AFH parser + Stateful Live Acquisition/Tracking Session
"""

import argparse
import math
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

from bt_bredr_decoder import (
    auto_recover_uap_and_clk,
    bt_hec_crc8,
    bt_whiten,
    bytes_to_bits_lsb,
    decode_fhs_payload,
    decode_pfbr_frame,
    fec13_decode,
)

BT_SLOT_NS = 625_000
CLK27_MASK = (1 << 27) - 1
NEW_CONNECTION_TO = 32  # Core Vol 2 Part B, Appendix B.1.5, slots
FULL_AFH_MAP = (1 << 79) - 1

BANK79 = tuple([2 * i for i in range(40)] + [2 * i + 1 for i in range(39)])
BANK79_ARR = np.array(BANK79, dtype=np.uint32)

# Core Spec Vol 2 Part B Table 2.1 PERM5 butterfly control bits (P13 .. P0)
PERM5_BUTTERFLIES = (
    (13, 1, 2),
    (12, 0, 3),
    (11, 1, 3),
    (10, 2, 4),
    ( 9, 0, 3),
    ( 8, 1, 4),
    ( 7, 3, 4),
    ( 6, 0, 2),
    ( 5, 1, 3),
    ( 4, 0, 4),
    ( 3, 3, 4),
    ( 2, 1, 2),
    ( 1, 2, 3),
    ( 0, 0, 1),
)

# (lo_mhz, ch_min, ch_max, hyst_min, hyst_max)
PLAN_48CH = (
    (2422,  0, 41,  0, 41),
    (2462, 40, 78, 40, 78),
)


def afh_map_to_hex(afh_map: int) -> str:
    """Convert 79-bit AFH channel mask integer into 20-char LSB-first hex string."""
    b = bytes((afh_map >> (8 * i)) & 0xFF for i in range(10))
    return b.hex().upper()


def hex_to_afh_map(hex_str: str) -> int:
    """Convert 20-char LSB-first hex string into 79-bit AFH channel mask integer."""
    b = bytes.fromhex(hex_str.strip())
    if len(b) != 10:
        raise ValueError(f"Expected 10 AFH bytes (20 hex chars), got {len(b)}")
    val = 0
    for i, byte in enumerate(b):
        val |= byte << (8 * i)
    return val & FULL_AFH_MAP


def select_profile(plan: Tuple[Tuple[int, int, int, int, int], ...], cur_prof: int, rf_ch: int) -> int:
    if 0 <= cur_prof < len(plan):
        _, _, _, hmin, hmax = plan[cur_prof]
        if hmin <= rf_ch <= hmax:
            return cur_prof
    best = 0
    best_dist = 1000
    for idx, (lo_mhz, _, _, _, _) in enumerate(plan):
        dist = abs(rf_ch - (lo_mhz - 2402))
        if dist < best_dist:
            best_dist = dist
            best = idx
    return best


def select_profile_48ch(cur_prof: int, rf_ch: int) -> int:
    return select_profile(PLAN_48CH, cur_prof, rf_ch)


def bt_hop_connection(
    uap_lap: int,
    clk27_1: int,
    afh_en: bool = False,
    afh_map: int = FULL_AFH_MAP,
) -> int:
    """Exact Bluetooth Core Spec Vol 2 Part B Section 2.6 connection hop kernel."""
    uap_lap &= 0x0FFFFFFF
    clk27_1 &= 0x07FFFFFF
    clk1 = 0 if afh_en else (clk27_1 & 1)
    clk6_2 = (clk27_1 >> 1) & 0x1F
    clk15_7 = (clk27_1 >> 6) & 0x1FF
    clk20_16 = (clk27_1 >> 15) & 0x1F
    clk25_21 = (clk27_1 >> 20) & 0x1F
    clk27_7 = (clk27_1 >> 6) & 0x1FFFFF

    a_val = ((uap_lap >> 23) & 0x1F) ^ clk25_21
    b_val = (uap_lap >> 19) & 0x0F
    c_addr = (
        (((uap_lap >> 8) & 1) << 4)
        | (((uap_lap >> 6) & 1) << 3)
        | (((uap_lap >> 4) & 1) << 2)
        | (((uap_lap >> 2) & 1) << 1)
        | ((uap_lap >> 0) & 1)
    )
    c_val = c_addr ^ clk20_16
    d_val = ((uap_lap >> 10) & 0x1FF) ^ clk15_7
    e_val = (
        (((uap_lap >> 13) & 1) << 6)
        | (((uap_lap >> 11) & 1) << 5)
        | (((uap_lap >> 9) & 1) << 4)
        | (((uap_lap >> 7) & 1) << 3)
        | (((uap_lap >> 5) & 1) << 2)
        | (((uap_lap >> 3) & 1) << 1)
        | ((uap_lap >> 1) & 1)
    )
    f_val = (16 * clk27_7) % 79
    x_val = clk6_2
    y1 = clk1
    y2 = 32 if clk1 else 0

    z = ((x_val + a_val) & 0x1F) ^ b_val
    c_eff = (c_val ^ 0x1F) if y1 else c_val
    p_ctrl = (c_eff << 9) | d_val
    for c_bit, a_bit, b_bit in PERM5_BUTTERFLIES:
        if (p_ctrl >> c_bit) & 1:
            if ((z >> a_bit) ^ (z >> b_bit)) & 1:
                z ^= (1 << a_bit) | (1 << b_bit)
    ch = BANK79[(z + e_val + f_val + y2) % 79]

    if not afh_en:
        return ch
    if (afh_map >> ch) & 1:
        return ch
    used = [c for c in BANK79 if (afh_map >> c) & 1]
    if not used:
        return ch
    f_prime = (16 * clk27_7) % len(used)
    return used[(z + e_val + f_prime + y2) % len(used)]


def bt_hop_page_scan(uap_lap: int, clkn_16_12: int) -> int:
    """Core Spec Vol 2 Part B Section 2.6.4.2 Page / Page Scan 79-ch hop kernel (Y1=0, Y2=0, F=0)."""
    uap_lap &= 0x0FFFFFFF
    x_val = clkn_16_12 & 0x1F
    a_val = (uap_lap >> 23) & 0x1F
    b_val = (uap_lap >> 19) & 0x0F
    c_val = (
        (((uap_lap >> 8) & 1) << 4)
        | (((uap_lap >> 6) & 1) << 3)
        | (((uap_lap >> 4) & 1) << 2)
        | (((uap_lap >> 2) & 1) << 1)
        | ((uap_lap >> 0) & 1)
    )
    d_val = (uap_lap >> 10) & 0x1FF
    e_val = (
        (((uap_lap >> 13) & 1) << 6)
        | (((uap_lap >> 11) & 1) << 5)
        | (((uap_lap >> 9) & 1) << 4)
        | (((uap_lap >> 7) & 1) << 3)
        | (((uap_lap >> 5) & 1) << 2)
        | (((uap_lap >> 3) & 1) << 1)
        | ((uap_lap >> 1) & 1)
    )
    z = ((x_val + a_val) & 0x1F) ^ b_val
    p_ctrl = (c_val << 9) | d_val
    for c_bit, a_bit, b_bit in PERM5_BUTTERFLIES:
        if (p_ctrl >> c_bit) & 1:
            if ((z >> a_bit) ^ (z >> b_bit)) & 1:
                z ^= (1 << a_bit) | (1 << b_bit)
    return BANK79[(z + e_val) % 79]


_IN_MAP_CACHE: Dict[int, np.ndarray] = {}


def _get_in_map_arr(afh_map: int) -> np.ndarray:
    arr = _IN_MAP_CACHE.get(afh_map)
    if arr is None:
        arr = np.array([bool((afh_map >> c) & 1) for c in range(79)], dtype=bool)
        if len(_IN_MAP_CACHE) > 64:
            _IN_MAP_CACHE.clear()
        _IN_MAP_CACHE[afh_map] = arr
    return arr


def bt_hop_connection_vec(
    uap_lap: int,
    clk27_1_arr: np.ndarray,
    afh_en: bool = False,
    afh_map: int = FULL_AFH_MAP,
    used_bank_arr: Optional[np.ndarray] = None,
) -> np.ndarray:
    """Vectorized NumPy Core Spec Section 2.6 connection hop kernel over uint32 CLK27_1 array."""
    uap_lap &= 0x0FFFFFFF
    clk = clk27_1_arr & np.uint32(0x07FFFFFF)

    if afh_en:
        clk1 = None
        y2 = np.uint32(0)
    else:
        clk1 = clk & np.uint32(1)
        y2 = clk1 * np.uint32(32)

    clk6_2 = (clk >> np.uint32(1)) & np.uint32(0x1F)
    clk15_7 = (clk >> np.uint32(6)) & np.uint32(0x1FF)
    clk20_16 = (clk >> np.uint32(15)) & np.uint32(0x1F)
    clk25_21 = (clk >> np.uint32(20)) & np.uint32(0x1F)
    clk27_7 = (clk >> np.uint32(6)) & np.uint32(0x1FFFFF)

    a_const = np.uint32((uap_lap >> 23) & 0x1F)
    b_const = np.uint32((uap_lap >> 19) & 0x0F)
    c_addr = np.uint32(
        (((uap_lap >> 8) & 1) << 4)
        | (((uap_lap >> 6) & 1) << 3)
        | (((uap_lap >> 4) & 1) << 2)
        | (((uap_lap >> 2) & 1) << 1)
        | ((uap_lap >> 0) & 1)
    )
    d_const = np.uint32((uap_lap >> 10) & 0x1FF)
    e_const = np.uint32(
        (((uap_lap >> 13) & 1) << 6)
        | (((uap_lap >> 11) & 1) << 5)
        | (((uap_lap >> 9) & 1) << 4)
        | (((uap_lap >> 7) & 1) << 3)
        | (((uap_lap >> 5) & 1) << 2)
        | (((uap_lap >> 3) & 1) << 1)
        | ((uap_lap >> 1) & 1)
    )

    a_val = a_const ^ clk25_21
    c_val = c_addr ^ clk20_16
    d_val = d_const ^ clk15_7
    f_val = clk27_7 << np.uint32(4)
    f_val %= np.uint32(79)

    z = clk6_2 + a_val
    z &= np.uint32(0x1F)
    z ^= b_const
    if afh_en:
        p_ctrl = c_val
    else:
        p_ctrl = c_val ^ (clk1 * np.uint32(0x1F))
    p_ctrl <<= np.uint32(9)
    p_ctrl |= d_val

    for c_bit, a_bit, b_bit in PERM5_BUTTERFLIES:
        flip = ((z >> a_bit) ^ (z >> b_bit)) & (p_ctrl >> c_bit) & 1
        z ^= (flip << a_bit) | (flip << b_bit)

    idx79 = z + e_const + f_val
    if not afh_en:
        idx79 += y2
    idx79 %= np.uint32(79)
    ch = BANK79_ARR[idx79]

    if not afh_en or used_bank_arr is None or len(used_bank_arr) == 0 or len(used_bank_arr) == 79:
        return ch

    n_used = np.uint32(len(used_bank_arr))
    in_map = _get_in_map_arr(afh_map)
    need_remap = ~in_map[ch]
    if np.any(need_remap):
        f_prime = (clk27_7[need_remap] << np.uint32(4)) % n_used
        idx_u = (z[need_remap] + e_const + f_prime + y2) % n_used
        ch = ch.copy()
        ch[need_remap] = used_bank_arr[idx_u]
    return ch


def _u27(value: int) -> np.uint32:
    """Keep a slot offset inside CLK[27:1]. NumPy 2 rejects np.uint32(negative)."""
    return np.uint32(int(value) & 0x07FFFFFF)


def solve_clk27_vectorized(
    uap: int,
    lap: int,
    obs: List[Tuple[int, int]],
    clk6_1_cands: List[int],
    afh_en: bool = False,
    afh_map: int = FULL_AFH_MAP,
) -> Tuple[int, int, int, float, int]:
    """
    Brute-force all 2,097,152 values of CLK[27:7] in < 0.5 s using NumPy vectorization.
    Returns: (best_clk27_1, best_hits, total_obs, confidence, margin_over_2nd)
    """
    if not obs:
        return 0, 0, 0, 0.0, 0

    uap_lap = ((uap & 0x0F) << 24) | (lap & 0xFFFFFF)
    used_bank_arr = (
        np.array([c for c in BANK79 if (afh_map >> c) & 1], dtype=np.uint32)
        if afh_en
        else None
    )

    # Pick up to 4 anchor observations from distinct Master/Slave pairs
    anchors: List[Tuple[int, int]] = []
    seen_pairs = set()
    for slot_off, rf_ch in obs:
        pair_id = slot_off >> 1
        if pair_id not in seen_pairs:
            seen_pairs.add(pair_id)
            anchors.append((slot_off, rf_ch))
            if len(anchors) == 4:
                break
    if len(anchors) < min(4, len(obs)):
        anchors = obs[:4]

    all_hi = np.arange(1 << 21, dtype=np.uint32) << np.uint32(6)
    chunk_sz = 1 << 17  # 128k entries (512 KB) stays inside CPU L2 cache
    best_clk27_1 = 0
    best_hits = -1
    second_hits = 0

    for c6 in clk6_1_cands:
        base_arr = (all_hi + np.uint32(c6 & 0x3F)) & np.uint32(0x07FFFFFF)
        surv_chunks = []
        a0_off, a0_ch = anchors[0]
        if len(anchors) >= 2:
            a1_off, a1_ch = anchors[1]
            for start in range(0, len(base_arr), chunk_sz):
                blk = base_arr[start : start + chunk_sz]
                p0 = bt_hop_connection_vec(
                    uap_lap, (blk + _u27(a0_off)) & np.uint32(0x07FFFFFF),
                    afh_en=afh_en, afh_map=afh_map, used_bank_arr=used_bank_arr,
                )
                p1 = bt_hop_connection_vec(
                    uap_lap, (blk + _u27(a1_off)) & np.uint32(0x07FFFFFF),
                    afh_en=afh_en, afh_map=afh_map, used_bank_arr=used_bank_arr,
                )
                m = (p0 == a0_ch) | (p1 == a1_ch)
                if np.any(m):
                    surv_chunks.append(blk[m])
        else:
            for start in range(0, len(base_arr), chunk_sz):
                blk = base_arr[start : start + chunk_sz]
                p0 = bt_hop_connection_vec(
                    uap_lap, (blk + _u27(a0_off)) & np.uint32(0x07FFFFFF),
                    afh_en=afh_en, afh_map=afh_map, used_bank_arr=used_bank_arr,
                )
                m = p0 == a0_ch
                if np.any(m):
                    surv_chunks.append(blk[m])

        if not surv_chunks:
            continue
        surv_base = np.concatenate(surv_chunks)
        if len(anchors) >= 4:
            score4 = np.zeros(len(surv_base), dtype=np.uint8)
            for s_off, tgt_ch in anchors:
                s_clk = (surv_base + _u27(s_off)) & np.uint32(0x07FFFFFF)
                pred = bt_hop_connection_vec(
                    uap_lap, s_clk, afh_en=afh_en, afh_map=afh_map, used_bank_arr=used_bank_arr
                )
                score4 += (pred == tgt_ch).astype(np.uint8)
            surv_base = surv_base[score4 >= 2]
            if len(surv_base) == 0:
                continue

        full_score = np.zeros(len(surv_base), dtype=np.int32)
        for s_off, tgt_ch in obs:
            s_clk = (surv_base + _u27(s_off)) & np.uint32(0x07FFFFFF)
            pred = bt_hop_connection_vec(uap_lap, s_clk, afh_en=afh_en, afh_map=afh_map, used_bank_arr=used_bank_arr)
            full_score += (pred == tgt_ch).astype(np.int32)

        order = np.argsort(full_score)[::-1]
        top_score = int(full_score[order[0]])
        top_clk = int(surv_base[order[0]])
        nxt_score = int(full_score[order[1]]) if len(order) > 1 else 0

        if top_score > best_hits:
            second_hits = max(best_hits, nxt_score) if best_hits >= 0 else nxt_score
            best_hits = top_score
            best_clk27_1 = top_clk
        elif top_score > second_hits and top_clk != best_clk27_1:
            second_hits = top_score

        if best_hits >= max(8, int(0.85 * len(obs))) and (best_hits - second_hits) >= 4:
            break

    if best_hits < 0:
        best_hits = 0
    conf = best_hits / float(len(obs))
    margin = max(0, best_hits - second_hits)
    return best_clk27_1, best_hits, len(obs), conf, margin


def parse_lmp_set_afh(pkt: dict) -> Optional[dict]:
    """
    Detect unencrypted LMP_set_AFH (opcode=60) inside decoded BR/EDR ACL payload.
    Returns dict {afh_instant, afh_en, afh_map, afh_map_hex} or None.
    """
    pay = pkt.get("payload_bytes", b"")
    if not pay or not pkt.get("crc_ok", False):
        return None
    rate_code = pkt.get("rate_code", 0)
    hdr_len = 2 if rate_code in (1, 2) or pkt.get("pkt_type_id") in (0xA, 0xB, 0xE, 0xF) else 1
    if len(pay) <= hdr_len:
        return None
    l_ch = pay[0] & 0x03
    if l_ch != 3:  # Must be LMP (LLID=3)
        return None
    body = pay[hdr_len:]
    if len(body) < 16:
        return None
    opcode = (body[0] >> 1) & 0x7F
    if opcode != 60:  # LMP_set_AFH
        return None
    afh_instant = struct.unpack_from("<I", body, 1)[0] & 0x07FFFFFF
    afh_mode = body[5] & 0x01
    map_bytes = body[6:16]
    afh_map = 0
    for i, b in enumerate(map_bytes):
        afh_map |= b << (8 * i)
    afh_map &= FULL_AFH_MAP
    return {
        "afh_instant": afh_instant,
        "afh_en": bool(afh_mode),
        "afh_map": afh_map,
        "afh_map_hex": map_bytes.hex().upper(),
        "used_cnt": bin(afh_map).count("1"),
    }


def _extract_lmp_body(pkt: dict) -> Optional[Tuple[int, bytes]]:
    pay = pkt.get("payload_bytes", b"")
    if not pay or not pkt.get("crc_ok", False):
        return None
    rate_code = pkt.get("rate_code", 0)
    hdr_len = 2 if rate_code in (1, 2) or pkt.get("pkt_type_id") in (0xA, 0xB, 0xE, 0xF) else 1
    if len(pay) <= hdr_len or (pay[0] & 0x03) != 3:
        return None
    length = (int.from_bytes(pay[:hdr_len], "little") >> 3) & (0x1F if hdr_len == 1 else 0x1FF)
    body = pay[hdr_len:hdr_len + length]
    if not body or len(body) != length:
        return None
    return ((body[0] >> 1) & 0x7F), body


def parse_lmp_clkoffset_res(pkt: dict) -> Optional[dict]:
    """Detect LMP_clkoffset_res (opcode=6) inside decoded ACL payload; returns {offset_15b}."""
    res = _extract_lmp_body(pkt)
    if res is None:
        return None
    opcode, body = res
    if opcode != 6 or len(body) != 3:
        return None
    offset_15b = struct.unpack_from("<H", body, 1)[0] & 0x7FFF
    return {"offset_15b": offset_15b}


def parse_lmp_switch_req(pkt: dict) -> Optional[dict]:
    """Detect LMP_switch_req (opcode=19) inside decoded ACL payload; returns {switch_instant_clk27_1}."""
    res = _extract_lmp_body(pkt)
    if res is None:
        return None
    opcode, body = res
    if opcode != 19 or len(body) != 5:
        return None
    # Vol 2 Part C: Switch_Instant already carries the old Central's CLK[27:1].
    instant = struct.unpack_from("<I", body, 1)[0]
    if instant > CLK27_MASK or instant & 1:
        return None
    return {"switch_instant_clk27_1": instant}


def _dedup_slot_obs(
    pkts: List[dict],
    t0_ns: int,
    c0: int,
    max_span_ns: int = 6_000_000_000,
) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]], set]:
    """
    Window observations within +/- max_span_ns of t0_ns (keeping 20 ppm drift < 150 us),
    deduplicate per 625 us slot keeping max-RSSI frame to suppress adjacent-channel splash,
    and return (all_obs, even_obs, all_obs_ch_set).
    """
    win_pkts = [p for p in pkts if abs(int(p["ts_ns"]) - int(t0_ns)) <= max_span_ns]
    if len(win_pkts) < 6:
        win_pkts = pkts

    best_by_slot: Dict[int, Tuple[Tuple[int, int], int]] = {}
    for p in win_pkts:
        ch = int(p.get("rf_ch", -1))
        if not (0 <= ch <= 78):
            continue
        s_off = int(round((int(p["ts_ns"]) - int(t0_ns)) / float(BT_SLOT_NS)))
        rssi = p.get("rssi_raw")
        if rssi is None:
            rssi = p.get("rssi_dbm", -1000)
        key = (1 if p.get("hec_ok") else 0, int(rssi))
        prev = best_by_slot.get(s_off)
        if prev is None or key > prev[0]:
            best_by_slot[s_off] = (key, ch)

    all_obs = [(s_off, ch) for s_off, (_, ch) in sorted(best_by_slot.items())]
    even_obs = [(s_off, ch) for s_off, ch in all_obs if ((c0 + s_off) & 1) == 0]
    obs_chs = {ch for _, ch in all_obs}
    return all_obs, even_obs, obs_chs


def _hop_precompute(uap_lap: int, clk27_1: int) -> Tuple[int, int, int, int]:
    """Precompute afh_map-independent Core Spec fields (unremap_ch, z+e_val, clk27_7, unused) for fast scoring."""
    uap_lap &= 0x0FFFFFFF
    clk = clk27_1 & 0x07FFFFFF
    clk6_2 = (clk >> 1) & 0x1F
    clk15_7 = (clk >> 6) & 0x1FF
    clk20_16 = (clk >> 15) & 0x1F
    clk25_21 = (clk >> 20) & 0x1F
    clk27_7 = (clk >> 6) & 0x1FFFFF

    a_val = ((uap_lap >> 23) & 0x1F) ^ clk25_21
    b_val = (uap_lap >> 19) & 0x0F
    c_addr = (
        (((uap_lap >> 8) & 1) << 4)
        | (((uap_lap >> 6) & 1) << 3)
        | (((uap_lap >> 4) & 1) << 2)
        | (((uap_lap >> 2) & 1) << 1)
        | ((uap_lap >> 0) & 1)
    )
    c_val = c_addr ^ clk20_16
    d_val = ((uap_lap >> 10) & 0x1FF) ^ clk15_7
    e_val = (
        (((uap_lap >> 13) & 1) << 6)
        | (((uap_lap >> 11) & 1) << 5)
        | (((uap_lap >> 9) & 1) << 4)
        | (((uap_lap >> 7) & 1) << 3)
        | (((uap_lap >> 5) & 1) << 2)
        | (((uap_lap >> 3) & 1) << 1)
        | ((uap_lap >> 1) & 1)
    )
    f_val = (16 * clk27_7) % 79
    z = ((clk6_2 + a_val) & 0x1F) ^ b_val
    p_ctrl = (c_val << 9) | d_val
    for c_bit, a_bit, b_bit in PERM5_BUTTERFLIES:
        if (p_ctrl >> c_bit) & 1:
            if ((z >> a_bit) ^ (z >> b_bit)) & 1:
                z ^= (1 << a_bit) | (1 << b_bit)
    unremap_ch = BANK79[(z + e_val + f_val) % 79]
    return unremap_ch, z + e_val, clk27_7, f_val


def infer_and_refine_afh_map(
    uap_lap: int,
    clk27_1: int,
    even_obs: List[Tuple[int, int]],
    obs_chs: set,
) -> Tuple[int, int, int, int]:
    """
    Infer and greedily refine the 79-bit AFH channel map from unremapped predictions + observed channels.
    Handles +-48 MHz PFB edge aliases during 2-band sweep and missing quiet channels.
    Returns: (best_afh_map, best_hits, total_even, used_cnt).
    """
    if not even_obs:
        return FULL_AFH_MAP, 0, 0, 79

    pre: List[Tuple[int, int, int, int]] = []
    hit_chs = set()
    miss_pred_chs = set()
    for s_off, obs_ch in even_obs:
        uch, ze, clk27_7, _ = _hop_precompute(uap_lap, (clk27_1 + s_off) & 0x07FFFFFF)
        pre.append((uch, ze, clk27_7, obs_ch))
        if uch == obs_ch:
            hit_chs.add(uch)
        else:
            miss_pred_chs.add(uch)

    unused_sure = miss_pred_chs - hit_chs - obs_chs
    afh_large = FULL_AFH_MAP & ~sum(1 << c for c in unused_sure)
    if bin(afh_large).count("1") < 20:
        afh_large = FULL_AFH_MAP
    afh_small = sum(1 << c for c in obs_chs if 0 <= c <= 78)

    def _score_map(amap: int) -> int:
        used = [c for c in BANK79 if (amap >> c) & 1]
        n_u = len(used)
        if n_u == 0:
            return 0
        hits = 0
        for uch, ze, clk27_7, obs_ch in pre:
            if (amap >> uch) & 1:
                pred = uch
            else:
                pred = used[(ze + ((16 * clk27_7) % n_u)) % n_u]
            if pred == obs_ch:
                hits += 1
        return hits

    # Candidate toggle pool: observed channels (aliases), missed predictions, band-edge neighbors, +-48 MHz mirrors
    cand_set = set(obs_chs) | miss_pred_chs
    for c in obs_chs:
        for d in (-2, -1, 1, 2, 48, -48):
            nc = c + d
            if 0 <= nc <= 78:
                cand_set.add(nc)
    cand_chs = sorted(cand_set)
    ch_counts = Counter(obs_ch for _, _, _, obs_ch in pre)
    n_even = len(even_obs)

    def _refine_seed(seed_map: int) -> Tuple[int, int]:
        cur_map = seed_map
        cur_hits = _score_map(cur_map)
        if cur_hits < n_even:
            for _ in range(16):
                improved = False
                cur_cnt = bin(cur_map).count("1")
                best_flip_map = cur_map
                best_flip_hits = cur_hits
                for ch in cand_chs:
                    is_on = bool((cur_map >> ch) & 1)
                    if is_on and cur_cnt <= 20:
                        continue
                    if (not is_on) and cur_cnt >= 79:
                        continue
                    trial_map = cur_map ^ (1 << ch)
                    th = _score_map(trial_map)
                    if th > best_flip_hits:
                        best_flip_hits = th
                        best_flip_map = trial_map
                        improved = True
                if not improved and cur_cnt == 20 and cur_hits < int(0.90 * n_even):
                    low_on = [c for c in cand_chs if ((cur_map >> c) & 1) and ch_counts.get(c, 0) <= 2]
                    off_cands = [c for c in cand_chs if not ((cur_map >> c) & 1)]
                    for c_off in low_on:
                        base_swap = cur_map ^ (1 << c_off)
                        for c_on in off_cands:
                            trial_map = base_swap | (1 << c_on)
                            th = _score_map(trial_map)
                            if th > best_flip_hits:
                                best_flip_hits = th
                                best_flip_map = trial_map
                                improved = True
                if not improved:
                    break
                cur_map = best_flip_map
                cur_hits = best_flip_hits
                if cur_hits >= n_even:
                    break
        return cur_map, cur_hits

    best_map, best_hits = _refine_seed(afh_large)
    if bin(afh_small).count("1") >= 12 and best_hits < n_even:
        sm_seed = afh_small
        if bin(sm_seed).count("1") < 20:
            # Coupon-collector padding on short captures: prefer adjacent quiet channels not proven unused
            adj = sorted(
                {c + d for c in obs_chs for d in (-1, 1, -2, 2) if 0 <= c + d <= 78 and not ((sm_seed >> (c + d)) & 1)}
            )
            pad_pool = [c for c in adj if c not in miss_pred_chs] + [
                c for c in range(79) if not ((sm_seed >> c) & 1) and c not in miss_pred_chs
            ] + [c for c in range(79) if not ((sm_seed >> c) & 1)]
            for c in pad_pool:
                sm_seed |= 1 << c
                if bin(sm_seed).count("1") >= 20:
                    break
        sm_map, sm_hits = _refine_seed(sm_seed)
        if sm_hits > best_hits:
            best_map, best_hits = sm_map, sm_hits

    if best_hits < n_even:
        bank_pos = {ch: idx for idx, ch in enumerate(BANK79)}

        def _dp_solve_nu(fixed_on_set: set, fixed_off_set: set) -> Tuple[int, int]:
            uncertain_idx = [
                i for i in range(79)
                if BANK79[i] not in fixed_on_set and BANK79[i] not in fixed_off_set
            ]
            n_unc = len(uncertain_idx)
            unc_set_idx = set(uncertain_idx)
            unc_before = [0] * 79
            on_before = [0] * 79
            ub, ob = 0, 0
            for p in range(79):
                unc_before[p] = ub
                on_before[p] = ob
                if p in unc_set_idx:
                    ub += 1
                elif BANK79[p] in fixed_on_set:
                    ob += 1

            min_nu = max(20, len(fixed_on_set))
            max_nu = min(78, 79 - len(fixed_off_set))
            base_map = sum(1 << c for c in fixed_on_set)
            direct_hits = sum(1 for uch, _, _, obs_ch in pre if uch == obs_ch and uch in fixed_on_set)
            remapped_obs = [
                (uch, ze, clk27_7, obs_ch)
                for uch, ze, clk27_7, obs_ch in pre
                if uch != obs_ch and obs_ch in fixed_on_set and uch not in fixed_on_set
            ]
            best_dp_map = base_map if len(fixed_on_set) >= 20 else FULL_AFH_MAP
            best_dp_hits = _score_map(best_dp_map)
            if not remapped_obs:
                return best_dp_map, best_dp_hits

            neg_inf = -(10**9)
            for nu in range(min_nu, max_nu + 1):
                need_add = nu - len(fixed_on_set)
                if need_add < 0 or need_add > n_unc:
                    continue
                if direct_hits + len(remapped_obs) <= best_dp_hits:
                    break
                seg_votes: Dict[Tuple[int, int], int] = {}
                for _, ze, clk27_7, obs_ch in remapped_obs:
                    p_obs = bank_pos[obs_ch]
                    u = unc_before[p_obs]
                    k = (ze + ((16 * clk27_7) % nu)) % nu
                    s_req = k - on_before[p_obs]
                    if 0 <= s_req <= u and s_req <= need_add:
                        key = (u, s_req)
                        seg_votes[key] = seg_votes.get(key, 0) + 1
                if not seg_votes:
                    continue
                dp = [neg_inf] * (need_add + 1)
                dp[0] = seg_votes.get((0, 0), 0)
                choices: List[List[int]] = []
                for u in range(n_unc):
                    nxt = [neg_inf] * (need_add + 1)
                    row_ch = [0] * (need_add + 1)
                    s_max = u if u < need_add else need_add
                    for s in range(s_max + 1):
                        cur_v = dp[s]
                        if cur_v < 0:
                            continue
                        v0 = cur_v + seg_votes.get((u + 1, s), 0)
                        if v0 > nxt[s]:
                            nxt[s] = v0
                            row_ch[s] = 0
                        if s + 1 <= need_add:
                            v1 = cur_v + seg_votes.get((u + 1, s + 1), 0)
                            if v1 > nxt[s + 1]:
                                nxt[s + 1] = v1
                                row_ch[s + 1] = 1
                    dp = nxt
                    choices.append(row_ch)
                if dp[need_add] < 0:
                    continue
                amap = base_map
                s_cur = need_add
                for u in range(n_unc - 1, -1, -1):
                    if choices[u][s_cur]:
                        amap |= 1 << BANK79[uncertain_idx[u]]
                        s_cur -= 1
                th = _score_map(amap)
                if th > best_dp_hits:
                    best_dp_hits = th
                    best_dp_map = amap
                    if best_dp_hits >= n_even:
                        break
            return best_dp_map, best_dp_hits

        fixed_off_1 = miss_pred_chs - obs_chs
        dp_map, dp_hits = _dp_solve_nu(obs_chs, fixed_off_1)
        if dp_hits > best_hits:
            best_map, best_hits = _refine_seed(dp_map)
        if best_hits < n_even and len(obs_chs) > 20:
            freq_obs = {c for c, cnt in ch_counts.items() if cnt >= 2}
            if len(freq_obs) >= 16:
                dp_map2, dp_hits2 = _dp_solve_nu(freq_obs, miss_pred_chs - freq_obs)
                if dp_hits2 > best_hits:
                    best_map, best_hits = _refine_seed(dp_map2)

    used_cnt = bin(best_map).count("1")
    return best_map, best_hits, n_even, used_cnt


def solve_clk27_afh_unremapped_voting(
    uap: int,
    lap: int,
    even_obs: List[Tuple[int, int]],
    clk6_1_cands: List[int],
    _pre_two_probe_done: bool = False,
) -> Tuple[int, int, int, float, int]:
    """
    2-stage unremapped AFH79 voting for small-AFH links (20..45 ch, e.g. iPhone 20-ch AFH)
    where standard 2-anchor filtering misses when both anchors happen to be remapped.
    """
    if len(even_obs) < 6:
        return 0, 0, len(even_obs), 0.0, 0

    uap_lap = ((uap & 0x0F) << 24) | (lap & 0xFFFFFF)
    eval_obs = even_obs[:64]
    # Spread probes across eval_obs so we don't cluster in a single AFH fade
    step = max(1, len(eval_obs) // 16)
    probe_all = eval_obs[::step][:16]
    if len(probe_all) < min(12, len(eval_obs)):
        seen = set(probe_all)
        for item in eval_obs:
            if item not in seen:
                probe_all.append(item)
                seen.add(item)
                if len(probe_all) >= 16:
                    break

    probe_4 = probe_all[2:6] if _pre_two_probe_done and len(probe_all) >= 6 else probe_all[:4]
    all_hi = np.arange(1 << 21, dtype=np.uint32) << np.uint32(6)
    chunk_sz = 1 << 17

    best_clk27_1 = 0
    best_hits = -1
    second_hits = 0

    for c6 in clk6_1_cands:
        base_arr = (all_hi + np.uint32(c6 & 0x3F)) & np.uint32(0x07FFFFFF)
        surv_chunks = []
        for start in range(0, len(base_arr), chunk_sz):
            blk = base_arr[start : start + chunk_sz]
            mask = np.zeros(len(blk), dtype=bool)
            for s_off, tgt_ch in probe_4:
                s_clk = (blk + _u27(s_off)) & np.uint32(0x07FFFFFF)
                mask |= (bt_hop_connection_vec(uap_lap, s_clk, afh_en=True, afh_map=FULL_AFH_MAP) == tgt_ch)
            if np.any(mask):
                surv_chunks.append(blk[mask])

        if not surv_chunks:
            continue
        surv_base = np.concatenate(surv_chunks)

        if len(probe_all) > len(probe_4):
            sc_p = np.zeros(len(surv_base), dtype=np.uint8)
            for s_off, tgt_ch in probe_all:
                s_clk = (surv_base + _u27(s_off)) & np.uint32(0x07FFFFFF)
                sc_p += (bt_hop_connection_vec(uap_lap, s_clk, afh_en=True, afh_map=FULL_AFH_MAP) == tgt_ch).astype(np.uint8)
            min_p = 3 if len(probe_all) >= 10 else 2
            surv_base = surv_base[sc_p >= min_p]
            if len(surv_base) == 0:
                continue

        full_score = np.zeros(len(surv_base), dtype=np.int32)
        for s_off, tgt_ch in eval_obs:
            s_clk = (surv_base + _u27(s_off)) & np.uint32(0x07FFFFFF)
            full_score += (bt_hop_connection_vec(uap_lap, s_clk, afh_en=True, afh_map=FULL_AFH_MAP) == tgt_ch).astype(np.int32)

        order = np.argsort(full_score)[::-1]
        top_score = int(full_score[order[0]])
        top_clk = int(surv_base[order[0]])
        nxt_score = int(full_score[order[1]]) if len(order) > 1 else 0

        if top_score > best_hits:
            second_hits = max(best_hits, nxt_score) if best_hits >= 0 else nxt_score
            best_hits = top_score
            best_clk27_1 = top_clk
        elif top_score > second_hits and top_clk != best_clk27_1:
            second_hits = top_score

        if best_hits >= max(6, int(0.18 * len(eval_obs))) and (best_hits - second_hits) >= 4:
            break

    if best_hits < 0:
        best_hits = 0
    conf = best_hits / float(len(eval_obs))
    margin = max(0, best_hits - second_hits)
    return best_clk27_1, best_hits, len(eval_obs), conf, margin


def _solve_afh_or_basic(
    target_lap: int,
    uap: int,
    c0: int,
    t0_ns: int,
    all_obs: List[Tuple[int, int]],
    even_obs: List[Tuple[int, int]],
    obs_chs: set,
    cands: List[int],
) -> Optional[dict]:
    """
    Unified AFH-first + Basic-79 fallback CLK[27:7] solver using slot-deduplicated Master TX observations.
    1. Fast AFH79 (even slots) -> if conf >= 0.45 & margin >= 4, refine AFH map; if hits >= 6 (or >= 18%) & margin >= 3, test map!
    2. Basic79 fallback (all slots).
    3. Small-AFH 5-probe unremapped voting fallback + greedy AFH map refinement.
    """
    uap_lap = ((uap & 0x0F) << 24) | (target_lap & 0xFFFFFF)
    eval_even = even_obs[:64]

    def _try_afh_lock(clk27: int, margin: int) -> Optional[dict]:
        amap, rhits, rtot, ucnt = infer_and_refine_afh_map(uap_lap, clk27, eval_even, obs_chs)
        rate = rhits / float(max(1, rtot))
        if (rate >= 0.70 and margin >= 2) or (rhits >= 10 and rate >= 0.65 and margin >= 4):
            return {
                "method": f"AFH({ucnt}ch)",
                "lap": target_lap,
                "uap": uap,
                "clk27_1": clk27,
                "ts_anchor_ns": t0_ns,
                "afh_en": True,
                "afh_map": amap,
                "hits": rhits,
                "total": rtot,
                "confidence": rate,
                "margin": margin,
            }
        return None

    # Try primary c6 first across P1 -> P2(obs_afh) -> P3(Basic79) -> P4(4-probe)
    eval_all = all_obs[:64]
    obs_afh_map = sum(1 << c for c in obs_chs if 0 <= c <= 78)
    n_obs_ch = bin(obs_afh_map).count("1")
    fallback_lk: Optional[dict] = None

    for c6_cand in cands:
        single = [c6_cand]
        # Priority 1: Fast 2-anchor AFH79 on even slots (~0.6s)
        if len(eval_even) >= 6:
            aclk, ahits, atot, aconf, amargin = solve_clk27_vectorized(
                uap, target_lap, eval_even, single, afh_en=True, afh_map=FULL_AFH_MAP
            )
            if (aconf >= 0.45 and amargin >= 4) or (ahits >= max(6, int(0.18 * atot)) and amargin >= 3):
                lk = _try_afh_lock(aclk, amargin)
                if lk is not None:
                    if lk["confidence"] >= 0.85 and amargin >= 4:
                        return lk
                    if fallback_lk is None or lk["confidence"] > fallback_lk["confidence"]:
                        fallback_lk = lk

        # Priority 2: Direct passive observed-AFH solve (exact 100% on clean partial AFH maps like 35..60ch)
        if len(eval_even) >= 6 and 20 <= n_obs_ch < 75:
            pclk, phits, ptot, pconf, pmargin = solve_clk27_vectorized(
                uap, target_lap, eval_even, single, afh_en=True, afh_map=obs_afh_map
            )
            if pconf >= 0.70 and pmargin >= 2:
                lk = _try_afh_lock(pclk, pmargin)
                if lk is not None:
                    if lk["confidence"] >= 0.85:
                        return lk
                    if fallback_lk is None or lk["confidence"] > fallback_lk["confidence"]:
                        fallback_lk = lk

        if fallback_lk is not None:
            return fallback_lk

        # Priority 3: Legacy Basic-79 (non-AFH links) on all slots (~0.6s)
        if len(eval_all) >= 6:
            bclk, bhits, btot, bconf, bmargin = solve_clk27_vectorized(
                uap, target_lap, eval_all, single, afh_en=False, afh_map=FULL_AFH_MAP
            )
            if bconf >= 0.75 and bmargin >= 2:
                return {
                    "method": "BASIC79",
                    "lap": target_lap,
                    "uap": uap,
                    "clk27_1": bclk,
                    "ts_anchor_ns": t0_ns,
                    "afh_en": False,
                    "afh_map": FULL_AFH_MAP,
                    "hits": bhits,
                    "total": btot,
                    "confidence": bconf,
                    "margin": bmargin,
                }

        # Priority 4: Small-AFH 4-probe unremapped voting on even slots (20..45 ch, ~1.2s)
        if len(eval_even) >= 6:
            vclk, vhits, vtot, vconf, vmargin = solve_clk27_afh_unremapped_voting(
                uap, target_lap, eval_even, single, _pre_two_probe_done=True
            )
            if vhits >= max(6, int(0.18 * vtot)) and vmargin >= 3:
                lk = _try_afh_lock(vclk, vmargin)
                if lk is not None:
                    return lk

    return None


def solve_from_decoded_packets(
    pkts: List[dict],
    target_lap: int,
    known_uap: Optional[int] = None,
) -> Optional[dict]:
    """
    Recover exact {uap, clk27_1, ts_anchor_ns, afh_en, afh_map, method} for `target_lap`:
      1. Instant lock if a valid CRC-passed FHS for `target_lap` is present.
      2. Otherwise recover UAP + CLK[6:1] + slot grid, deduplicate per slot by RSSI,
         and solve CLK[27:7] + AFH channel map via `_solve_afh_or_basic`.
    """
    target_lap &= 0xFFFFFF

    # 1. Instant FHS check
    for p in pkts:
        if p.get("pkt_type_id") == 0x2 and p.get("crc_ok") and len(p.get("payload_bytes", b"")) >= 18:
            bits = np.array([(p["payload_bytes"][i >> 3] >> (i & 7)) & 1 for i in range(144)], dtype=np.int32)
            fhs = decode_fhs_payload(bits)
            if fhs["lap"] == target_lap:
                clk27_1 = (fhs["clk27_2"] << 1) & 0x07FFFFFF
                return {
                    "method": "FHS",
                    "lap": target_lap,
                    "uap": fhs["uap"],
                    "clk27_1": clk27_1,
                    "ts_anchor_ns": p["ts_ns"],
                    "afh_en": False,
                    "afh_map": FULL_AFH_MAP,
                    "hits": 1,
                    "total": 1,
                    "confidence": 1.0,
                }

    # 2. Gather HEC-valid frames for target_lap
    uap_by_lap = {} if known_uap is None else {target_lap: known_uap & 0xFF}
    raw_frames = [
        {
            "lap": p["lap"],
            "ts_ns": p["ts_ns"],
            "rf_ch": p["rf_ch"],
            "ver_flags": p.get("ver_flags", 0x5200),
            "cfo_raw": 0,
            "rssi_raw": p.get("rssi_raw", p.get("rssi_dbm", 1000)),
            "noise_raw": 100,
            "seq": p.get("seq", 0),
            "pay_bytes": p.get("pay_bytes", b""),
        }
        for p in pkts
        if (p["lap"] & 0xFFFFFF) == target_lap
    ]
    if len(raw_frames) < 6:
        return None

    hec_pkts = [p for p in pkts if (p["lap"] & 0xFFFFFF) == target_lap and p.get("hec_ok")]
    if known_uap is None or not hec_pkts:
        clk_lock = auto_recover_uap_and_clk(raw_frames, uap_by_lap) if "pay_bytes" in pkts[0] else {}
    else:
        clk_lock = {}

    if target_lap in clk_lock:
        uap, clk6_1, ts0_ns = clk_lock[target_lap]
        cands = [clk6_1, clk6_1 ^ 0x20]
    elif hec_pkts and known_uap is not None:
        uap = known_uap & 0xFF
        ts0_ns = hec_pkts[0]["ts_ns"]
        clk6_1 = hec_pkts[0]["clk6_1"]
        cands = [clk6_1, clk6_1 ^ 0x20]
    else:
        return None

    target_obs_src = hec_pkts if len(hec_pkts) >= 6 else [p for p in pkts if (p["lap"] & 0xFFFFFF) == target_lap]
    all_obs, even_obs, obs_chs = _dedup_slot_obs(target_obs_src, ts0_ns, cands[0])
    if len(all_obs) < 6:
        return None

    return _solve_afh_or_basic(target_lap, uap, cands[0], ts0_ns, all_obs, even_obs, obs_chs, cands)


def _header_only_frame(fr: dict) -> dict:
    """Return lightweight PFBR dict keeping only 8B AC+Header for fast hopping/UAP math."""
    pay = fr.get("pay_bytes", b"")
    if len(pay) <= 8:
        return fr
    out = dict(fr)
    out["pay_bytes"] = pay[:8]
    return out


@dataclass
class _PendingSwitch:
    peer_lap: int
    tid: int
    lt_addr: int
    instant: int
    request_ts: int
    instant_slot: int  # unwrapped slot offset relative to the current lock
    accepted: bool = False
    # Old-channel FHS is provisional until traffic on the new basic sequence.
    fhs: Optional[Tuple[int, int, int]] = None  # CLK[27:1], timestamp, new LT_ADDR


class ClassicHopTrackSession:
    """
    Stateful live Classic BR/EDR hopping acquisition & tracking session for `bt_live_udp_receiver.py`.
    Supports:
      - Stage 7 `--track-lap AUTO` busiest non-Inquiry link auto-discovery
      - Robust 2-round dual-band (2422 MHz + 2462 MHz) AFH profiling before lock
      - Non-blocking background `CLK27 + AFH` solver (`async_solve=True`) to avoid UDP drops
      - Focused target-only EDR coherent mode (`focus=1` default, `--keep-background` -> `focus=0`)
      - Online AFH change detection (sliding window + PL `HOP STAT` hits/misses) -> `0.8 s` auto re-scan
    """

    def __init__(
        self,
        target_lap: Optional[int],
        known_uap: Optional[int] = None,
        min_acquire_pkts: int = 24,
        focus_target: bool = True,
        wall_throttle: bool = True,
        async_solve: bool = False,
        pair_addrs: Optional[Tuple[int, int]] = None,
        pair_only: bool = False,
        page_dwell_ms: int = 5,
        page_hold_ms: int = 25,
        verbose: bool = True,
    ):
        self.verbose = bool(verbose)
        self.auto_discover = target_lap is None and pair_addrs is None
        self.pair_addrs = (pair_addrs[0] & 0xFFFFFFFFFFFF, pair_addrs[1] & 0xFFFFFFFFFFFF) if pair_addrs else None
        self.pair_only = bool(pair_only) if pair_addrs is not None else False
        self.page_dwell_ms = max(2, int(page_dwell_ms))
        self.page_hold_ms = max(1, min(255, int(page_hold_ms)))
        self.pair_lap_a: Optional[int] = None
        self.pair_uap_a: Optional[int] = None
        self.pair_lap_b: Optional[int] = None
        self.pair_uap_b: Optional[int] = None
        self.pair_laps: Tuple[int, ...] = ()
        self.peer_clkn_map: Dict[int, Tuple[int, int]] = {}
        self.peer_drift_rate_ns_s: Dict[int, float] = {}
        self._peer_wide_cand: Optional[Tuple[int, int, int]] = None  # (lap, extra, ts_ns)
        self.clock_history: Dict[int, List[Tuple[int, int, int]]] = {}
        self._page_clock_hints: Dict[int, Tuple[int, int]] = {}
        self._pending_switch: Optional[_PendingSwitch] = None
        self._rswitch_fhs_hint: Optional[Tuple[int, int, int, int]] = None  # (m_lap, clk27_1, ts_ns, new_lt)
        self._pending_afh: Optional[Tuple[int, bool, int]] = None
        self._exact_afh_guard_until_clk: Optional[int] = None
        self._known_afh_maps: Dict[int, List[int]] = {}
        self._last_even_slot_ch: Tuple[int, int] = (-1, -1)
        self._same_ch_pair_streak: int = 0
        self._fw_last_track_lap: int = -1
        self._fw_last_track_ts_ns: int = 0
        self._last_fast_basic_ts_ns: int = 0
        self._pair_id_ts: List[int] = []

        if target_lap is None and self.pair_addrs is not None:
            target_lap = self.pair_addrs[0] & 0xFFFFFF
        self.target_lap: Optional[int] = None if target_lap is None else (target_lap & 0xFFFFFF)
        self.known_uap = (known_uap & 0xFF) if known_uap is not None else None
        self.min_acquire_pkts = min_acquire_pkts
        self.focus_target = bool(focus_target)
        self.wall_throttle = bool(wall_throttle)
        self.async_solve = bool(async_solve)
        self.uap_by_lap: Dict[int, int] = {}
        if self.target_lap is not None and self.known_uap is not None:
            self.uap_by_lap[self.target_lap] = self.known_uap
        if self.pair_addrs is not None:
            bd_a, bd_b = self.pair_addrs
            self.pair_lap_a = bd_a & 0xFFFFFF
            self.pair_uap_a = (bd_a >> 24) & 0xFF
            self.pair_lap_b = bd_b & 0xFFFFFF
            self.pair_uap_b = (bd_b >> 24) & 0xFF
            self.pair_laps = (self.pair_lap_a, self.pair_lap_b)
            self.uap_by_lap[self.pair_lap_a] = self.pair_uap_a
            self.uap_by_lap[self.pair_lap_b] = self.pair_uap_b
            if self.target_lap == self.pair_lap_a and self.known_uap is None:
                self.known_uap = self.pair_uap_a
            elif self.target_lap == self.pair_lap_b and self.known_uap is None:
                self.known_uap = self.pair_uap_b

        self.state = "DISCOVERING" if self.auto_discover else ("PAGE_WATCH" if self.pair_addrs else "ACQUIRING")
        self.pair_raw_frames: Dict[int, List[dict]] = {lp: [] for lp in self.pair_laps}
        self._pair_lt_probe: Dict[int, List[dict]] = {lp: [] for lp in self.pair_laps}
        self._pair_non_lt7_cnt: Dict[int, int] = {lp: 0 for lp in self.pair_laps}
        self._pair_lt7_cnt: Dict[int, int] = {lp: 0 for lp in self.pair_laps}
        self.discover_frames: List[dict] = []
        self.raw_frames: List[dict] = []
        self.last_solve_t = 0.0
        self.last_solve_ts_ns = 0
        self.lock_wall_t = 0.0
        self.last_target_pkt_wall_t: float = 0.0
        self.last_target_pkt_ts_ns: int = 0
        self.awaiting_reconnect: bool = False
        self._need_resume_anchor = False
        self.reconnect_silence_s: float = 2.5
        self.lock: Optional[dict] = None
        self.track_hits = 0
        self.track_misses = 0
        self.hit_window: deque = deque(maxlen=48)
        self.band_dwells_lo = 0
        self.band_dwells_hi = 0
        self._last_band: Optional[str] = None
        self._last_hw_hits = 0
        self._last_hw_misses = 0
        self.rescan_count = 0
        self.track_recent_obs: deque = deque(maxlen=320)
        self.post_miss_obs: deque = deque(maxlen=96)
        self._afh_obs_since_change: deque = deque(maxlen=320)
        self._next_afh_polish_n: int = 0
        self._silent_refine_fails: int = 0
        self._last_silent_refine_t: float = 0.0
        self._pc_drift_ns: float = 0.0
        self._pc_drift_rate_ns_s: float = 0.0
        self._pc_drift_last_ts_ns: int = 0
        self._pc_drift_init_ts_ns: int = 0
        self._pc_drift_init_val: float = 0.0
        self._pc_drift_samples: int = 0
        self._solve_lock = threading.Lock()
        self._solve_thread: Optional[threading.Thread] = None
        self._solve_gen = 0
        self._pending_cmds: List[str] = []

    def _record_anchor(self, lap: int, uap: int, clk: int, ts_ns: int) -> None:
        """Record confirmed lock boundaries, never per-packet projections or PAGE hints."""
        anchor = (int(uap), int(clk) & CLK27_MASK, int(ts_ns))
        history = self.clock_history.setdefault(lap, [])
        if not history or history[-1] != anchor:
            history.append(anchor)
        self.peer_clkn_map[lap] = anchor[1:]
        self._page_clock_hints.pop(lap, None)
        self._need_resume_anchor = False

    def _reset_pc_drift(self) -> None:
        self._pc_drift_ns = 0.0
        self._pc_drift_rate_ns_s = 0.0
        self._pc_drift_last_ts_ns = 0
        self._pc_drift_init_ts_ns = 0
        self._pc_drift_init_val = 0.0
        self._pc_drift_samples = 0

    def effective_ts_anchor_ns(self, ts_ns: int) -> int:
        if self.lock is None:
            return int(ts_ns)
        t0 = int(self.lock["ts_anchor_ns"])
        if self._pc_drift_samples == 0 or self._pc_drift_last_ts_ns <= 0:
            return t0
        dt_s = (int(ts_ns) - self._pc_drift_last_ts_ns) / 1e9
        pred = self._pc_drift_ns + self._pc_drift_rate_ns_s * dt_s
        return int(round(t0 + pred))

    def poll_pending_cmds(self) -> List[str]:
        with self._solve_lock:
            if not self._pending_cmds:
                return []
            out = list(self._pending_cmds)
            self._pending_cmds.clear()
            return out

    def close(self) -> None:
        th = self._solve_thread
        if th is not None and th.is_alive():
            th.join(timeout=1.0)
        self._solve_thread = None

    def _note_band_channel(self, ch: int) -> None:
        if ch < 40:
            band = "LO"
        elif ch >= 42:
            band = "HI"
        else:
            return
        if band != self._last_band:
            self._last_band = band
            if band == "LO":
                self.band_dwells_lo += 1
            else:
                self.band_dwells_hi += 1

    def _trigger_rescan(self) -> List[str]:
        with self._solve_lock:
            self._solve_gen += 1
            self._pending_cmds.clear()
        pcmd = self.build_page_watch_cmd()
        self._pending_switch = None
        self._rswitch_fhs_hint = None
        self._need_resume_anchor = False
        self.raw_frames = []
        self.band_dwells_lo = 0
        self.band_dwells_hi = 0
        self._last_band = None
        self.hit_window.clear()
        self.last_solve_t = 0.0
        self.last_solve_ts_ns = 0
        self.last_target_pkt_ts_ns = 0
        self.last_target_pkt_wall_t = 0.0
        self.awaiting_reconnect = False
        self.track_recent_obs.clear()
        self.post_miss_obs.clear()
        self._afh_obs_since_change.clear()
        self._next_afh_polish_n = 0
        self._silent_refine_fails = 0
        self._reset_pc_drift()
        self.rescan_count += 1
        self._pair_id_ts.clear()
        self._peer_wide_cand = None
        for lp in self.pair_laps:
            self.pair_raw_frames[lp] = []
            self._pair_lt_probe[lp] = []
            self._pair_non_lt7_cnt[lp] = 0
            self._pair_lt7_cnt[lp] = 0
        if pcmd is not None:
            self.state = "PAGE_WATCH"
            return [pcmd]
        self.state = "RESCANNING"
        return ["HOP RESCAN 200"]

    def _remember_afh_map(self, lap: Optional[int], amap: int) -> None:
        if lap is None:
            return
        ucnt = bin(int(amap) & FULL_AFH_MAP).count("1")
        if not (20 <= ucnt <= 78):
            return
        lp = lap & 0xFFFFFF
        lst = self._known_afh_maps.setdefault(lp, [])
        val = int(amap) & FULL_AFH_MAP
        if val in lst:
            lst.remove(val)
        lst.insert(0, val)
        if len(lst) > 6:
            del lst[6:]

    def on_fw_event(self, evt_line: str, now_wall: Optional[float] = None) -> None:
        """
        Sync PC tracker state with an asynchronous Zynq PS autonomous hop event:
          - EVT HOP TRACK <LAP> <UAP> <CLK27> <TS_NS> <AFH_EN> <MAP_HEX> <METHOD>
          - EVT HOP AFH <EN> <MAP_HEX> <INST_OR_NOW>
          - EVT HOP PAGE <UL_A> <UL_B>
        """
        if now_wall is None:
            now_wall = time.monotonic()
        parts = evt_line.strip().split()
        if len(parts) < 3 or parts[0] != "EVT" or parts[1] != "HOP":
            return
        kind = parts[2]
        if kind == "TRACK" and len(parts) >= 9:
            try:
                lap = int(parts[3], 16) & 0xFFFFFF
                uap = int(parts[4], 16) & 0xFF
                clk27 = int(parts[5], 16) & CLK27_MASK
                ts_ns = int(parts[6], 10)
                afh_en = bool(int(parts[7], 10))
                amap = int.from_bytes(bytes.fromhex(parts[8][:20]), "little") & FULL_AFH_MAP
                method = parts[9] if len(parts) >= 10 else "FW_FHS"
            except Exception:
                return
            self.state = "TRACKING"
            self.target_lap = lap
            self.known_uap = uap
            self.uap_by_lap[lap] = uap
            self.awaiting_reconnect = False
            self.lock = {
                "method": f"FW_{method}",
                "lap": lap,
                "uap": uap,
                "clk27_1": clk27,
                "ts_anchor_ns": ts_ns,
                "afh_en": afh_en,
                "afh_map": amap,
                "hits": 1,
                "total": 1,
                "confidence": 1.0,
            }
            if afh_en:
                self._remember_afh_map(lap, amap)
            self._record_anchor(lap, uap, clk27, ts_ns)
            self.lock_wall_t = now_wall
            self.last_target_pkt_wall_t = now_wall
            self.last_target_pkt_ts_ns = ts_ns
            self._fw_last_track_lap = lap
            self._fw_last_track_ts_ns = ts_ns
            # Cancel any stale background solver / pending commands so PC never overwrites PS's fresh lock
            with self._solve_lock:
                self._solve_gen += 1
                self._pending_cmds.clear()
            self.raw_frames.clear()
            self._pending_afh = None
            self._exact_afh_guard_until_clk = None
            self._rswitch_fhs_hint = None
            self.hit_window.clear()
            self.post_miss_obs.clear()
            self.track_recent_obs.clear()
            self._afh_obs_since_change.clear()
            self._same_ch_pair_streak = 0
            self._last_even_slot_ch = (-1, -1)
        elif kind == "AFH" and len(parts) >= 6:
            try:
                afh_en = bool(int(parts[3], 10))
                amap = int.from_bytes(bytes.fromhex(parts[4][:20]), "little") & FULL_AFH_MAP
                inst_s = parts[5].upper()
            except Exception:
                return
            if self.lock is None:
                return
            if afh_en:
                self._remember_afh_map(self.target_lap, amap)
            if inst_s == "NOW":
                self.lock["afh_en"] = afh_en
                self.lock["afh_map"] = amap
                self.lock["method"] = f"AFH({bin(amap).count('1')}ch)" if afh_en else "BASIC79"
                self.hit_window.clear()
                self.post_miss_obs.clear()
                self._same_ch_pair_streak = 0
                self._silent_refine_fails = 0
                self.lock_wall_t = now_wall
            else:
                try:
                    inst = int(inst_s, 16) & CLK27_MASK
                except Exception:
                    return
                self._pending_afh = (inst, afh_en, amap)
                self._exact_afh_guard_until_clk = (inst + 1600) & CLK27_MASK
        elif kind == "PAGE":
            self.state = "PAGE_WATCH"
            self.awaiting_reconnect = True
            self.lock = None
            self._pending_afh = None
            self._exact_afh_guard_until_clk = None
            self._rswitch_fhs_hint = None
            self.hit_window.clear()
            self.post_miss_obs.clear()
            self.track_recent_obs.clear()
            self._same_ch_pair_streak = 0
            self._last_even_slot_ch = (-1, -1)
            self._peer_wide_cand = None

    def _try_instant_cached_afh_lock(self, now_wall: float) -> Optional[List[str]]:
        """
        Zero-latency (<0.1 ms) recovery when an already-known Master switches to a
        previously seen AFH map after a missed initial LMP_set_AFH (e.g. right after
        Role Switch). Preserves any pending future LMP_set_AFH instant in PL hardware.
        """
        if self.lock is None or self.target_lap is None or self.lock.get("afh_en"):
            return None
        cached = self._known_afh_maps.get(self.target_lap)
        if not cached:
            return None
        src_obs = self.track_recent_obs
        if len(src_obs) < 4:
            return None
        by_slot: Dict[int, int] = {}
        for s_off, rf_ch in list(src_obs)[-24:]:
            by_slot[int(s_off)] = int(rf_ch)
        eval_even = list(by_slot.items())[-12:]
        n_ev = len(eval_even)
        if n_ev < 4:
            return None
        uap = self.lock["uap"]
        c0 = self.lock["clk27_1"]
        uap_lap = ((uap & 0x0F) << 24) | self.target_lap
        b79_hits = sum(
            1 for s_off, rf_ch in eval_even
            if bt_hop_connection(uap_lap, (c0 + s_off) & CLK27_MASK, afh_en=False) == rf_ch
        )
        best_map: Optional[int] = None
        best_hits = -1
        for cmap in cached:
            chits = sum(
                1 for s_off, rf_ch in eval_even
                if bt_hop_connection(uap_lap, (c0 + s_off) & CLK27_MASK, afh_en=True, afh_map=cmap) == rf_ch
            )
            if chits > best_hits:
                best_hits = chits
                best_map = cmap
        min_margin = 1 if self._same_ch_pair_streak >= 2 else 2
        if (
            best_map is not None
            and best_hits >= max(4, n_ev - 1)
            and best_hits >= b79_hits + min_margin
        ):
            ucnt = bin(best_map).count("1")
            self.lock["afh_en"] = True
            self.lock["afh_map"] = best_map
            self.lock["method"] = f"AFH({ucnt}ch)"
            self._afh_obs_since_change = deque(eval_even, maxlen=320)
            self._next_afh_polish_n = 110
            self.hit_window.clear()
            self.post_miss_obs.clear()
            self._silent_refine_fails = 0
            self._same_ch_pair_streak = 0
            self.lock_wall_t = now_wall
            if self.verbose:
                print(
                    f"[HOP-AFH-INSTANT] Cached AFH map locked (0 ms blackout!): "
                    f"LAP=0x{self.target_lap:06X} -> AFH({ucnt}ch) Match={best_hits}/{n_ev} "
                    f"(vs Basic79 {b79_hits}/{n_ev})"
                )
            out = [f"HOP AFH 1 {afh_map_to_hex(best_map)}"]
            if self._pending_afh is not None:
                p_inst, p_en, p_map = self._pending_afh
                out.append(f"HOP AFH {1 if p_en else 0} {afh_map_to_hex(p_map)} {p_inst:07X}")
            return out
        return None

    def _try_silent_afh_refine(self, now_wall: Optional[float] = None) -> Optional[str]:
        """Re-infer encrypted AFH channel map in-place using known CLK27 (0 ms blackout)."""
        if now_wall is None:
            now_wall = time.monotonic()
        src_obs = self.post_miss_obs if len(self.post_miss_obs) >= 32 else self.track_recent_obs
        if self.lock is None or self.target_lap is None or len(src_obs) < 32:
            return None
        min_ref_dt = 0.5 if self.wall_throttle else 0.0
        if self._last_silent_refine_t > 0.0 and (now_wall - self._last_silent_refine_t) < min_ref_dt:
            return None
        self._last_silent_refine_t = now_wall

        # Prefer clean post-miss window so pre-change map frames do not pollute inference
        by_slot = {}
        for s_off, rf_ch in src_obs:
            by_slot[int(s_off)] = int(rf_ch)
        eval_even = list(by_slot.items())[-64:]
        if len(eval_even) < 32:
            return None
        obs_chs = {ch for _, ch in eval_even}
        uap = self.lock["uap"]
        c0 = self.lock["clk27_1"]
        uap_lap = ((uap & 0x0F) << 24) | self.target_lap
        amap, rhits, rtot, ucnt = infer_and_refine_afh_map(uap_lap, c0, eval_even, obs_chs)
        rate = rhits / float(max(1, rtot))
        if (
            20 <= ucnt <= 78
            and rate >= 0.85
            and rhits >= 28
            and ((not self.lock["afh_en"]) or (amap != self.lock["afh_map"]))
        ):
            self.lock["afh_en"] = True
            self.lock["afh_map"] = amap
            self.lock["method"] = f"AFH({ucnt}ch)"
            self._remember_afh_map(self.target_lap, amap)
            self._afh_obs_since_change = deque(eval_even, maxlen=320)
            self._next_afh_polish_n = 110
            self.hit_window.clear()
            self.post_miss_obs.clear()
            self._silent_refine_fails = 0
            self.lock_wall_t = now_wall
            if self.verbose:
                print(
                    f"[HOP-AFH-FAST] Silent in-place AFH lock (0 ms blackout!): "
                    f"LAP=0x{self.target_lap:06X} -> AFH({ucnt}ch) Match={rhits}/{rtot} ({100.0*rate:.1f}%)"
                )
            return f"HOP AFH 1 {afh_map_to_hex(amap)}"
        self._silent_refine_fails += 1
        return None

    def _try_afh_polish(self, now_wall: Optional[float] = None) -> Optional[str]:
        """
        Scheduled multi-stage AFH map polish (110 -> 200 -> 300 even obs after lock).
        Eliminates coupon-collector gaps (e.g. 6 unvisited low-band channels in a 35-pkt initial lock)
        with 0 ms blackout before multi-fragment A2DP bursts hit those channels.
        """
        if now_wall is None:
            now_wall = time.monotonic()
        if (
            self.lock is None
            or self.target_lap is None
            or not self.lock.get("afh_en")
            or self._next_afh_polish_n <= 0
            or len(self._afh_obs_since_change) < self._next_afh_polish_n
        ):
            return None

        cur_target_n = self._next_afh_polish_n
        if cur_target_n < 200:
            self._next_afh_polish_n = 200
        elif cur_target_n < 300:
            self._next_afh_polish_n = 300
        else:
            self._next_afh_polish_n = 0

        by_slot = {}
        for s_off, rf_ch in self._afh_obs_since_change:
            by_slot[int(s_off)] = int(rf_ch)
        eval_even = list(by_slot.items())[-280:]
        if len(eval_even) < 80:
            return None

        uap = self.lock["uap"]
        c0 = self.lock["clk27_1"]
        uap_lap = ((uap & 0x0F) << 24) | self.target_lap
        cur_map = self.lock["afh_map"]
        cur_hits = sum(
            1
            for s_off, rf_ch in eval_even
            if bt_hop_connection(uap_lap, (c0 + s_off) & 0x07FFFFFF, afh_en=True, afh_map=cur_map) == rf_ch
        )
        if cur_hits == len(eval_even):
            return None

        obs_chs = {ch for _, ch in eval_even}
        amap, rhits, rtot, ucnt = infer_and_refine_afh_map(uap_lap, c0, eval_even, obs_chs)
        rate = rhits / float(max(1, rtot))
        if 20 <= ucnt <= 78 and amap != cur_map and rhits > cur_hits and rate >= 0.92:
            self.lock["afh_map"] = amap
            self.lock["method"] = f"AFH({ucnt}ch)"
            self.hit_window.clear()
            self.post_miss_obs.clear()
            self._silent_refine_fails = 0
            if self.verbose:
                print(
                    f"[HOP-AFH-POLISH] Silent AFH map polished (0 ms blackout!): "
                    f"LAP=0x{self.target_lap:06X} -> AFH({ucnt}ch) Match={rhits}/{rtot} "
                    f"({100.0*rate:.1f}%, was {cur_hits}/{rtot})"
                )
            return f"HOP AFH 1 {afh_map_to_hex(amap)}"
        return None

    def build_page_watch_cmd(self, now_ts_ns: Optional[int] = None) -> Optional[str]:
        """Keep SNF9's eight arguments, then append independent CLK[11:1] phases."""
        if self.pair_lap_a is None or self.pair_uap_a is None or self.pair_lap_b is None or self.pair_uap_b is None:
            return None
        ul_a = ((self.pair_uap_a & 0x0F) << 24) | (self.pair_lap_a & 0xFFFFFF)
        ul_b = ((self.pair_uap_b & 0x0F) << 24) | (self.pair_lap_b & 0xFFFFFF)
        ref_ts = now_ts_ns if (now_ts_ns is not None and now_ts_ns > 0) else self.last_target_pkt_ts_ns
        if not now_ts_ns and self.last_target_pkt_wall_t > 0.0 and self.last_target_pkt_ts_ns > 0:
            ref_ts = self.last_target_pkt_ts_ns + int(round(max(0.0, time.monotonic() - self.last_target_pkt_wall_t) * 1e9))

        def _hint(lp: int) -> Tuple[int, int, int]:
            info = self.peer_clkn_map.get(lp)
            hint = self._page_clock_hints.get(lp)
            if hint is not None and (info is None or hint[1] > info[1]):
                info = hint
            if info is None or ref_ts <= 0 or ref_ts < info[1]:
                return 0, 0, 0
            c_anc, t_anc = info
            dt_ns = ref_ts - t_anc
            rate = self.peer_drift_rate_ns_s.get(lp, 0.0)
            eff_dt_ns = dt_ns - rate * (dt_ns * 1e-9)
            dt_slots = int(round(eff_dt_ns / float(BT_SLOT_NS)))
            clk_est = (c_anc + dt_slots) & CLK27_MASK
            return 1, (clk_est >> 11) & 0x1F, clk_est & 0x7FF

        va, ca, pa = _hint(self.pair_lap_a)
        vb, cb, pb = _hint(self.pair_lap_b)
        return f"HOP PAGE {ul_a:07X} {ul_b:07X} {va} {ca} {vb} {cb} {self.page_dwell_ms} {self.page_hold_ms} {pa} {pb}"

    def _effective_focus_flag(self) -> int:
        return 1 if (self.focus_target or self.pair_only) else 0

    def check_silence_reconnect(self, now_s: Optional[float] = None) -> List[str]:
        """Detect disconnect silence (>=2.5 s) while TRACKING and flip PL to PAGE_WATCH or BASIC-79."""
        if now_s is None:
            now_s = time.monotonic()
        if (
            self.state == "TRACKING"
            and self.lock is not None
            and not self.awaiting_reconnect
            and self.last_target_pkt_wall_t > 0.0
            and (now_s - self.last_target_pkt_wall_t) >= self.reconnect_silence_s
        ):
            self.awaiting_reconnect = True
            self._pending_switch = None
            self._rswitch_fhs_hint = None
            self._pending_afh = None
            self._exact_afh_guard_until_clk = None
            self._last_fast_basic_ts_ns = 0
            self._peer_wide_cand = None
            self.lock["afh_en"] = False
            self.lock["afh_map"] = FULL_AFH_MAP
            self.hit_window.clear()
            self.track_recent_obs.clear()
            self.post_miss_obs.clear()
            self._afh_obs_since_change.clear()
            self._next_afh_polish_n = 0
            self._silent_refine_fails = 0
            self.lock_wall_t = now_s
            if self.pair_addrs is not None:
                self.state = "PAGE_WATCH"
                self._pair_id_ts.clear()
                self.last_solve_t = 0.0
                self.raw_frames.clear()
                for lp in self.pair_laps:
                    self.pair_raw_frames[lp] = []
                    self._pair_lt_probe[lp] = []
                    self._pair_non_lt7_cnt[lp] = 0
                    self._pair_lt7_cnt[lp] = 0
                page_cmd = self.build_page_watch_cmd(
                    self.last_target_pkt_ts_ns + round((now_s - self.last_target_pkt_wall_t) * 1e9)
                )
                return [page_cmd] if page_cmd else []
            return [f"HOP AFH 0 {afh_map_to_hex(FULL_AFH_MAP)}"]
        return []

    def _solve_worker(
        self,
        frames_snap: List[dict],
        uap_map_snap: Dict[int, int],
        target_lap: int,
        focus_target: bool,
        gen: int,
        enqueue: bool,
        basic_only: bool = False,
    ) -> Optional[str]:
        clk_lock = auto_recover_uap_and_clk(frames_snap, uap_map_snap, verbose=self.verbose)
        if target_lap not in clk_lock:
            return None
        uap, c0, t0 = clk_lock[target_lap]
        local_uap_map = dict(uap_map_snap)
        local_uap_map[target_lap] = uap
        dec_list = [decode_pfbr_frame(x, local_uap_map, clk_lock_by_lap=clk_lock) for x in frames_snap]
        hec_list = [d for d in dec_list if d.get("hec_ok")]
        all_obs, even_obs, obs_chs = _dedup_slot_obs(hec_list, t0, c0)
        cands = [c0, c0 ^ 0x20]
        if basic_only:
            if len(all_obs) > 64:
                idxs = np.linspace(0, len(all_obs) - 1, 64, dtype=np.int32)
                eval_all = [all_obs[int(i)] for i in idxs]
            else:
                eval_all = all_obs
            if len(eval_all) < 12:
                return None
            bclk, bhits, btot, bconf, bmargin = solve_clk27_vectorized(
                uap, target_lap, eval_all, cands, afh_en=False, afh_map=FULL_AFH_MAP
            )
            if not (bconf >= 0.85 and bmargin >= 3):
                return None
            lock_res = {
                "method": "BASIC79",
                "lap": target_lap,
                "uap": uap,
                "clk27_1": bclk,
                "ts_anchor_ns": t0,
                "afh_en": False,
                "afh_map": FULL_AFH_MAP,
                "hits": bhits,
                "total": btot,
                "confidence": bconf,
                "margin": bmargin,
            }
        else:
            lock_res = _solve_afh_or_basic(
                target_lap, uap, c0, t0, all_obs, even_obs, obs_chs, cands
            )
        if lock_res is None:
            return None
        if self.pair_laps and lock_res.get("confidence", 0.0) < 0.80:
            return None
        cmd = (
            f"HOP TRACK {target_lap:06X} {lock_res['uap']:02X} "
            f"{lock_res['clk27_1']:07X} {lock_res['ts_anchor_ns']} "
            f"{1 if lock_res['afh_en'] else 0} {afh_map_to_hex(lock_res['afh_map'])} "
            f"{1 if focus_target else 0}"
        )
        with self._solve_lock:
            if gen != self._solve_gen or self.state not in ("ACQUIRING", "RESCANNING", "PAGE_WATCH"):
                return None
            self.target_lap = target_lap
            self.known_uap = uap
            self.uap_by_lap[target_lap] = uap
            self._pending_switch = None
            self._rswitch_fhs_hint = None
            self._pending_afh = None
            self._exact_afh_guard_until_clk = None
            self._record_anchor(target_lap, uap, lock_res["clk27_1"], lock_res["ts_anchor_ns"])
            self.lock = lock_res
            self.state = "TRACKING"
            self._pair_id_ts.clear()
            now_wall = time.monotonic()
            self.lock_wall_t = now_wall
            self.last_target_pkt_wall_t = now_wall
            self.last_target_pkt_ts_ns = max(int(p["ts_ns"]) for p in hec_list)
            self.awaiting_reconnect = False
            self.hit_window.clear()
            self.track_recent_obs.clear()
            self.post_miss_obs.clear()
            self._afh_obs_since_change = deque(even_obs[-280:], maxlen=320)
            self._next_afh_polish_n = 110 if (lock_res.get("afh_en") and len(even_obs) < 180) else 0
            self._silent_refine_fails = 0
            self._reset_pc_drift()
            if enqueue:
                self._pending_cmds.append(cmd)
        return cmd

    def on_board_stat(self, ack_txt: str) -> List[str]:
        """Parse `ACK HOP STAT ... hits=N misses=M` telemetry from SNF7 PL for self-healing."""
        m_hit = re.search(r"\bhits=(\d+)", ack_txt)
        m_mis = re.search(r"\bmisses=(\d+)", ack_txt)
        if not (m_hit and m_mis):
            return []
        hw_hits = int(m_hit.group(1))
        hw_misses = int(m_mis.group(1))
        dh = max(0, hw_hits - self._last_hw_hits)
        dm = max(0, hw_misses - self._last_hw_misses)
        self._last_hw_hits = hw_hits
        self._last_hw_misses = hw_misses
        if (
            self.state == "TRACKING"
            and not self.awaiting_reconnect
            and self._pending_afh is None
            and (time.monotonic() - self.lock_wall_t) >= 1.5
            and dm >= 12
            and dm > dh
        ):
            afh_cmd = self._try_silent_afh_refine(time.monotonic())
            if afh_cmd is not None:
                return [afh_cmd]
            if self._silent_refine_fails >= 3 and (time.monotonic() - self.lock_wall_t) >= 3.0:
                return self._trigger_rescan()
        return []

    def _observe_pair_lmp(self, dec: dict, pkt_clk: int, slot_off: int, ts_ns: int) -> None:
        pdu = _extract_lmp_body(dec)
        lt = dec.get("hdr18", 0) & 7
        if pdu is None or not dec.get("hec_ok") or not 1 <= lt <= 7:
            return
        opcode, body = pdu
        tid = body[0] & 1
        peer = self.pair_laps[1] if self.target_lap == self.pair_laps[0] else self.pair_laps[0]
        sw = self._pending_switch
        if opcode == 6:
            offset = parse_lmp_clkoffset_res(dec)
            if offset is not None:
                # CLKN[16:2] difference modulo 2^15; CLK1 is only an estimate.
                # Never manufacture the missing high bits for a connection lock.
                low = (pkt_clk + (offset["offset_15b"] << 1)) & 0xFFFF
                self._page_clock_hints[peer] = (low, ts_ns)
        elif opcode == 19:
            req = parse_lmp_switch_req(dec)
            if req is None or tid != (pkt_clk & 1):
                return
            instant = req["switch_instant_clk27_1"]
            ahead = (instant - pkt_clk) & CLK27_MASK
            # A captured retransmission may be closer than the initial 32-slot lead.
            if not 0 < ahead < (1 << 26):
                return
            if sw and (sw.tid, sw.lt_addr, sw.instant) == (tid, lt, instant):
                return
            self._pending_switch = _PendingSwitch(peer, tid, lt, instant, ts_ns, slot_off + ahead)
        elif (
            sw and (opcode, len(body)) in ((3, 2), (4, 3)) and body[1] == 19
            and sw.tid == tid and sw.lt_addr == lt and tid != (pkt_clk & 1)
            and ts_ns > sw.request_ts and slot_off < sw.instant_slot
        ):
            if opcode == 3:  # LMP_accepted
                sw.accepted = True
            else:  # LMP_not_accepted
                self._pending_switch = None

    def _switch_age(self, ts_ns: int) -> Optional[int]:
        """Elapsed slots on the *old* clock, including across CLK[27:1] wrap."""
        sw = self._pending_switch
        if sw is None or ts_ns < sw.request_ts:
            return None
        elapsed = ts_ns - self.effective_ts_anchor_ns(ts_ns) - sw.instant_slot * BT_SLOT_NS
        if elapsed < 0:
            return None  # do not round a peer packet before Instant into the first slot
        age = round(elapsed / BT_SLOT_NS)
        # Vol 2 Part B 8.6.5: one newconnectionTO for FHS/ID and another
        # for the new basic-channel POLL/response; no acceptance by Instant = abort.
        if (not sw.accepted or age >= 2 * NEW_CONNECTION_TO
                or (sw.fhs and ts_ns - sw.fhs[1] >= (NEW_CONNECTION_TO + 2) * BT_SLOT_NS)):
            self._pending_switch = None
            return None
        return age

    def _try_peer_lock(self, fr: dict, lap: int, switching: bool) -> Optional[str]:
        """Confirm BASIC-79 continuity with both hop channel and exact HEC seed."""
        ts_ns = int(fr["ts_ns"])
        uap = self.uap_by_lap.get(lap)
        anchor = self.peer_clkn_map.get(lap)
        new_lt = None
        if switching:
            sw = self._pending_switch
            if sw is not None and sw.accepted and sw.peer_lap == lap and self._switch_age(ts_ns) is not None:
                if sw.fhs:
                    anchor = sw.fhs[:2]
                    new_lt = sw.fhs[2]
            else:
                hint = self._rswitch_fhs_hint
                if hint is None or hint[0] != lap or not (0 < ts_ns - hint[2] <= 60_000_000):
                    return None
                anchor = (hint[1], hint[2])
                new_lt = hint[3]
        elif self._rswitch_fhs_hint is not None:
            hint = self._rswitch_fhs_hint
            if hint[0] == lap and 0 < ts_ns - hint[2] <= 60_000_000:
                anchor = (hint[1], hint[2])
                new_lt = hint[3]
        if anchor is None or uap is None or ts_ns <= anchor[1]:
            return None
        dt_ns = ts_ns - anchor[1]
        if new_lt is not None:
            clk = (anchor[0] + round(dt_ns / BT_SLOT_NS)) & CLK27_MASK
            # A role-switch FHS omits CLK1 and the new Central's slot phase.
            extras = (0, 1, 2)
        else:
            rate_ns_s = self.peer_drift_rate_ns_s.get(lap, 0.0)
            eff_dt_ns = dt_ns - rate_ns_s * (dt_ns * 1e-9)
            clk = (anchor[0] + round(eff_dt_ns / BT_SLOT_NS)) & CLK27_MASK
            # Cover crystal drift up to +/-250 ppm (0.4 slots/s), capped at +/-32 slots.
            max_off = min(32, 2 + int(math.ceil(dt_ns * 4e-10)))
            extras_list = [0]
            for d in range(1, max_off + 1):
                extras_list.append(d)
                extras_list.append(-d)
            extras = tuple(extras_list)
        for extra in extras:
            candidate = (clk + extra) & CLK27_MASK
            if bt_hop_connection(((uap & 15) << 24) | lap, candidate) != fr.get("rf_ch"):
                continue
            seed = candidate & 63
            dec = decode_pfbr_frame(fr, self.uap_by_lap, clk_lock_by_lap={lap: (uap, seed, ts_ns)})
            lt = dec.get("hdr18", 0) & 7
            lt_ok = (lt == new_lt and 1 <= lt <= 7) if new_lt is not None else (1 <= lt <= 7)
            if (not dec.get("hec_ok") or dec.get("clk6_1") != seed or dec.get("pkt_type_id") == 2
                    or not lt_ok):
                continue
            if new_lt is None and (abs(extra) > 2 or lt == 7):
                prev = self._peer_wide_cand
                if prev is not None and prev[0] == lap and prev[1] == extra and 0 < (ts_ns - prev[2]) <= 200_000_000:
                    self._peer_wide_cand = None
                    return self._lock_basic("BASIC79", lap, uap, candidate, ts_ns)
                self._peer_wide_cand = (lap, extra, ts_ns)
                return None
            self._peer_wide_cand = None
            return self._lock_basic("RSWITCH" if (switching or new_lt is not None) else "BASIC79", lap, uap, candidate, ts_ns)
        return None

    def _try_instant_fhs_lock(self, fr: dict, lap: int) -> Optional[List[str]]:
        """None = not FHS; [] = consumed FHS without committing a new lock."""
        if (
            self._fw_last_track_lap >= 0
            and self.state == "TRACKING"
            and abs(int(fr["ts_ns"]) - self._fw_last_track_ts_ns) < 50_000_000
        ):
            return []
        pay = fr.get("pay_bytes", b"")
        if len(pay) < 30:
            return None
        uap_c = self.uap_by_lap.get(lap, 0x00 if lap in (0x9E8B33, 0x9E8B00) else None)
        if uap_c is None:
            return None
        hdr54 = bytes_to_bits_lsb(pay[:8])[4:58]
        hdr18_w, corr_hdr = fec13_decode(hdr54)
        if corr_hdr > 3:
            return None
        fhs_hec_hit = False
        for ck in range(64):
            hw = bt_whiten(hdr18_w, ck)
            if hw[3] == 0 and hw[4] == 1 and hw[5] == 0 and hw[6] == 0:
                if np.array_equal(bt_hec_crc8(hw[:10], uap_c), hw[10:18]):
                    fhs_hec_hit = True
                    break
        if not fhs_hec_hit:
            return None

        # The decoder can learn UAP from FHS. Validate the full identity first.
        dec = decode_pfbr_frame(fr, dict(self.uap_by_lap), clk_lock_by_lap=None)
        if dec.get("pkt_type_id") != 0x2:
            return None
        if not (dec.get("hec_ok") and dec.get("crc_ok") and len(dec.get("payload_bytes", b"")) >= 18):
            return []
        fhs = decode_fhs_payload(bytes_to_bits_lsb(dec["payload_bytes"][:18]))
        m_lap = fhs["lap"] & 0xFFFFFF
        m_uap = fhs["uap"] & 0xFF
        clk27_1 = (fhs["clk27_2"] << 1) & 0x07FFFFFF
        ts_ns = int(fr["ts_ns"])
        if self.pair_addrs:
            sender = (fhs["nap"] << 32) | (m_uap << 24) | m_lap
            if sender not in self.pair_addrs or lap not in self.pair_laps or lap == m_lap:
                return []
            lt = dec["hdr18"] & 7
            if lt:
                # A switch FHS uses the OLD CAC, hop sequence and LT_ADDR. It
                # may still time out; wait for a validated new-channel packet.
                age = self._switch_age(ts_ns)
                sw = self._pending_switch
                if (sw and sw.accepted and self.lock and lap == self.target_lap and sw.peer_lap == m_lap
                        and age is not None and age < NEW_CONNECTION_TO and lt == sw.lt_addr
                        and 1 <= fhs["lt_addr"] <= 7
                        and fr.get("rf_ch") == bt_hop_connection(
                            ((uap_c & 15) << 24) | lap, (sw.instant + age) & CLK27_MASK,
                            self.lock["afh_en"], self.lock["afh_map"])):
                    sw.fhs = (clk27_1, ts_ns, fhs["lt_addr"])
                elif 1 <= fhs["lt_addr"] <= 7:
                    # Fallback when LMP_switch_req was missed (or in PAGE_WATCH):
                    # remember the CRC+BCH-verified Role-Switch FHS and confirm on first new-channel packet.
                    self._rswitch_fhs_hint = (m_lap, clk27_1, ts_ns, fhs["lt_addr"])
                return []
            if (self.state == "TRACKING" and not self.awaiting_reconnect and m_lap != self.target_lap
                    and (self._pending_switch or ts_ns - self.last_target_pkt_ts_ns < self.reconnect_silence_s * 1e9)):
                return []
        elif m_lap != self.target_lap:
            return []
        if (
            self.state == "TRACKING"
            and (not self.awaiting_reconnect)
            and self.target_lap == m_lap
            and self.lock is not None
            and abs(ts_ns - int(self.lock.get("ts_anchor_ns", 0))) < 500_000_000
        ):
            return []
        return [self._lock_basic("FHS", m_lap, m_uap, clk27_1, ts_ns)]

    def _lock_basic(self, method: str, m_lap: int, m_uap: int, clk27_1: int, ts_ns: int) -> str:
        """Commit a confirmed FHS, reconnect or role change and discard old-link state."""
        with self._solve_lock:
            self._solve_gen += 1
            self._pending_cmds.clear()
            self.target_lap = m_lap
            self.known_uap = m_uap
            self.uap_by_lap[m_lap] = m_uap
            self._record_anchor(m_lap, m_uap, clk27_1, ts_ns)
            self.lock = {
                "method": method,
                "lap": m_lap,
                "uap": m_uap,
                "clk27_1": clk27_1,
                "ts_anchor_ns": ts_ns,
                "afh_en": False,
                "afh_map": FULL_AFH_MAP,
                "hits": 1,
                "total": 1,
                "confidence": 1.0,
            }
            self.state = "TRACKING"
            self._pair_id_ts.clear()
            now_wall = time.monotonic()
            self.lock_wall_t = now_wall
            self.last_target_pkt_wall_t = now_wall
            self.last_target_pkt_ts_ns = ts_ns
            self.awaiting_reconnect = False
            self.hit_window.clear()
            self.track_recent_obs.clear()
            self.post_miss_obs.clear()
            self._afh_obs_since_change.clear()
            self._next_afh_polish_n = 0
            self._silent_refine_fails = 0
            self._reset_pc_drift()
            self._pending_switch = None
            self._rswitch_fhs_hint = None
            self._pending_afh = None
            self._exact_afh_guard_until_clk = None
            self._last_fast_basic_ts_ns = 0
            self._peer_wide_cand = None
            self.raw_frames = []
            for lp in self.pair_laps:
                self.pair_raw_frames[lp] = []
                self._pair_lt_probe[lp] = []
                self._pair_non_lt7_cnt[lp] = 0
                self._pair_lt7_cnt[lp] = 0

        if self.verbose:
            print(f"[{method}-LOCK] BASIC-79 LAP=0x{m_lap:06X} CLK27_1=0x{clk27_1:07X}")
        return (
            f"HOP TRACK {m_lap:06X} {m_uap:02X} {clk27_1:07X} "
            f"{ts_ns} 0 {afh_map_to_hex(FULL_AFH_MAP)} {self._effective_focus_flag()}"
        )

    def feed_pfbr_frame(self, fr: dict) -> List[str]:
        cmds: List[str] = self.poll_pending_cmds()
        lap = fr["lap"] & 0xFFFFFF
        hdr_fr = _header_only_frame(fr)
        if self._pending_switch is not None:
            self._switch_age(int(fr["ts_ns"]))

        if self.state == "DISCOVERING":
            if lap not in (0x9E8B33, 0x9E8B00):
                self.discover_frames.append(hdr_fr)
                if len(self.discover_frames) > 600:
                    self.discover_frames = self.discover_frames[-400:]
                self._note_band_channel(int(fr.get("rf_ch", 0)))
            if len(self.discover_frames) >= 16:
                span_ns = self.discover_frames[-1]["ts_ns"] - self.discover_frames[0]["ts_ns"]
                if span_ns >= 1_200_000_000 or (
                    span_ns >= 800_000_000 and self.band_dwells_lo >= 1 and self.band_dwells_hi >= 1
                ):
                    clk_map = auto_recover_uap_and_clk(self.discover_frames, self.uap_by_lap, verbose=self.verbose)
                    counts = Counter(x["lap"] & 0xFFFFFF for x in self.discover_frames)
                    best_lap = None
                    if clk_map:
                        best_lap = max(clk_map.keys(), key=lambda l: counts[l])
                    elif counts:
                        best_lap = counts.most_common(1)[0][0]
                    if best_lap is not None:
                        self.target_lap = best_lap & 0xFFFFFF
                        if best_lap in clk_map:
                            self.known_uap = clk_map[best_lap][0]
                            self.uap_by_lap[self.target_lap] = self.known_uap
                        self.raw_frames = [x for x in self.discover_frames if (x["lap"] & 0xFFFFFF) == self.target_lap]
                        self.discover_frames = []
                        self.state = "ACQUIRING"
                        cmds.append(f"LAP 2 {self.target_lap:06X}")
            if self.state == "DISCOVERING":
                return cmds

        if not self.pair_laps:
            assert self.target_lap is not None
        is_pair_hit = (lap in self.pair_laps) if self.pair_laps else (lap == self.target_lap)
        if not is_pair_hit:
            # Only inspect GIAC/LIAC FHS packets (never decode 20k+ background EDR payloads!)
            if lap in (0x9E8B33, 0x9E8B00) and self.state in ("ACQUIRING", "PAGE_WATCH"):
                cmds.extend(self._try_instant_fhs_lock(fr, lap) or [])
            return cmds

        # Ignore header-less 68 us ID pulses for hop clock recovery (used by Ellisys Page timeline),
        # but detect early disconnect + Paging ID bursts in TRACKING -> immediate PAGE_WATCH!
        if fr.get("phy") == 4 or len(fr.get("pay_bytes", b"")) == 0:
            self._note_band_channel(int(fr.get("rf_ch", 0)))
            if (
                self.pair_addrs is not None
                and self.state == "TRACKING"
                and self.lock is not None
                and not self.awaiting_reconnect
            ):
                ts_id = int(fr.get("ts_ns", 0))
                if ts_id > 0 and self.last_target_pkt_ts_ns > 0 and (ts_id - self.last_target_pkt_ts_ns) >= 300_000_000:
                    self._pair_id_ts.append(ts_id)
                    cutoff_id = ts_id - 150_000_000
                    while self._pair_id_ts and self._pair_id_ts[0] < cutoff_id:
                        self._pair_id_ts.pop(0)
                    if len(self._pair_id_ts) >= 6:
                        self._pair_id_ts.clear()
                        self.awaiting_reconnect = True
                        self._pending_switch = None
                        self.lock["afh_en"] = False
                        self.lock["afh_map"] = FULL_AFH_MAP
                        self.hit_window.clear()
                        self.track_recent_obs.clear()
                        self.post_miss_obs.clear()
                        self._afh_obs_since_change.clear()
                        self._next_afh_polish_n = 0
                        self._silent_refine_fails = 0
                        self.lock_wall_t = time.monotonic()
                        self.state = "PAGE_WATCH"
                        self.last_solve_t = 0.0
                        self.raw_frames.clear()
                        for lp in self.pair_laps:
                            self.pair_raw_frames[lp] = []
                            self._pair_lt_probe[lp] = []
                            self._pair_non_lt7_cnt[lp] = 0
                            self._pair_lt7_cnt[lp] = 0
                        page_cmd = self.build_page_watch_cmd(ts_id)
                        if page_cmd:
                            if self.verbose:
                                print("[PAGE-WATCH] Paging ID burst detected during silence -> instant HOP PAGE!")
                            cmds.append(page_cmd)
            return cmds

        fhs_cmds = self._try_instant_fhs_lock(fr, lap)
        if fhs_cmds is not None:
            cmds.extend(fhs_cmds)
            return cmds

        if self.state == "PAGE_WATCH" and (self.awaiting_reconnect or self._rswitch_fhs_hint is not None):
            cmd = self._try_peer_lock(hdr_fr, lap, switching=False)
            if cmd:
                cmds.append(cmd)
                return cmds

        if self.pair_laps and self.state in ("ACQUIRING", "RESCANNING", "PAGE_WATCH"):
            # Resolve c^0x3F LT_ADDR aliasing (7 vs 1) via fast 8-frame 625 us slot voting!
            probe = self._pair_lt_probe.setdefault(lap, [])
            probe.append(hdr_fr)
            if len(probe) >= 8:
                clk_map_p = auto_recover_uap_and_clk(probe, self.uap_by_lap, verbose=False)
                lt7_n = 0
                non7_frames: List[dict] = []
                for pfr in probe:
                    hdec_p = decode_pfbr_frame(pfr, self.uap_by_lap, clk_lock_by_lap=clk_map_p)
                    if hdec_p.get("hec_ok") and hdec_p.get("pkt_type_id") != 2:
                        lt_p = int(hdec_p.get("hdr18", 0)) & 7
                        if lt_p == 7:
                            lt7_n += 1
                        elif 1 <= lt_p <= 6:
                            non7_frames.append(pfr)
                self._pair_lt_probe[lap] = []
                self._pair_lt7_cnt[lap] = self._pair_lt7_cnt.get(lap, 0) + lt7_n
                self._pair_non_lt7_cnt[lap] = self._pair_non_lt7_cnt.get(lap, 0) + len(non7_frames)
                if non7_frames:
                    dst = self.pair_raw_frames.setdefault(lap, [])
                    dst.extend(non7_frames)
                    if len(dst) > 400:
                        self.pair_raw_frames[lap] = dst[::2]
                    if len(self.pair_raw_frames[lap]) >= len(self.raw_frames):
                        self.target_lap = lap
                        self.known_uap = self.uap_by_lap.get(lap, self.known_uap)
                        self.raw_frames = self.pair_raw_frames[lap]
            self._note_band_channel(int(fr.get("rf_ch", 0)))
            if len(self.raw_frames) == 0:
                return cmds
        elif self.state in ("ACQUIRING", "RESCANNING", "PAGE_WATCH"):
            self.raw_frames.append(hdr_fr)
        self._note_band_channel(int(fr.get("rf_ch", 0)))

        if self.state in ("ACQUIRING", "RESCANNING", "PAGE_WATCH"):
            cur_ts_ns = int(self.raw_frames[-1]["ts_ns"])
            cutoff_ns = cur_ts_ns - 6_000_000_000
            if self.raw_frames[0]["ts_ns"] < cutoff_ns:
                self.raw_frames = [x for x in self.raw_frames if x["ts_ns"] >= cutoff_ns]
            if len(self.raw_frames) > 400:
                self.raw_frames = self.raw_frames[::2]

            now_s = time.monotonic()
            span_ns = cur_ts_ns - self.raw_frames[0]["ts_ns"]
            is_rescan = (self.state == "RESCANNING")
            min_pkts = 16 if is_rescan else self.min_acquire_pkts
            min_span = 700_000_000 if is_rescan else 1_200_000_000
            min_dwell = 1 if is_rescan else 2
            bands_ok = (self.band_dwells_lo >= min_dwell and self.band_dwells_hi >= min_dwell) or (
                span_ns >= 2_500_000_000 and (self.band_dwells_lo + self.band_dwells_hi) >= 2
            )
            can_solve_wall = (not self.wall_throttle) or (self.last_solve_t == 0.0) or ((now_s - self.last_solve_t) >= 1.5)
            can_solve_ts = (self.last_solve_ts_ns == 0) or ((cur_ts_ns - self.last_solve_ts_ns) >= 350_000_000)
            solver_busy = self._solve_thread is not None and self._solve_thread.is_alive()
            normal_ready = (
                len(self.raw_frames) >= min_pkts
                and span_ns >= min_span
                and bands_ok
                and can_solve_wall
                and can_solve_ts
            )
            fast_basic_ready = (
                (not normal_ready)
                and self.state == "PAGE_WATCH"
                and len(self.raw_frames) >= 16
                and span_ns >= 30_000_000
                and len({int(x["rf_ch"]) for x in self.raw_frames[-64:]}) >= 7
                and (
                    self._last_fast_basic_ts_ns == 0
                    or (cur_ts_ns - self._last_fast_basic_ts_ns) >= 60_000_000
                )
            )
            if not solver_busy and (normal_ready or fast_basic_ready):
                if normal_ready:
                    self.last_solve_t = now_s
                    self.last_solve_ts_ns = cur_ts_ns
                else:
                    self._last_fast_basic_ts_ns = cur_ts_ns
                frames_snap = list(self.raw_frames)
                uap_snap = dict(self.uap_by_lap)
                tgt_lap = self.target_lap
                focus_t = (self.focus_target or self.pair_only)
                gen = self._solve_gen
                basic_only_flag = bool(fast_basic_ready and not normal_ready)
                if self.async_solve:
                    th = threading.Thread(
                        target=self._solve_worker,
                        args=(frames_snap, uap_snap, tgt_lap, focus_t, gen, True, basic_only_flag),
                        daemon=True,
                    )
                    self._solve_thread = th
                    th.start()
                else:
                    cmd = self._solve_worker(frames_snap, uap_snap, tgt_lap, focus_t, gen, False, basic_only_flag)
                    if cmd is not None:
                        cmds.append(cmd)
            return cmds

        # TRACKING state: monitor disconnect/reconnect, crystal drift, LMP_set_AFH, Role Switch, hit-rate & AFH drift
        if self.lock is not None:
            now_wall = time.monotonic()
            # Handle dynamic Role Switch / Master swap when tracked pair switches active Master LAP
            if self.pair_laps and self.target_lap is not None and lap != self.target_lap:
                cmd = self._try_peer_lock(hdr_fr, lap, switching=True)
                if cmd:
                    cmds.append(cmd)
                return cmds

            ts_ns = int(fr["ts_ns"])
            uap = self.lock["uap"]
            t0 = int(self.lock["ts_anchor_ns"])
            c0 = self.lock["clk27_1"]
            t0_eff = self.effective_ts_anchor_ns(ts_ns)
            slot_off = round((ts_ns - t0_eff) / BT_SLOT_NS)
            clk_lock = {self.target_lap: (uap, c0 & 0x3F, t0_eff)}
            hdec = decode_pfbr_frame(hdr_fr, self.uap_by_lap, clk_lock_by_lap=clk_lock)
            if (not hdec.get("hec_ok") or hdec.get("pkt_type_id") == 2
                    or (self.pair_laps and not 1 <= (hdec.get("hdr18", 0) & 7) <= 7)):
                return cmds
            ts_gap_s = (
                (ts_ns - self.last_target_pkt_ts_ns) / 1e9
                if self.last_target_pkt_ts_ns > 0
                else 0.0
            )
            resumed = self.awaiting_reconnect or ts_gap_s >= self.reconnect_silence_s
            if resumed:
                self._pending_switch = None
                self._need_resume_anchor = True
                recentered_pl = False
                if ts_gap_s >= 15.0 and abs(self._pc_drift_rate_ns_s * ts_gap_s) >= 120_000.0:
                    self.lock["afh_en"] = False
                    self.lock["afh_map"] = FULL_AFH_MAP
                    cmds.append(
                        f"HOP TRACK {self.target_lap:06X} {self.lock['uap']:02X} {self.lock['clk27_1']:07X} "
                        f"{t0_eff} 0 {afh_map_to_hex(FULL_AFH_MAP)} {self._effective_focus_flag()}"
                    )
                    recentered_pl = True
                if not recentered_pl and self.lock["afh_en"]:
                    self.lock["afh_en"] = False
                    self.lock["afh_map"] = FULL_AFH_MAP
                    cmds.append(f"HOP AFH 0 {afh_map_to_hex(FULL_AFH_MAP)}")
                if self.awaiting_reconnect:
                    print(
                        f"[RECONNECT] Target LAP=0x{self.target_lap:06X} traffic RESUMED! "
                        f"Tracking new connection in BASIC-79 with continuous CLKN!"
                    )
                self.awaiting_reconnect = False
                self.lock_wall_t = now_wall
                self.hit_window.clear()
                self.track_recent_obs.clear()
                self.post_miss_obs.clear()
                self._afh_obs_since_change.clear()
                self._next_afh_polish_n = 0
                self._silent_refine_fails = 0
            self.last_target_pkt_wall_t = now_wall
            self.last_target_pkt_ts_ns = ts_ns

            delta = (int(hdec["clk6_1"]) - (c0 + slot_off)) & 0x3F
            dt_prev_s = (ts_ns - self._pc_drift_last_ts_ns) / 1e9 if self._pc_drift_last_ts_ns > 0 else 0.0
            adj_off = slot_off + (1 if delta == 1 else (-1 if delta == 63 else 0))
            meas_drift = (ts_ns - t0) - adj_off * float(BT_SLOT_NS)
            pred = self._pc_drift_ns + self._pc_drift_rate_ns_s * dt_prev_s if self._pc_drift_samples else 0.0
            if delta == 0 and abs(meas_drift - pred) <= 350_000.0:
                if self._pc_drift_samples == 0:
                    self._pc_drift_ns = meas_drift
                    self._pc_drift_init_ts_ns = ts_ns
                    self._pc_drift_init_val = meas_drift
                else:
                    self._pc_drift_ns = pred + 0.08 * (meas_drift - pred)
                self._pc_drift_last_ts_ns = ts_ns
                self._pc_drift_samples += 1
                if self._pc_drift_samples >= 8 and (ts_ns - self._pc_drift_init_ts_ns) >= 5_000_000_000:
                    est_rate = (self._pc_drift_ns - self._pc_drift_init_val) / (
                        (ts_ns - self._pc_drift_init_ts_ns) / 1e9
                    )
                    self._pc_drift_rate_ns_s = max(-250000.0, min(250000.0, est_rate))
                    if self.target_lap is not None:
                        self.peer_drift_rate_ns_s[self.target_lap] = self._pc_drift_rate_ns_s
            elif dt_prev_s >= 5.0 and delta in (1, 63) and abs(meas_drift - pred) <= 950_000.0:
                slot_off = adj_off
                self._pc_drift_ns = meas_drift
                self._pc_drift_last_ts_ns = ts_ns
                self._pc_drift_samples += 1

            pkt_clk = (c0 + slot_off) & 0x07FFFFFF
            clock_matches = (pkt_clk & 63) == hdec["clk6_1"]
            if clock_matches:
                self.peer_clkn_map[self.target_lap] = (pkt_clk, ts_ns)
            if self._pending_afh is not None:
                p_inst, p_en, p_map = self._pending_afh
                if ((pkt_clk - p_inst) & 0x07FFFFFF) < 0x04000000:
                    self.lock["afh_en"] = p_en
                    self.lock["afh_map"] = p_map
                    self._pending_afh = None
                    self._exact_afh_guard_until_clk = (p_inst + 1600) & 0x07FFFFFF
                    self.hit_window.clear()
                    self.post_miss_obs.clear()
                    self._afh_obs_since_change.clear()
                    self._next_afh_polish_n = 0
                    self._silent_refine_fails = 0
            if self._exact_afh_guard_until_clk is not None:
                if ((pkt_clk - self._exact_afh_guard_until_clk) & 0x07FFFFFF) < 0x04000000:
                    self._exact_afh_guard_until_clk = None
            exp_ch = bt_hop_connection(
                ((uap & 0x0F) << 24) | self.target_lap,
                pkt_clk,
                afh_en=self.lock["afh_en"],
                afh_map=self.lock["afh_map"],
            )
            is_hit = (fr["rf_ch"] == exp_ch)
            if is_hit:
                self.track_hits += 1
                if self._need_resume_anchor and clock_matches:
                    self._record_anchor(self.target_lap, uap, pkt_clk, ts_ns)
            else:
                self.track_misses += 1
            if (pkt_clk & 1) == 0:
                self._last_even_slot_ch = (pkt_clk, int(fr["rf_ch"]))
                self.hit_window.append(1 if is_hit else 0)
                self.track_recent_obs.append((slot_off, int(fr["rf_ch"])))
                if self.lock.get("afh_en"):
                    self._afh_obs_since_change.append((slot_off, int(fr["rf_ch"])))
                if (not is_hit) or len(self.post_miss_obs) > 0:
                    self.post_miss_obs.append((slot_off, int(fr["rf_ch"])))
                if len(self.hit_window) >= 16 and sum(list(self.hit_window)[-16:]) >= 14:
                    self.post_miss_obs.clear()
            else:
                if self._last_even_slot_ch[0] >= 0 and ((pkt_clk - self._last_even_slot_ch[0]) & CLK27_MASK) == 1:
                    if int(fr["rf_ch"]) == self._last_even_slot_ch[1]:
                        self._same_ch_pair_streak += 1
                    else:
                        self._same_ch_pair_streak = 0

            if hdec.get("pkt_type_id") in (0x3, 0x4) and len(fr.get("pay_bytes", b"")) >= 8:
                dec = decode_pfbr_frame(fr, self.uap_by_lap, clk_lock_by_lap=clk_lock)
                if self.pair_laps and clock_matches:
                    self._observe_pair_lmp(dec, pkt_clk, slot_off, ts_ns)
                afh_upd = parse_lmp_set_afh(dec)
                if afh_upd is not None:
                    inst = afh_upd["afh_instant"] & 0x07FFFFFF
                    delta_inst = (inst - pkt_clk) & 0x07FFFFFF
                    if delta_inst >= 0x04000000:
                        delta_inst -= 0x08000000
                    nch_upd = bin(afh_upd["afh_map"] & FULL_AFH_MAP).count("1")
                    # Reject encrypted-ciphertext false CRC-16 hits with bogus instants (e.g. hours away)
                    if -64 <= delta_inst <= 3200 and ((not afh_upd["afh_en"]) or (20 <= nch_upd <= 79)):
                        if afh_upd["afh_en"]:
                            self._remember_afh_map(self.target_lap, afh_upd["afh_map"])
                        # Skip duplicate HOP AFH if PS firmware already armed the exact same pending instant/map
                        if (
                            self._pending_afh is not None
                            and self._pending_afh == (inst, afh_upd["afh_en"], afh_upd["afh_map"])
                        ):
                            return cmds
                        if delta_inst <= 0:
                            self.lock["afh_en"] = afh_upd["afh_en"]
                            self.lock["afh_map"] = afh_upd["afh_map"]
                            self._pending_afh = None
                            self._exact_afh_guard_until_clk = (pkt_clk + 1600) & 0x07FFFFFF
                        else:
                            self._pending_afh = (inst, afh_upd["afh_en"], afh_upd["afh_map"])
                            self._exact_afh_guard_until_clk = (inst + 1600) & 0x07FFFFFF
                        self.hit_window.clear()
                        self.post_miss_obs.clear()
                        self._afh_obs_since_change.clear()
                        self._next_afh_polish_n = 0
                        self._silent_refine_fails = 0
                        cmds.append(
                            f"HOP AFH {1 if afh_upd['afh_en'] else 0} {afh_upd['afh_map_hex']} "
                            f"{afh_upd['afh_instant']:07X}"
                        )
                        return cmds
            if (
                not self.lock.get("afh_en")
                and (self._same_ch_pair_streak >= 2 or len(self.post_miss_obs) >= 4)
            ):
                fast_cmds = self._try_instant_cached_afh_lock(now_wall)
                if fast_cmds is not None:
                    cmds.extend(fast_cmds)
                    return cmds
            polish_cmd = self._try_afh_polish(now_wall)
            if polish_cmd is not None:
                cmds.append(polish_cmd)
                return cmds
            min_lock_age = 0.4 if self.wall_throttle else 0.0
            afh_guarded = (self._pending_afh is not None) or (self._exact_afh_guard_until_clk is not None)
            if (
                not afh_guarded
                and len(self.hit_window) >= 32
                and (sum(self.hit_window) / float(len(self.hit_window))) < 0.72
                and len(self.post_miss_obs) >= 32
                and (now_wall - self.lock_wall_t) >= min_lock_age
            ):
                afh_cmd = self._try_silent_afh_refine(now_wall)
                if afh_cmd is not None:
                    cmds.append(afh_cmd)
                    return cmds
                if (
                    self._silent_refine_fails >= 2
                    and (now_wall - self.lock_wall_t) >= (2.0 if self.wall_throttle else 0.0)
                    and len(self.hit_window) >= 36
                    and (sum(self.hit_window) / float(len(self.hit_window))) < 0.55
                ):
                    cmds.extend(self._trigger_rescan())
        return cmds


def run_self_test() -> None:
    print("Running Stage 5D Classic BT Hop Tracker Self-Test...")
    rng = np.random.default_rng(20261211)

    # 1. Verify 2-profile (48-ch) hysteresis covers 100% of 0..78
    for ch in range(79):
        p48 = select_profile_48ch(0, ch)
        assert PLAN_48CH[p48][1] <= ch <= PLAN_48CH[p48][2], f"48-ch gap at RF ch {ch}"
    print("[Test 1/5] 48-ch (2-profile) hysteresis coverage 79/79 PASS")

    # 2. Verify Python scalar vs vectorized kernel across 1000 random states (Basic & AFH)
    afh_test = 0
    for c in range(0, 79, 2):
        afh_test |= 1 << c
    afh_test |= (1 << 5) | (1 << 11) | (1 << 23) | (1 << 51)
    used_arr = np.array([c for c in BANK79 if (afh_test >> c) & 1], dtype=np.uint32)

    test_ul = 0x5375FCA
    test_clks = rng.integers(0, 1 << 27, size=1000, dtype=np.uint32)
    vec_basic = bt_hop_connection_vec(test_ul, test_clks, afh_en=False)
    vec_afh = bt_hop_connection_vec(test_ul, test_clks, afh_en=True, afh_map=afh_test, used_bank_arr=used_arr)
    for i, c in enumerate(test_clks):
        assert int(vec_basic[i]) == bt_hop_connection(test_ul, int(c), afh_en=False)
        assert int(vec_afh[i]) == bt_hop_connection(test_ul, int(c), afh_en=True, afh_map=afh_test)
    print("[Test 2/5] Scalar vs Vectorized NumPy Hop Kernel (2000 Basic/AFH checks) PASS")

    # 3. Optional Python vs C cross-check if host gcc is present
    gcc_path = shutil.which("gcc")
    c_src = Path(__file__).resolve().parent / "antsdr_e310_bt_pfb" / "app_e310_stage5" / "pfb_hop_tracker.c"
    if gcc_path and c_src.exists():
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            driver = td_p / "hop_c_test.c"
            exe = td_p / "hop_c_test.exe"
            driver.write_text(
                '#include <stdio.h>\n#include <stdint.h>\n'
                '#include "pfb_hop_tracker.h"\n'
                'int main(void) {\n'
                '  uint32_t ul, clk; unsigned afh; char hex[32]; uint8_t bm[10], ub[79]; uint8_t uc;\n'
                '  while (scanf("%x %x %u %20s", &ul, &clk, &afh, hex) == 4) {\n'
                '    for (int i=0; i<10; i++) { unsigned v; sscanf(hex+2*i, "%2x", &v); bm[i]=(uint8_t)v; }\n'
                '    uc = pfb_hop_build_used_bank(bm, ub);\n'
                '    printf("%u\\n", (unsigned)bt_hop_connection_c(ul, clk, (uint8_t)afh, bm, ub, uc));\n'
                '  }\n  return 0;\n}\n',
                encoding="ascii",
            )
            subprocess.run(
                [gcc_path, "-O2", "-DPFB_HOP_HOST_TEST", f"-I{c_src.parent}", str(c_src), str(driver), "-o", str(exe)],
                check=True,
            )
            hex_full = afh_map_to_hex(FULL_AFH_MAP)
            hex_afh = afh_map_to_hex(afh_test)
            lines = []
            expected = []
            # Optional host compiler availability must not change subsequent
            # clock/visibility fixtures.
            c_rng = np.random.default_rng(20261217)
            for i in range(500):
                ul = int(c_rng.integers(0, 1 << 28))
                ck = int(c_rng.integers(0, 1 << 27))
                is_afh = i & 1
                amap = afh_test if is_afh else FULL_AFH_MAP
                lines.append(f"{ul:07x} {ck:07x} {is_afh} {hex_afh if is_afh else hex_full}")
                expected.append(str(bt_hop_connection(ul, ck, afh_en=bool(is_afh), afh_map=amap)))
            res = subprocess.run([str(exe)], input="\n".join(lines) + "\n", text=True, capture_output=True, check=True)
            got = res.stdout.strip().splitlines()
            assert got == expected, "C vs Python mismatch!"
        print("[Test 3/5] Host C (`pfb_hop_tracker.c`) vs Python 500-vector cross-check PASS")
    else:
        print("[Test 3/5] Host gcc not on PATH; skipped host C binary (ARM GCC tested separately)")

    # 4. Vectorized CLK[27:7] solver on 40%-visibility synthetic captures (Basic 79-ch + AFH 35-ch)
    for mode_name, use_afh, amap in [
        ("Basic 79-ch", False, FULL_AFH_MAP),
        ("AFH 35-ch", True, sum(1 << c for c in range(0, 70, 2))),
    ]:
        lap = 0x375FCA
        uap = 0x5A
        true_clk27 = int(rng.integers(0, 1 << 27))
        true_ul = ((uap & 0x0F) << 24) | lap
        # Simulate 40% visibility across 800 slots + 1 outlier!
        obs = []
        for s_off in range(0, 800, 2):
            if rng.random() < 0.40:
                ch = bt_hop_connection(true_ul, (true_clk27 + s_off) & 0x07FFFFFF, afh_en=use_afh, afh_map=amap)
                obs.append((s_off, ch))
        obs[0] = (obs[0][0], (obs[0][1] + 7) % 79)  # Inject 1 outlier!
        t_start = time.perf_counter()
        c6_true = true_clk27 & 0x3F
        sol_clk, hits, tot, conf, margin = solve_clk27_vectorized(
            uap, lap, obs, [c6_true, c6_true ^ 0x20], afh_en=use_afh, afh_map=amap
        )
        dt = time.perf_counter() - t_start
        assert sol_clk == true_clk27, f"{mode_name} CLK mismatch: got 0x{sol_clk:07X}, want 0x{true_clk27:07X}"
        assert dt < 2.5, f"{mode_name} solve too slow: {dt:.2f} s"
        print(f"[Test 4/5] {mode_name} CLK27 solve ({hits}/{tot} hits, margin={margin}, {dt*1000:.0f} ms) PASS")

    # Both clocks produce the very same 400 observations. A high hit rate
    # without a margin must not count as a unique solution.
    alias_obs = [(s, bt_hop_connection(0xA375FCA, 0x4B543CC + s)) for s in range(0, 800, 2)]
    assert all(bt_hop_connection(0xA375FCA, 0x4BF23CC + s) == ch for s, ch in alias_obs)
    _, hits, total, _, margin = solve_clk27_vectorized(0x5A, 0x375FCA, alias_obs, [0x0C, 0x2C])
    assert hits == total == 400 and margin == 0, "Clock alias incorrectly reported as unique"

    # 5. LMP_set_AFH parser verification
    inst = 0x0123456
    afh_hex = afh_map_to_hex(afh_test)
    lmp_body = bytes([(60 << 1) | 0]) + struct.pack("<I", inst) + bytes([1]) + bytes.fromhex(afh_hex)
    pkt = {"rate_code": 0, "pkt_type_id": 0x3, "crc_ok": True, "payload_bytes": bytes([0x03 | (16 << 3)]) + lmp_body}
    parsed = parse_lmp_set_afh(pkt)
    assert parsed is not None and parsed["afh_instant"] == inst and parsed["afh_en"] is True
    assert parsed["afh_map"] == afh_test and parsed["afh_map_hex"] == afh_hex
    print("[Test 5/8] LMP_set_AFH parser & AFH hex map conversion PASS")

    from bt_bredr_decoder import bt_hec_crc8, bt_whiten

    def make_synth_pfbr(lap_v: int, uap_v: int, rf_ch: int, ts_ns: int, clk6_1: int) -> dict:
        hdr18 = (1 & 0x7) | (0 << 3) | (1 << 7) | (0 << 8) | (0 << 9)
        raw10 = np.array([((hdr18 >> i) & 1) for i in range(10)], dtype=np.int32)
        hec8 = bt_hec_crc8(raw10, uap_v)
        hdr18_bits = np.concatenate([raw10, hec8])
        wh = bt_whiten(hdr18_bits, clk6_1 & 0x3F)
        fec_bits = []
        for b in wh:
            bi = int(b)
            fec_bits.extend([bi, bi, bi])
        all_bits = [1, 0, 1, 0] + fec_bits + [0, 0, 0, 0]
        pay = bytearray(8)
        for i, b in enumerate(all_bits):
            if b:
                pay[i >> 3] |= 1 << (i & 7)
        return {
            "ver_flags": 0x5200,
            "rf_ch": rf_ch,
            "ts_ns": ts_ns,
            "rssi_raw": 1000,
            "noise_raw": 100,
            "cfo_raw": 0,
            "lap": lap_v,
            "seq": 0,
            "pay_bytes": bytes(pay),
        }

    # Test 6/8 & 7/8: AUTO discovery + 2-round dual-band AFH profiling before lock
    sess = ClassicHopTrackSession(target_lap=None, min_acquire_pkts=16, focus_target=True, wall_throttle=False)
    t_lap = 0xCAFE01
    t_uap = 0x42
    t_clk0 = 0x02468AC
    t_ul = ((t_uap & 0x0F) << 24) | t_lap
    map_a = sum(1 << c for c in range(0, 78, 2)) | (1 << 45) | (1 << 55) | (1 << 63)
    ts0 = 5_000_000_000
    emitted: List[str] = []
    bg_lap = 0x112233
    for slot in range(0, 6400, 2):
        dwell_prof = (slot // 400) & 1  # 400 slots = 250 ms per profile
        ch = bt_hop_connection(t_ul, (t_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=map_a)
        lo_ok = (ch <= 41) if dwell_prof == 0 else (ch >= 40)
        if lo_ok:
            emitted.extend(sess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch, ts0 + slot * BT_SLOT_NS, (t_clk0 + slot) & 0x3F)))
        if (slot % 40) == 0:
            emitted.extend(sess.feed_pfbr_frame(make_synth_pfbr(bg_lap, 0x11, 10 if dwell_prof == 0 else 50, ts0 + slot * BT_SLOT_NS + 1000, (t_clk0 + slot) & 0x3F)))
        if sess.state == "TRACKING":
            cur_slot = slot + 2
            break
    assert sess.target_lap == t_lap and sess.state == "TRACKING", f"AUTO failed: {sess.target_lap} {sess.state}"
    assert any(c.startswith(f"LAP 2 {t_lap:06X}") for c in emitted)
    track_cmds = [c for c in emitted if c.startswith("HOP TRACK ")]
    assert len(track_cmds) == 1 and track_cmds[0].endswith(" 1"), f"Bad track cmd: {track_cmds}"
    assert sess.lock is not None and sess.lock["clk27_1"] is not None
    print(f"[Test 6/8] AUTO busiest-link discovery & focus=1 cmd (LAP=0x{t_lap:06X}) PASS")
    print(f"[Test 7/8] 2-round dual-band AFH profiling -> lock ({sess.lock['method']}, dwells={sess.band_dwells_lo}/{sess.band_dwells_hi}) PASS")

    # Test 8/12: Encrypted AFH map change triggers silent in-place HOP AFH 1 (0 rescans / 0 blackout)
    sess.lock_wall_t = time.monotonic() - 10.0
    sess._last_silent_refine_t = 0.0
    map_b = sum(1 << c for c in range(1, 79, 2)) | (1 << 4) | (1 << 12) | (1 << 68)
    silent_afh_cmds: List[str] = []
    for slot in range(cur_slot, cur_slot + 600, 2):
        ch = bt_hop_connection(t_ul, (t_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=map_b)
        out_c = sess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch, ts0 + slot * BT_SLOT_NS, (t_clk0 + slot) & 0x3F))
        silent_afh_cmds.extend(out_c)
        if any(c.startswith("HOP AFH 1 ") for c in out_c):
            cur_slot = slot + 2
            break
    assert sess.rescan_count == 0, f"Unexpected rescan during silent AFH refine: {silent_afh_cmds}"
    assert any(c.startswith("HOP AFH 1 ") for c in silent_afh_cmds), (
        f"Silent AFH refine did not emit HOP AFH 1: {silent_afh_cmds}"
    )
    assert sess.lock is not None and bin(sess.lock["afh_map"]).count("1") == 42, (
        f"Expected 42 channels in silent AFH lock, got {bin(sess.lock['afh_map']).count('1')}"
    )
    fwd_hits = 0
    for slot in range(cur_slot, cur_slot + 400, 2):
        ch = bt_hop_connection(t_ul, (t_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=map_b)
        if bt_hop_connection(t_ul, (t_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=sess.lock["afh_map"]) == ch:
            fwd_hits += 1
        out_c = sess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch, ts0 + slot * BT_SLOT_NS, (t_clk0 + slot) & 0x3F))
        silent_afh_cmds.extend(out_c)
    cur_slot += 400
    assert sess.rescan_count == 0 and fwd_hits >= 185 and sess.lock["afh_map"] == map_b, (
        f"Silent AFH polish failed: hits={fwd_hits}/200, exact={sess.lock['afh_map']==map_b}, rescans={sess.rescan_count}"
    )
    obs_120 = [(s, bt_hop_connection(t_ul, (t_clk0 + s) & 0x07FFFFFF, afh_en=True, afh_map=map_b)) for s in range(0, 240, 2)]
    exact_map, exact_hits, exact_tot, exact_uc = infer_and_refine_afh_map(t_ul, t_clk0, obs_120, {c for _, c in obs_120})
    assert exact_map == map_b and exact_hits == 120 and exact_uc == 42, (
        f"120-obs exact AFH recovery mismatch: hits={exact_hits}/{exact_tot}, uc={exact_uc}"
    )
    print(f"[Test 8/12] Encrypted AFH dynamic change -> silent lock + auto-polish to exact 42ch (0 rescans, fwd={fwd_hits}/200) PASS")

    # Test 9/12: CLKN slip out-of-lock triggers fallback HOP RESCAN 200 -> seamless re-lock
    sess.lock_wall_t = time.monotonic() - 10.0
    sess._last_silent_refine_t = 0.0
    rescanned = False
    relocked = False
    # Slip only the high bits: the observations must still pass header HEC
    # before they can count as hop misses and initiate a rescan.
    slip_clk0 = (t_clk0 + 192) & 0x07FFFFFF
    for slot in range(cur_slot, cur_slot + 6600, 2):
        dwell_prof = ((slot - cur_slot) // 320) & 1
        ch = bt_hop_connection(t_ul, (slip_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=map_b)
        if rescanned:
            lo_ok = (ch <= 41) if dwell_prof == 0 else (ch >= 40)
            if not lo_ok:
                continue
        out_c = sess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch, ts0 + slot * BT_SLOT_NS, (slip_clk0 + slot) & 0x3F))
        if any(c.startswith("HOP RESCAN ") for c in out_c):
            rescanned = True
        if rescanned and any(c.startswith("HOP TRACK ") for c in out_c):
            relocked = True
            break
    assert rescanned and relocked, f"Fallback rescan failed: rescanned={rescanned}, relocked={relocked}"
    assert len(sess.clock_history[t_lap]) == 2
    print("[Test 9/12] CLKN out-of-lock fallback -> HOP RESCAN 200 -> seamless re-lock PASS")

    # Test 9/9: Over-the-air golden silicon vectors from ANTSDR-E310 SNF7 capture (PERM5 bit packing & AFH refiner)
    silicon_vecs = [
        (0xD31560D, hex_to_afh_map("FFFFFFFFFFFFFFFFFF7F"), [(0x341CAAE, 30), (0x341CAD0, 9), (0x341CAD6, 39), (0x341CADC, 27), (0x341CAF4, 3)]),
        (0xA9F526D, hex_to_afh_map("FFFF7FFFFFFFFFFFFF7F"), [(0x1FB9F00, 12), (0x1FB9F02, 8), (0x1FB9F04, 36), (0x1FB9F06, 32), (0x1FBA080, 46)]),
        (0xC375FCA, hex_to_afh_map("3DE0FF0000C003000000"), [(0x67E24D2, 2), (0x67E24D6, 21), (0x67E258C, 49), (0x67E268E, 18), (0x67E2692, 23)]),
    ]
    for ul_s, amap_s, pairs_s in silicon_vecs:
        for ck_s, ch_s in pairs_s:
            got_ch = bt_hop_connection(ul_s, ck_s, afh_en=True, afh_map=amap_s)
            assert got_ch == ch_s, f"Silicon vector mismatch ul=0x{ul_s:07X} clk=0x{ck_s:07X}: got {got_ch}, want {ch_s}"
    # Verify infer_and_refine_afh_map removes a +-48 MHz sweep alias (e.g. ch=75 injected as 1-pkt alias on 20-ch link)
    ul_20 = 0xC375FCA
    clk_20 = 0x67E242E
    amap_20 = hex_to_afh_map("3DE0FF0000C003000000")
    obs_20 = [(s, bt_hop_connection(ul_20, (clk_20 + s) & 0x07FFFFFF, afh_en=True, afh_map=amap_20)) for s in range(0, 200, 2)]
    obs_20_noisy = list(obs_20)
    obs_20_noisy[5] = (obs_20_noisy[5][0], 75)  # 1 spurious alias packet
    obs_set_noisy = {c for _, c in obs_20_noisy}
    ref_map, ref_hits, ref_tot, ref_cnt = infer_and_refine_afh_map(ul_20, clk_20, obs_20_noisy, obs_set_noisy)
    assert ref_hits >= len(obs_20) - 2 and ref_cnt == 20, f"AFH refiner failed: hits={ref_hits}/{ref_tot}, cnt={ref_cnt}"
    print("[Test 10/12] Real OTA silicon vectors (0x31560D/0x9F526D/0x375FCA) & AFH alias refiner PASS")

    # Test 10/10: Async background CLK27+AFH solver stays non-blocking on feed_pfbr_frame()
    asess = ClassicHopTrackSession(
        target_lap=t_lap, known_uap=t_uap, min_acquire_pkts=16, focus_target=True, wall_throttle=False, async_solve=True
    )
    async_cmds: List[str] = []
    max_feed_ms = 0.0
    for slot in range(0, 4800, 2):
        dwell_prof = (slot // 400) & 1
        ch = bt_hop_connection(t_ul, (t_clk0 + slot) & 0x07FFFFFF, afh_en=True, afh_map=map_a)
        lo_ok = (ch <= 41) if dwell_prof == 0 else (ch >= 40)
        if lo_ok:
            t_f0 = time.monotonic()
            async_cmds.extend(asess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch, ts0 + slot * BT_SLOT_NS, (t_clk0 + slot) & 0x3F)))
            dt_ms = (time.monotonic() - t_f0) * 1000.0
            if dt_ms > max_feed_ms:
                max_feed_ms = dt_ms
        if asess.state == "TRACKING":
            break
    deadline = time.monotonic() + 10.0
    while asess.state != "TRACKING" and time.monotonic() < deadline:
        time.sleep(0.05)
        async_cmds.extend(asess.poll_pending_cmds())
    async_cmds.extend(asess.poll_pending_cmds())
    asess.close()
    assert asess.state == "TRACKING" and any(c.startswith("HOP TRACK ") for c in async_cmds), (
        f"Async solver failed: state={asess.state}, cmds={async_cmds}"
    )
    print(f"[Test 11/12] Async background CLK27+AFH solver (max feed={max_feed_ms:.2f} ms, non-blocking) PASS")

    # Test 11/11: Deterministic CLKN-preserving Basic-79 reconnect tracking (disconnect >= 1.0s silence)
    rsess = ClassicHopTrackSession(target_lap=t_lap, known_uap=t_uap, focus_target=True)
    rsess.state = "TRACKING"
    rsess.lock = {
        "method": "AFH(40ch)",
        "lap": t_lap,
        "uap": t_uap,
        "clk27_1": t_clk0,
        "ts_anchor_ns": ts0,
        "afh_en": True,
        "afh_map": map_a,
        "hits": 40,
        "total": 40,
        "confidence": 1.0,
    }
    t_wall0 = 1000.0
    rsess.last_target_pkt_wall_t = t_wall0
    rsess.lock_wall_t = t_wall0
    assert rsess.check_silence_reconnect(t_wall0 + 1.8) == [], "False reconnect trigger on Sniff gap (< 2.5 s)!"
    sil_cmds = rsess.check_silence_reconnect(t_wall0 + 2.8)
    assert sil_cmds == [f"HOP AFH 0 {afh_map_to_hex(FULL_AFH_MAP)}"], f"Bad reconnect cmd: {sil_cmds}"
    assert rsess.state == "TRACKING" and rsess.awaiting_reconnect and (not rsess.lock["afh_en"]) and rsess.rescan_count == 0
    assert rsess.on_board_stat("ACK HOP STAT hw=PL mode=TRACK hits=0 misses=20") == [], "STAT wiped CLKN during silence!"
    for k in range(10):
        slot_r = 6400 + 2 * k  # 4.0 s later in real time with continuous CLKN
        bch = bt_hop_connection(t_ul, (t_clk0 + slot_r) & 0x07FFFFFF, afh_en=False, afh_map=FULL_AFH_MAP)
        rsess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, bch, ts0 + slot_r * BT_SLOT_NS, (t_clk0 + slot_r) & 0x3F))
    assert (not rsess.awaiting_reconnect) and rsess.track_hits == 10 and rsess.track_misses == 0 and rsess.rescan_count == 0
    assert rsess.clock_history[t_lap] == [(t_uap, t_clk0 + 6400, ts0 + 6400 * BT_SLOT_NS)]
    print("[Test 12/13] CLKN-preserving Basic-79 reconnect tracking (4s gap -> 10/10 hits, 0 rescans) PASS")

    # Test 13/13: 600s (+15 ppm) live crystal drift + 3.0s & 20.0s reconnect gaps (PL phase re-center)
    dsess = ClassicHopTrackSession(target_lap=t_lap, known_uap=t_uap, focus_target=True, wall_throttle=False)
    dsess.state = "TRACKING"
    dsess.lock = {
        "method": "BASIC79",
        "lap": t_lap,
        "uap": t_uap,
        "clk27_1": t_clk0,
        "ts_anchor_ns": ts0,
        "afh_en": False,
        "afh_map": FULL_AFH_MAP,
        "hits": 40,
        "total": 40,
        "confidence": 1.0,
    }
    dsess.lock_wall_t = 1000.0
    dsess.last_target_pkt_wall_t = 1000.0
    recenter_cmds: List[str] = []
    # Phase 1: 0..200s (0..320000 slots) with +15 ppm drift
    for sl in range(0, 320000, 1600):
        ch_d = bt_hop_connection(t_ul, (t_clk0 + sl) & 0x07FFFFFF, afh_en=False, afh_map=FULL_AFH_MAP)
        ts_d = ts0 + int(round(sl * BT_SLOT_NS * (1.0 + 15e-6)))
        recenter_cmds.extend(dsess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch_d, ts_d, (t_clk0 + sl) & 0x3F)))
    # Gap 1: 3.0s (4800 slots) -> 203s..400s
    for sl in range(324800, 640000, 1600):
        ch_d = bt_hop_connection(t_ul, (t_clk0 + sl) & 0x07FFFFFF, afh_en=False, afh_map=FULL_AFH_MAP)
        ts_d = ts0 + int(round(sl * BT_SLOT_NS * (1.0 + 15e-6)))
        recenter_cmds.extend(dsess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch_d, ts_d, (t_clk0 + sl) & 0x3F)))
    # Gap 2: 20.0s (32000 slots) -> 420s..600s
    for sl in range(672000, 960000, 1600):
        ch_d = bt_hop_connection(t_ul, (t_clk0 + sl) & 0x07FFFFFF, afh_en=False, afh_map=FULL_AFH_MAP)
        ts_d = ts0 + int(round(sl * BT_SLOT_NS * (1.0 + 15e-6)))
        recenter_cmds.extend(dsess.feed_pfbr_frame(make_synth_pfbr(t_lap, t_uap, ch_d, ts_d, (t_clk0 + sl) & 0x3F)))
    tot_d = dsess.track_hits + dsess.track_misses
    hit_rate_d = dsess.track_hits / float(max(1, tot_d))
    end_ts_d = ts0 + int(round(960000 * BT_SLOT_NS * (1.0 + 15e-6)))
    true_anchor_end = ts0 + int(round(960000 * BT_SLOT_NS * 15e-6))
    anchor_err_us = abs(dsess.effective_ts_anchor_ns(end_ts_d) - true_anchor_end) / 1e3
    assert dsess.rescan_count == 0, f"Unexpected rescan during crystal drift: {dsess.rescan_count}"
    assert hit_rate_d >= 0.95, f"Low hit rate under +15 ppm drift: {dsess.track_hits}/{tot_d}"
    assert anchor_err_us <= 80.0, f"Anchor error too high: {anchor_err_us:.1f} us"
    assert any(c.startswith(f"HOP TRACK {t_lap:06X} ") and " 0 FFFFFFFFFFFFFFFFFF7F " in c for c in recenter_cmds), (
        f"Expected PL phase re-center HOP TRACK after 20s gap, got: {recenter_cmds}"
    )
    print(
        f"[Test 13/14] 600s +15 ppm live crystal drift + 20s gap PL re-center "
        f"(hits={dsess.track_hits}/{tot_d}, err={anchor_err_us:.1f}us, 0 rescans) PASS"
    )

    # Test 14/14: Stage 9 Page Scan vectors + Dual-MAC PAGE_WATCH FHS/LMP/Reconnect flow
    assert [(x, bt_hop_page_scan(0x6848C7E, x)) for x in (0, 1, 4)] == [(0, 43), (1, 13), (4, 47)]
    assert [(x, bt_hop_page_scan(0xBADE9FC, x)) for x in (0, 1, 4)] == [(0, 23), (1, 13), (4, 43)]
    psess = ClassicHopTrackSession(
        target_lap=None,
        pair_addrs=(0xE00AF6848C7E, 0x648FDBADE9FC),
        pair_only=False,
        focus_target=False,
        wall_throttle=False,
    )
    assert psess.state == "PAGE_WATCH" and psess.pair_laps == (0x848C7E, 0xADE9FC)
    # Feed a 68us ID frame (phy=4, pay=0) -> must stay in PAGE_WATCH without breaking acquisition
    psess.feed_pfbr_frame({"lap": 0x848C7E, "rf_ch": 43, "ts_ns": 1000, "phy": 4, "pay_bytes": b"", "promisc": False, "rssi": -25, "noise": -80, "cfo_hz": 0, "edr_phase": False})
    assert psess.state == "PAGE_WATCH"
    # Test LMP_clkoffset_res + LMP_switch_req parsers on synthetic CRC-valid payload
    def _mk_lmp_pkt(body: bytes) -> dict:
        acl_hdr = bytes([3 | (len(body) << 3)])
        raw = acl_hdr + body
        return {"payload_bytes": raw + b"\x00\x00", "crc_ok": True, "rate_code": 0, "pkt_type_id": 0x3}
    res_co = parse_lmp_clkoffset_res(_mk_lmp_pkt(bytes([(6 << 1) | 0]) + struct.pack("<H", 0x1234)))
    assert res_co == {"offset_15b": 0x1234}, f"Bad clkoffset parse: {res_co}"
    res_sw = parse_lmp_switch_req(_mk_lmp_pkt(bytes([(19 << 1) | 0]) + struct.pack("<I", 0x0123456)))
    assert res_sw == {"switch_instant_clk27_1": 0x0123456}, f"Bad switch_req parse: {res_sw}"
    # Silence reconnect while pair_addrs active -> emits HOP PAGE instead of HOP AFH 0
    psess.state = "TRACKING"
    psess.lock = {"method": "FHS", "lap": 0xADE9FC, "uap": 0xDB, "clk27_1": 0x0123456, "ts_anchor_ns": ts0, "afh_en": False, "afh_map": FULL_AFH_MAP, "hits": 1, "total": 1, "confidence": 1.0}
    psess.target_lap = 0xADE9FC
    psess.peer_clkn_map[0xADE9FC] = (0x0123456, ts0)
    psess.peer_clkn_map[0x848C7E] = (0x02468AC, ts0)
    psess.last_target_pkt_wall_t = 1000.0
    psess.last_target_pkt_ts_ns = ts0
    re_cmds = psess.check_silence_reconnect(1003.0)
    assert len(re_cmds) == 1 and re_cmds[0].startswith("HOP PAGE 6848C7E BADE9FC 1 "), f"Bad HOP PAGE cmd: {re_cmds}"
    # Verify TWS LT=7 anti-hijack: 30 LT=7 frames on 0xADE9FC must be ignored and keep state == PAGE_WATCH
    def make_lt7_pfbr(lap_v: int, uap_v: int, rf_ch: int, ts_ns: int, clk6_1: int) -> dict:
        hdr18 = (7 & 0x7) | (1 << 3) | (1 << 7)  # LT=7 POLL
        raw10 = np.array([((hdr18 >> i) & 1) for i in range(10)], dtype=np.int32)
        hec8 = bt_hec_crc8(raw10, uap_v)
        wh = bt_whiten(np.concatenate([raw10, hec8]), clk6_1 & 0x3F)
        fec_bits = []
        for b in wh:
            bi = int(b)
            fec_bits.extend([bi, bi, bi])
        all_bits = [1, 0, 1, 0] + fec_bits + [0, 0, 0, 0]
        pay = bytearray(8)
        for i, b in enumerate(all_bits):
            if b:
                pay[i >> 3] |= 1 << (i & 7)
        return {"ver_flags": 0x5203, "rf_ch": rf_ch, "ts_ns": ts_ns, "rssi_raw": 10000, "noise_raw": 100, "cfo_raw": 0, "lap": lap_v, "seq": 0, "pay_bytes": bytes(pay)}
    tws_sess = ClassicHopTrackSession(target_lap=None, pair_addrs=(0xE00AF6848C7E, 0x648FDBADE9FC), pair_only=True, wall_throttle=False)
    for k in range(30):
        tws_cmds = tws_sess.feed_pfbr_frame(make_lt7_pfbr(0xADE9FC, 0xDB, 1 + (k % 30), ts0 + k * 625_000, k & 0x3F))
        assert tws_cmds == [], f"Unexpected cmd from TWS LT=7: {tws_cmds}"
    assert tws_sess.state == "PAGE_WATCH" and tws_sess._pair_lt7_cnt[0xADE9FC] >= 24 and not tws_sess.pair_raw_frames[0xADE9FC]
    # Verify _trigger_rescan emits HOP PAGE instead of HOP RESCAN 200 in --pair mode
    tws_sess.peer_clkn_map[0x848C7E] = (0x0100000, ts0)
    rs_page = tws_sess._trigger_rescan()
    assert tws_sess.state == "PAGE_WATCH" and rs_page and rs_page[0].startswith("HOP PAGE 6848C7E BADE9FC "), f"Bad rescan PAGE cmd: {rs_page}"
    # Verify 6 Paging ID bursts arriving >=0.3s after last target packet in TRACKING trigger immediate HOP PAGE
    id_trig_sess = ClassicHopTrackSession(target_lap=None, pair_addrs=(0xE00AF6848C7E, 0x648FDBADE9FC), pair_only=True, wall_throttle=False)
    id_trig_sess.state = "TRACKING"
    id_trig_sess.target_lap = 0x848C7E
    id_trig_sess.lock = {"method": "FHS", "lap": 0x848C7E, "uap": 0xF6, "clk27_1": 0x0100000, "ts_anchor_ns": ts0, "afh_en": False, "afh_map": FULL_AFH_MAP, "hits": 1, "total": 1, "confidence": 1.0}
    id_trig_sess.peer_clkn_map[0x848C7E] = (0x0100000, ts0)
    id_trig_sess.peer_clkn_map[0xADE9FC] = (0x0200000, ts0)
    id_trig_sess.last_target_pkt_ts_ns = ts0
    got_page_cmds: List[str] = []
    for k_id in range(6):
        c_id = id_trig_sess.feed_pfbr_frame({"ver_flags": 0x5402, "rf_ch": 1 + k_id * 2, "ts_ns": ts0 + 500_000_000 + k_id * 1_250_000, "rssi_raw": 10000, "noise_raw": 100, "cfo_raw": 0, "lap": 0xADE9FC, "seq": k_id, "pay_bytes": b""})
        got_page_cmds.extend(c_id)
    assert id_trig_sess.state == "PAGE_WATCH" and len(got_page_cmds) == 1 and got_page_cmds[0].startswith("HOP PAGE 6848C7E BADE9FC "), (
        f"Paging ID burst did not arm instant PAGE_WATCH: state={id_trig_sess.state}, cmds={got_page_cmds}"
    )
    print("[Test 14/14] Stage 9 Page Scan kernels, LMP parsers, ID filter, TWS LT=7 guard & HOP PAGE reconnect PASS")
    print(">>> ALL STAGE 9 HOP TRACKER SELF-TESTS (14/14) PASSED! <<<")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Classic BT BR/EDR Hop Kernel & CLK27 Solver")
    parser.add_argument("--self-test", action="store_true", help="Run Stage 5D hop kernel & solver self-tests")
    args = parser.parse_args()
    if args.self_test:
        run_self_test()
    else:
        parser.print_help()
