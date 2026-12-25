#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ANTSDR-E310 Stage 5 Classic Bluetooth BR/EDR Extension:
  - Official Bluetooth SIG 64-bit Sync Word Generator (Core Spec Vol 2 Part B 6.3.3)
  - Classic BR FEC 1/3 Header Decoder + Blind 64-Seed CLK[6:1] De-Whitener + CRC-8 HEC
  - Classic BR FEC 2/3 (15,10) Hamming Decoder + CRC-16 CCITT Validator
  - FHS (BD_ADDR / CoD / CLK[27:2] / EIR), EIR (Device Name / UUIDs), & ACL DM/DH Decoders
  - Classic EDR Coherent pi/4-DQPSK (2 Mbps) & 8DPSK (3 Mbps) Demodulator from
    PL 8-bit 2-sps CORDIC Phase Captures ("PFBR" Mode 1)
  - Dual-Mode ("PFBS" BLE + "PFBR" Classic BR/EDR) Stream Parser
  - Standard Wireshark `LINKTYPE_BLUETOOTH_BREDR_BB` (DLT = 255) PCAP Exporter
  - Vivado Dual-Mode Simulation Stimulus Generator (`--gen-sim`)
"""

import argparse
import math
import re
import struct
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

import numpy as np

try:
    from numba import njit
except ImportError:  # Keep the pure-Python demodulator when Numba is not installed.
    njit = None

from analyze_ble_ila import (
    BLE_ADV_AA,
    BLE_CRC_INIT,
    FS_CH,
    ble_crc24,
    ble_dewhiten,
    bits_to_bytes_lsb,
    bytes_to_bits_lsb,
)
from ble_sniffer_stage3_host import analyze_stage3_stream, print_summary as print_ble_summary
from bttrp_pcap_exporter import write_ellisys_bttrp, write_wireshark_pcap

SCRIPT_DIR = Path(__file__).resolve().parent
SIM_DATA_DIR = SCRIPT_DIR / "sim_data"

PFBS_MAGIC = 0x50464253  # "PFBS" (BLE)
PFBR_MAGIC = 0x50464252  # "PFBR" (Classic BR/EDR)

# Libpcap LINKTYPE_BLUETOOTH_BREDR_BB (DLT = 255)
PCAP_MAGIC_NS = 0xA1B23C4D
DLT_BLUETOOTH_BREDR_BB = 255

BREDR_FLAG_DEWHITENED        = 0x0001
BREDR_FLAG_SIG_POWER_VALID   = 0x0002
BREDR_FLAG_NOISE_POWER_VALID = 0x0004
BREDR_FLAG_BR_HEADER_VALID   = 0x0008
BREDR_FLAG_PAYLOAD_INCLUDED  = 0x0010
BREDR_FLAG_REF_LAP_VALID     = 0x0020
BREDR_FLAG_HEC_CHECKED       = 0x0040
BREDR_FLAG_HEC_VALID         = 0x0080
BREDR_FLAG_CRC_CHECKED       = 0x0100
BREDR_FLAG_CRC_VALID         = 0x0200
BREDR_FLAG_REF_UAP_VALID     = 0x0400

# Well-known Inquiry LAPs
BT_GIAC_LAP = 0x9E8B33
BT_LIAC_LAP = 0x9E8B00

# Classic BR/EDR Packet Types (4-bit TYPE field in 18-bit Header)
BR_PKT_TYPES = {
    0x0: "NULL",
    0x1: "POLL",
    0x2: "FHS",
    0x3: "DM1",
    0x4: "DH1/2-DH1",
    0x5: "HV1",
    0x6: "HV2/2-EV3",
    0x7: "HV3/EV3/3-EV3",
    0x8: "DV/3-DH1",
    0x9: "AUX1",
    0xA: "DM3/2-DH3",
    0xB: "DH3/3-DH3",
    0xC: "EV4/2-EV5",
    0xD: "EV5/3-EV5",
    0xE: "DM5/2-DH5",
    0xF: "DH5/3-DH5",
}

# Bluetooth Core Spec Vol 2 Part B §6.3.4: 11-symbol EDR Sync Sequence (10 phase transitions)
EDR_SYNC_DPHI = np.array(
    [+3, -3, +3, -3, +3, -3, -3, +3, +3, +3], dtype=np.float64
) * (math.pi / 4.0)
# Hardware `tdm_bredr_sync_framer.v` stores 64 GFSK bits (4b trailer + 54b hdr + 6b guard/s0)
# before phase recording (`raw_pay[8:]`), exposing symbols s1..s10 (the trailing 9 transitions).
# Matching this 9-transition suffix aligns `s10 = phi[start + 18]` identically whether s0 is clipped or present!
EDR_SYNC_TAIL9_DPHI = EDR_SYNC_DPHI[1:]

# Core Spec Vol 2 Part A 3.2.2: pi/4-DQPSK (2 bits/sym) & 8DPSK (3 bits/sym)
PI4_DQPSK_MAP = {
    (0, 0): +1 * math.pi / 4.0,
    (0, 1): +3 * math.pi / 4.0,
    (1, 1): -3 * math.pi / 4.0,
    (1, 0): -1 * math.pi / 4.0,
}

DPSK8_MAP = {
    (0, 0, 0):  0 * math.pi / 4.0,
    (0, 0, 1): +1 * math.pi / 4.0,
    (0, 1, 1): +2 * math.pi / 4.0,
    (0, 1, 0): +3 * math.pi / 4.0,
    (1, 1, 0): +4 * math.pi / 4.0,
    (1, 1, 1): -3 * math.pi / 4.0,
    (1, 0, 1): -2 * math.pi / 4.0,
    (1, 0, 0): -1 * math.pi / 4.0,
}


def bitrev(val: int, width: int) -> int:
    out = 0
    for i in range(width):
        if (val >> i) & 1:
            out |= 1 << (width - 1 - i)
    return out


def lap_to_sync_word(lap: int) -> int:
    """
    Bluetooth Core Spec Vol 2 Part B Section 6.3.3:
    Compute exact 64-bit Sync Word (MSB=bit63 Barker, LSB=bit0 transmitted first).
    Verified: lap_to_sync_word(0x9E8B33) == 0x4E7A2CCE331A3AE2
              (bitrev == 0x475C58CC73345E72 official SIG GIAC).
    """
    lap &= 0xFFFFFF
    barker = 0x13 if (lap & 0x800000) else 0x2C
    info30 = (barker << 24) | lap
    pn64 = 0x83848D96BBCC54FC
    g_bch = 0o260534236651  # 35-bit BCH(64,30) generator polynomial
    x = info30 ^ ((pn64 >> 34) & 0x3FFFFFFF)
    rem = x << 34
    for bit in range(63, 33, -1):
        if (rem >> bit) & 1:
            rem ^= g_bch << (bit - 34)
    return ((x << 34) | rem) ^ pn64


def _bt_whiten_lfsr(bits: np.ndarray, clk6_1: int) -> np.ndarray:
    """Bit-at-a-time whitening LFSR. Used only to build the cached stream."""
    c = clk6_1 & 0x3F
    s = [(c >> i) & 1 for i in range(6)] + [1]
    out = np.empty(len(bits), dtype=np.int32)
    for k in range(len(bits)):
        b = s[6]
        out[k] = int(bits[k]) ^ b
        s = [b, s[0], s[1], s[2], s[3] ^ b, s[4], s[5]]
    return out


# One period of the length-127 whitening sequence for every CLK[6:1].
_WHITEN_STREAM = np.stack([
    _bt_whiten_lfsr(np.zeros(127, dtype=np.int32), c) for c in range(64)
])


def bt_whiten(bits: np.ndarray, clk6_1: int) -> np.ndarray:
    """
    Classic Bluetooth 7-bit whitening LFSR (Core Spec Vol 2 Part B Section 7.2):
    g(D) = D^7 + D^4 + 1, initialized as [CLK1, CLK2, CLK3, CLK4, CLK5, CLK6, 1]
    (stage 6 shifted out first: 1, CLK6, CLK5, CLK4, CLK3, CLK2, CLK1, ...).
    Verified 120/120 (100.0% HEC pass) on real OTA Classic BR/EDR hardware!
    """
    n = len(bits)
    if n == 0:
        return np.empty(0, dtype=np.int32)
    c = int(clk6_1) & 0x3F
    if n <= 127:
        mask = _WHITEN_STREAM[c, :n]
    else:
        reps = (n + 126) // 127
        mask = np.tile(_WHITEN_STREAM[c], reps)[:n]
    return np.asarray(bits, dtype=np.int32) ^ mask


def reverse_uap_from_hec(hdr10_bits: np.ndarray, hec8_bits: np.ndarray) -> int:
    """Reverse Bluetooth CRC-8 HEC over 10 header bits to recover exact 8-bit UAP."""
    reg = list(reversed([int(b) for b in hec8_bits]))
    for bit in reversed([int(b) for b in hdr10_bits]):
        fb = reg[0]
        prev7 = fb ^ bit
        reg = [
            reg[1] ^ fb,
            reg[2] ^ fb,
            reg[3],
            reg[4],
            reg[5] ^ fb,
            reg[6],
            reg[7] ^ fb,
            prev7,
        ]
    uap = 0
    for i in range(8):
        if reg[i]:
            uap |= 1 << i
    return uap


def auto_recover_uap_and_clk(
    br_frames: List[dict],
    uap_by_lap: Dict[int, int],
    verbose: bool = True,
) -> Dict[int, Tuple[int, int, int]]:
    """
    Blindly recover exact (UAP, clk0_6_1, t0_ns) per LAP using slot-synchronized
    (625 us/slot) HEC reverse-voting across all zero-FEC-error frames!
    """
    from collections import Counter

    by_lap: Dict[int, List[dict]] = {}
    for fr in br_frames:
        by_lap.setdefault(fr["lap"], []).append(fr)

    clk_lock_by_lap: Dict[int, Tuple[int, int, int]] = {}
    wtab = [bt_whiten(np.zeros(18, dtype=np.int32), c) for c in range(64)]

    for lap, flist in by_lap.items():
        if lap in (BT_GIAC_LAP, BT_LIAC_LAP):
            continue
        clean = []
        for fr in flist:
            if len(fr["pay_bytes"]) >= 8:
                h18, ce = fec13_decode(bytes_to_bits_lsb(fr["pay_bytes"][:8])[4:58])
                if ce == 0:
                    clean.append((fr["ts_ns"], h18))
        if len(clean) < 3:
            continue
        t0 = clean[0][0]
        sample = clean[:150]
        known_uap = uap_by_lap.get(lap, None)
        votes = Counter()
        for ts, h18 in sample:
            sd = int(round((ts - t0) / 625000.0))
            for c0 in range(64):
                h = h18 ^ wtab[(c0 + sd) & 63]
                u = reverse_uap_from_hec(h[:10], h[10:18])
                if known_uap is None or u == known_uap:
                    votes[(c0, u)] += 1
        if votes:
            best_cnt = votes.most_common(1)[0][1]
            # Break the exact mod-64 CLK6 (0x20) linear alias tie using FLOW==1 & valid ACL types!
            tied = [(c0, u) for (c0, u), cnt in votes.items() if cnt >= best_cnt - 1]
            def tie_score(cand):
                c0, _ = cand
                flow_ones = 0
                null_or_dh = 0
                for ts, h18 in sample:
                    sd = int(round((ts - t0) / 625000.0))
                    h = h18 ^ wtab[(c0 + sd) & 63]
                    if h[7] == 1:  # FLOW == 1 (normal ACL flow control)
                        flow_ones += 1
                    pt = int(h[3]) | (int(h[4]) << 1) | (int(h[5]) << 2) | (int(h[6]) << 3)
                    if pt in (0x0, 0x1, 0x3, 0x4, 0xA, 0xB, 0xE, 0xF):
                        null_or_dh += 1
                return (flow_ones + null_or_dh)
            best_c0, best_uap = max(tied, key=tie_score)
            cnt = votes[(best_c0, best_uap)]
            if cnt >= max(3, int(0.4 * len(sample))):
                uap_by_lap[lap] = best_uap
                clk_lock_by_lap[lap] = (best_uap, best_c0, t0)
                if verbose:
                    print(
                        f"[Auto-UAP] LAP=0x{lap:06X} -> 自动破解精确 UAP=0x{best_uap:02X}, "
                        f"CLK0[6:1]=0x{best_c0:02X} ({cnt}/{len(sample)} 帧 625us 槽位 HEC 一致!)"
                    )
    return clk_lock_by_lap


def bt_hec_crc8(hdr10_bits: np.ndarray, uap: int) -> np.ndarray:
    """
    Classic Bluetooth 8-bit HEC CRC (Core Spec Vol 2 Part B 7.1.1):
    g(D) = D^8 + D^7 + D^5 + D^2 + D + 1 (feedback taps 0,1,2,5,7),
    initialized with 8-bit UAP (LSB at stage 0, MSB at stage 7).
    Returns 8 HEC bits in over-the-air transmission order (stage 7 first).
    """
    reg = [(uap >> i) & 1 for i in range(8)]
    for bit in hdr10_bits:
        fb = int(bit) ^ reg[7]
        reg = [
            fb,
            reg[0] ^ fb,
            reg[1] ^ fb,
            reg[2],
            reg[3],
            reg[4] ^ fb,
            reg[5],
            reg[6] ^ fb,
        ]
    return np.array(list(reversed(reg)), dtype=np.int32)


def _bt_crc16_python(data_bits: np.ndarray, uap: int) -> np.ndarray:
    reg = [(uap >> i) & 1 for i in range(8)] + [0] * 8
    for bit in data_bits:
        fb = int(bit) ^ reg[15]
        reg = [
            fb,
            reg[0], reg[1], reg[2], reg[3],
            reg[4] ^ fb,
            reg[5], reg[6], reg[7], reg[8], reg[9], reg[10],
            reg[11] ^ fb,
            reg[12], reg[13], reg[14],
        ]
    return np.array(list(reversed(reg)), dtype=np.int32)


if njit is not None:
    @njit(cache=True)
    def _bt_crc16_numba(bits, uap):
        reg = uap & 0xFF
        for i in range(len(bits)):
            bit = int(bits[i]) & 1
            fb = bit ^ ((reg >> 15) & 1)
            reg = (
                fb
                | ((reg & 1) << 1)
                | (((reg >> 1) & 1) << 2)
                | (((reg >> 2) & 1) << 3)
                | (((reg >> 3) & 1) << 4)
                | ((((reg >> 4) & 1) ^ fb) << 5)
                | (((reg >> 5) & 1) << 6)
                | (((reg >> 6) & 1) << 7)
                | (((reg >> 7) & 1) << 8)
                | (((reg >> 8) & 1) << 9)
                | (((reg >> 9) & 1) << 10)
                | (((reg >> 10) & 1) << 11)
                | ((((reg >> 11) & 1) ^ fb) << 12)
                | (((reg >> 12) & 1) << 13)
                | (((reg >> 13) & 1) << 14)
                | (((reg >> 14) & 1) << 15)
            )
        out = np.empty(16, dtype=np.int32)
        for i in range(16):
            out[i] = (reg >> (15 - i)) & 1
        return out


def bt_crc16(data_bits: np.ndarray, uap: int) -> np.ndarray:
    """
    Classic Bluetooth 16-bit payload CRC-CCITT (Vol 2 Part B 7.1.1 / Fig. 7.2):
    g(D) = D^16 + D^12 + D^5 + 1, initialized with UAP in lower byte (stages 0..7,
    LSB at stage 0, MSB at stage 7) and 0 in stages 8..15.
    Verified bit-for-bit against Ellisys official HfpSco.bttrp (FHS + DM1).
    """
    if njit is not None and len(data_bits) > 0:
        return _bt_crc16_numba(np.asarray(data_bits), int(uap) & 0xFF)
    return _bt_crc16_python(data_bits, uap)


_BT_CRC16_SYN_TABLE: Dict[int, int] = {}

_LMP_STRICT_LEN_BY_OP: Dict[int, Optional[int]] = {
    3: 2, 4: 3, 5: 1, 6: 3, 7: 1,
    11: 17, 12: 5, 15: 2, 16: 2, 17: 17, 18: 1, 19: 5,
    37: 6, 39: 9, 40: 9, 49: 1, 51: 1, 52: 9, 60: 16,
    127: None,
}


def _get_bt_crc16_syn_table(max_bits: int = 160) -> Dict[int, int]:
    """Lazily build syndrome -> bit-distance-from-end table for g(x)=x^16+x^12+x^5+1 (0x1021)."""
    if not _BT_CRC16_SYN_TABLE:
        # Advance impulse [1, 0, ..., 0] backwards; MSB of reg is reg[15] matching bt_crc16 output[0]
        state = 0
        for d in range(max_bits):
            if d == 0:
                # 1-bit error at last PDU bit injects fb=1 -> polynomial 0x1021 (bits 15..0 -> 15..12..5..0)
                # Verify directly by 1-step shift on empty state with fb=1: sets bit 0, bit 5, bit 12
                state = (1 << 12) | (1 << 5) | (1 << 0)
            else:
                msb = (state >> 15) & 1
                state = (state << 1) & 0xFFFF
                if msb:
                    state ^= 0x1021
            _BT_CRC16_SYN_TABLE[state] = d
    return _BT_CRC16_SYN_TABLE


def bt_crc16_correct_1bit(
    pdu_bits: np.ndarray, rx_crc_bits: np.ndarray, uap: int
) -> Optional[Tuple[np.ndarray, np.ndarray, int]]:
    """
    Attempt GF(2) O(1) single-bit syndrome error correction on unencrypted BR/EDR CRC-16.
    Returns (fixed_pdu_bits, fixed_crc_bits, flipped_bit_idx) or None.
    """
    n_pdu = len(pdu_bits)
    if n_pdu <= 0 or n_pdu > 160 or len(rx_crc_bits) != 16:
        return None
    calc = bt_crc16(pdu_bits, uap)
    calc_i = 0
    rx_i = 0
    for i in range(16):
        calc_i = (calc_i << 1) | int(calc[i])
        rx_i = (rx_i << 1) | int(rx_crc_bits[i])
    syn = calc_i ^ rx_i
    if syn == 0:
        return None
    # Single-bit error inside the 16-bit CRC field
    if (syn & (syn - 1)) == 0:
        bit_pos_from_msb = 15 - (syn.bit_length() - 1)
        fixed_crc = rx_crc_bits.copy()
        fixed_crc[bit_pos_from_msb] ^= 1
        if np.array_equal(calc, fixed_crc):
            return pdu_bits, fixed_crc, n_pdu + bit_pos_from_msb
        return None
    # Single-bit error inside the PDU field
    syn_tab = _get_bt_crc16_syn_table(160)
    dist = syn_tab.get(syn)
    if dist is not None and dist < n_pdu:
        bit_idx = n_pdu - 1 - dist
        fixed_pdu = pdu_bits.copy()
        fixed_pdu[bit_idx] ^= 1
        if np.array_equal(bt_crc16(fixed_pdu, uap), rx_crc_bits):
            return fixed_pdu, rx_crc_bits, bit_idx
    return None


def fec13_encode(bits: np.ndarray) -> np.ndarray:
    return np.repeat(bits.astype(np.int32), 3)


def fec13_decode(bits54: np.ndarray) -> Tuple[np.ndarray, int]:
    """Decode 54-bit FEC 1/3 header -> (18 bits, corrected_bit_count)."""
    out = np.zeros(18, dtype=np.int32)
    errs = 0
    for i in range(18):
        s = int(bits54[3 * i]) + int(bits54[3 * i + 1]) + int(bits54[3 * i + 2])
        if s >= 2:
            out[i] = 1
            errs += (3 - s)
        else:
            out[i] = 0
            errs += s
    return out, errs


def fec23_encode(data_bits: np.ndarray) -> np.ndarray:
    """Encode bitstream with Classic BT (15,10) shortened Hamming code g(D)=D^5+D^4+D^2+1."""
    pad = (-len(data_bits)) % 10
    padded = np.concatenate([data_bits, np.zeros(pad, dtype=np.int32)]) if pad else data_bits
    out = []
    for off in range(0, len(padded), 10):
        blk = padded[off : off + 10]
        reg = [0, 0, 0, 0, 0]
        for b in blk:
            fb = int(b) ^ reg[4]
            reg = [fb, reg[0], reg[1] ^ fb, reg[2], reg[3] ^ fb]
        out.append(blk)
        out.append(np.array(list(reversed(reg)), dtype=np.int32))
    return np.concatenate(out) if out else np.zeros(0, dtype=np.int32)


def _fec23_calc_syn(blk15) -> int:
    reg = [0, 0, 0, 0, 0]
    for b in blk15[:10]:
        fb = int(b) ^ reg[4]
        reg = [fb, reg[0], reg[1] ^ fb, reg[2], reg[3] ^ fb]
    exp_par = list(reversed(reg))
    syn = 0
    for i in range(5):
        if exp_par[i] != int(blk15[10 + i]):
            syn |= 1 << i
    return syn


_FEC23_SYN_TO_POS: Dict[int, int] = {}
for _fec_pos in range(15):
    _fec_vec = np.zeros(15, dtype=np.int32)
    _fec_vec[_fec_pos] = 1
    _FEC23_SYN_TO_POS[_fec23_calc_syn(_fec_vec)] = _fec_pos
del _fec_pos, _fec_vec


def fec23_decode(enc_bits: np.ndarray) -> Tuple[np.ndarray, int]:
    """Decode (15,10) Hamming blocks with single-bit error correction."""
    calc_syn = _fec23_calc_syn
    syn_to_pos = _FEC23_SYN_TO_POS
    n_blks = len(enc_bits) // 15
    out = []
    corrected = 0
    for k in range(n_blks):
        blk = enc_bits[15 * k : 15 * k + 15].copy()
        syn = calc_syn(blk)
        if syn != 0 and syn in syn_to_pos:
            blk[syn_to_pos[syn]] ^= 1
            corrected += 1
        out.append(blk[:10])
    return (np.concatenate(out) if out else np.zeros(0, dtype=np.int32)), corrected


def decode_fhs_payload(payload_bits: np.ndarray) -> dict:
    """Decode 144-bit FHS payload (Vol 2 Part B 6.5.1.4)."""
    def get_u(lo: int, hi: int) -> int:
        v = 0
        for idx in range(lo, hi):
            if payload_bits[idx]:
                v |= 1 << (idx - lo)
        return v

    lap = get_u(34, 58)
    eir = get_u(58, 59)
    sr  = get_u(60, 62)
    uap = get_u(64, 72)
    nap = get_u(72, 88)
    cod = get_u(88, 112)
    lt_addr = get_u(112, 115)
    clk27_2 = get_u(115, 141)
    bd_addr = f"{(nap>>8)&0xFF:02X}:{nap&0xFF:02X}:{uap:02X}:{(lap>>16)&0xFF:02X}:{(lap>>8)&0xFF:02X}:{lap&0xFF:02X}"
    return {
        "bd_addr": bd_addr,
        "nap": nap,
        "uap": uap,
        "lap": lap,
        "cod": cod,
        "eir": eir,
        "sr": sr,
        "lt_addr": lt_addr,
        "clk27_2": clk27_2,
    }


def _valid_fhs_parity(bits: np.ndarray) -> bool:
    """The first 34 FHS bits must be the parity of the embedded sender LAP."""
    if len(bits) != 144:
        return False
    prefix = int.from_bytes(bits_to_bytes_lsb(bits[:64]), "little")
    lap = (prefix >> 34) & 0xFFFFFF
    return ((prefix ^ lap_to_sync_word(lap)) & ((1 << 34) - 1)) == 0


def parse_bd_addr(addr_str: str) -> Tuple[int, int, int]:
    """Parse '4C:82:0C:37:5F:CA' (or '-' / 12-hex) into (nap, uap, lap)."""
    s = addr_str.strip().replace(":", "").replace("-", "").replace(" ", "")
    if len(s) != 12:
        raise ValueError(f"Expected 6-byte BD_ADDR (12 hex chars), got {addr_str!r}")
    raw = bytes.fromhex(s)
    nap = (raw[0] << 8) | raw[1]
    uap = raw[2]
    lap = (raw[3] << 16) | (raw[4] << 8) | raw[5]
    return nap, uap, lap


def _find_esco_crc16(
    dewh_bits: np.ndarray,
    uap: int,
    max_len: int,
    fixed_len: Optional[int] = None,
) -> Optional[Tuple[bytes, bytes, bool, bool]]:
    """
    Single-pass incremental Classic Bluetooth CRC-16 probe for headerless eSCO
    packets (EV3/EV4/EV5/2-EV3/3-EV3/2-EV5/3-EV5).
    Checks `fixed_len` first if given, then probes all valid lengths 1..max_avail
    for CRC-16 pass, falling back to `fixed_len` for encrypted bursts.
    Returns (payload_bytes, crc16_bytes, crc_ok, enc_valid) or None.
    """
    max_avail = min(max_len, len(dewh_bits) // 8 - 2)
    if max_avail < 1:
        return None

    fixed_fallback: Optional[Tuple[bytes, bytes, bool, bool]] = None
    if fixed_len is not None and 1 <= fixed_len <= max_avail:
        pay_bits = dewh_bits[: fixed_len * 8]
        rx_crc = dewh_bits[fixed_len * 8 : (fixed_len + 2) * 8]
        calc_crc = bt_crc16(pay_bits, uap)
        if np.array_equal(rx_crc, calc_crc):
            return bits_to_bytes_lsb(pay_bits), bits_to_bytes_lsb(rx_crc), True, True
        fixed_fallback = (bits_to_bytes_lsb(pay_bits), bits_to_bytes_lsb(rx_crc), False, True)

    reg = [(uap >> i) & 1 for i in range(8)] + [0] * 8
    crc_pass_lens: List[int] = []
    for byte_idx in range(1, max_avail + 1):
        for bit in dewh_bits[(byte_idx - 1) * 8 : byte_idx * 8]:
            fb = int(bit) ^ reg[15]
            reg = [
                fb, reg[0], reg[1], reg[2], reg[3],
                reg[4] ^ fb, reg[5], reg[6], reg[7], reg[8], reg[9], reg[10],
                reg[11] ^ fb, reg[12], reg[13], reg[14],
            ]
        rx16 = dewh_bits[byte_idx * 8 : (byte_idx + 2) * 8]
        if all(int(rx16[j]) == reg[15 - j] for j in range(16)):
            crc_pass_lens.append(byte_idx)

    if crc_pass_lens:
        std_order = [60, 30, 90, 40, 20, 48, 54, 120, 180, 240, 360]
        chosen_len = crc_pass_lens[-1]
        for sl in std_order:
            if sl in crc_pass_lens:
                chosen_len = sl
                break
        pay_bits = dewh_bits[: chosen_len * 8]
        rx_crc = dewh_bits[chosen_len * 8 : (chosen_len + 2) * 8]
        return bits_to_bytes_lsb(pay_bits), bits_to_bytes_lsb(rx_crc), True, True
    return fixed_fallback


def demod_gfsk_from_phase_stream(
    phase_u8: bytes, cfo_raw: int, prefix6_bits: np.ndarray
) -> List[np.ndarray]:
    """
    Recover BR GFSK payload bits (FHS, DM1/LMP, DH1/3/5, EV3/4/5) from PL 2-sps
    8-bit CORDIC phase stream (`raw_pay[8:]` captured under EDR-8bPhase mode).
    Returns deduplicated candidate bitstreams prepended with `prefix6_bits`.
    """
    if len(phase_u8) < 4:
        return [prefix6_bits] if len(prefix6_bits) else []

    phi = np.frombuffer(phase_u8, dtype=np.int8).astype(np.float64) * (math.pi / 128.0)
    dphi1 = np.angle(np.exp(1j * (phi[1:] - phi[:-1])))
    dphi2 = np.angle(np.exp(1j * (phi[2:] - phi[:-2]))) if len(phi) >= 3 else np.zeros(0, dtype=np.float64)

    hw_cfo = float(cfo_raw) * (2.0 * math.pi / 65536.0)
    med_cfo = float(np.median(dphi1)) if len(dphi1) >= 20 else hw_cfo
    cfo_cands = [hw_cfo]
    if abs(med_cfo - hw_cfo) > 0.01:
        cfo_cands.append(med_cfo)

    cands: List[np.ndarray] = []
    seen: set = set()
    for cfo_step in cfo_cands:
        for phase_off in (0, 1):
            seqs = []
            if len(dphi2) > phase_off:
                b2 = (dphi2[phase_off::2] - 2.0 * cfo_step > 0.0).astype(np.int32)
                seqs.append(b2)
                if len(b2) > 4:
                    seqs.append(b2[1:])
            if len(dphi1) > phase_off:
                b1 = (dphi1[phase_off::2] - cfo_step > 0.0).astype(np.int32)
                seqs.append(b1)
            for b in seqs:
                full = np.concatenate([prefix6_bits, b])
                sig = full[: min(64, len(full))].tobytes() + len(full).to_bytes(2, "little")
                if sig not in seen:
                    seen.add(sig)
                    cands.append(full)
    return cands


APPLE_HDR_D1_TEMPLATE = np.array(
    [
        -0.36, 0.1, 0.27, -0.15, -1.36, -0.76, 0.06, 0.12, 1.35, 1.2,
        1.35, 1.14, 2.23, -3.05, -0.06, 1.41, 2.35, 0.1, -1.07, -1.57,
        -1.58, -0.69, -1.08, 0.19, -0.5, -0.62, -0.83, -0.56, 2.61, 1.58,
        1.36, 1.69, 1.98, 0.76, 0.78, 0.45, 0.5, 0.98, -2.9, -0.71,
        -1.61, -0.01, 0.33, -0.25, -0.31, -1.06, -1.84, -1.08, -0.79, -1.82,
    ],
    dtype=np.float64,
)


def _looks_like_gfsk_phase(phase_u8: bytes) -> bool:
    """
    Distinguish continuous-phase GFSK (|d1| ~ 0.5 rad, std < 0.85) from
    discontinuous DPSK/Apple-HDR waveforms so un-synced EDR packets do not
    fall back to bogus GFSK DH3 decodes.
    """
    if len(phase_u8) < 34:
        return True
    end = min(len(phase_u8), 260)
    phi = np.frombuffer(phase_u8[16:end], dtype=np.int8).astype(np.float64) * (math.pi / 128.0)
    if len(phi) < 17:
        return True
    d1 = np.angle(np.exp(1j * (phi[1:] - phi[:-1])))
    # Use circular mean (not median!) so bimodal +-0.5 rad GFSK stays centered near CFO
    cfo_est = float(np.angle(np.mean(np.exp(1j * d1))))
    d1c = np.angle(np.exp(1j * (d1 - cfo_est)))
    return (float(np.std(d1c)) < 0.85) and (float(np.mean(np.abs(d1c) < 1.0)) >= 0.80)


def _detect_apple_hdr_phase(phase_u8: bytes) -> float:
    """
    Compute CFO-invariant correlation [0..1] against Apple proprietary 4 MHz
    HDR4/HDR8 29-us fixed training sequence (`d1[6:56]`).
    """
    if len(phase_u8) < 60:
        return 0.0
    phi = np.frombuffer(phase_u8[:60], dtype=np.int8).astype(np.float64) * (math.pi / 128.0)
    d1 = np.angle(np.exp(1j * (phi[1:] - phi[:-1])))
    best = 0.0
    for off in (5, 6, 7):
        seg = d1[off : off + 50]
        if len(seg) == 50:
            c = float(np.abs(np.mean(np.exp(1j * (seg - APPLE_HDR_D1_TEMPLATE)))))
            if c > best:
                best = c
    return best


def _interp_unit_phasor(z: np.ndarray, pos: float) -> complex:
    """Wrap-free linear interpolation on complex unit phasors z = exp(j*phi)."""
    i0 = int(math.floor(pos))
    n = len(z)
    if i0 < 0:
        return complex(z[0])
    if i0 >= n - 1:
        return complex(z[n - 1])
    frac = pos - i0
    if frac <= 1e-6:
        return complex(z[i0])
    return (1.0 - frac) * complex(z[i0]) + frac * complex(z[i0 + 1])


def _interp_complex_lanczos3(z: np.ndarray, pos: float) -> complex:
    """6-tap Lanczos-3 fractional sinc interpolator preserving 2-sps bandlimited EDR I/Q."""
    n = len(z)
    i0 = int(math.floor(pos))
    frac = pos - i0
    if abs(frac) <= 1e-6:
        return complex(z[0 if i0 < 0 else (n - 1 if i0 >= n else i0)])
    if i0 < 2 or i0 >= n - 3:
        return _interp_unit_phasor(z, pos)
    acc = 0j
    wsum = 0.0
    pi_f = math.pi
    for k in (-2, -1, 0, 1, 2, 3):
        d = frac - k
        if abs(d) < 1e-9:
            return complex(z[i0 + k])
        pd = pi_f * d
        w = (math.sin(pd) / pd) * (math.sin(pd / 3.0) / (pd / 3.0))
        acc += w * complex(z[i0 + k])
        wsum += w
    return acc / wsum if wsum != 0.0 else _interp_unit_phasor(z, pos)


def _edr_search_and_demod_bits(
    phase_u8: bytes, clk6_1: int, is_8dpsk: bool = False
) -> List[Tuple[float, np.ndarray, float]]:
    """
    Shared EDR 11-symbol sync finder with sub-sample fractional refinement,
    closed-loop Early-Late fractional symbol timing, 2nd-order PI DD-PLL
    CFO/phase tracking, and Bluetooth CLK[6:1] de-whitening.
    Returns list of (sync_score, dewh_bits, mean_evm).
    """
    n_samps = len(phase_u8)
    if n_samps < 40:
        return []

    phi_i8 = np.frombuffer(phase_u8, dtype=np.int8).astype(np.float64)
    phi = phi_i8 * (math.pi / 128.0)
    z = np.exp(1j * phi)
    sync_ref = np.exp(-1j * EDR_SYNC_TAIL9_DPHI)

    # Search integer offsets for EDR Sync Sequence trailing 9-transition suffix (s1..s10)
    cands: List[Tuple[float, float, float]] = []
    max_search = min(48, n_samps - 22)
    for start in range(max_search):
        zs = z[start : start + 20 : 2]
        if len(zs) < 10:
            break
        diff_v = zs[1:] * np.conj(zs[:-1])
        m = np.mean(diff_v * sync_ref)
        cands.append((float(abs(m)), float(start), float(math.atan2(m.imag, m.real))))

    if not cands:
        return []
    cands.sort(key=lambda x: x[0], reverse=True)
    if cands[0][0] < 0.72:
        return []

    # Build deduplicated candidate list: top integer peak, +/-1 half-symbol neighbors, and fractional refinements
    best_int = int(round(cands[0][1]))
    raw_cands: List[Tuple[float, float, float]] = [cands[0]]
    by_start = {int(round(s)): (sc, s, cf) for sc, s, cf in cands}
    for off in (-1, 1):
        ns = best_int + off
        if ns in by_start and by_start[ns][0] >= 0.65:
            raw_cands.append(by_start[ns])

    # Sub-sample Sync Peak Refinement around top integer candidate (wrap-free complex interp)
    idx_sync = np.arange(10, dtype=np.float64) * 2.0
    for mu in (-0.5, -0.25, 0.25, 0.5):
        pos0 = best_int + mu
        if pos0 < 0.0 or pos0 + 18.0 >= n_samps - 1:
            continue
        pts = pos0 + idx_sync
        i0 = np.floor(pts).astype(np.int64)
        frac = pts - i0
        zs = (1.0 - frac) * z[i0] + frac * z[i0 + 1]
        diff_v = zs[1:] * np.conj(zs[:-1])
        m = np.mean(diff_v * sync_ref)
        sc = float(abs(m))
        if sc >= 0.68:
            raw_cands.append((sc, float(pos0), float(math.atan2(m.imag, m.real))))

    # Preserve best integer start + top distinct fractional refinements (sorted by score)
    raw_cands.sort(key=lambda x: x[0], reverse=True)
    top_starts: List[Tuple[float, float, float]] = []
    for cand in raw_cands:
        if all(abs(cand[1] - prev[1]) >= 0.24 for prev in top_starts):
            top_starts.append(cand)
            if len(top_starts) >= 4:
                break

    const_map = DPSK8_MAP if is_8dpsk else PI4_DQPSK_MAP
    keys = tuple(const_map.keys())
    angles = tuple(float(const_map[k]) for k in keys)
    n_angles = len(angles)
    two_pi = 2.0 * math.pi

    def _wrap_pi(x: float) -> float:
        while x > math.pi:
            x -= two_pi
        while x < -math.pi:
            x += two_pi
        return x

    # 2x oversampled I/Q or phase -> last symbol can lie at n_samps-1 (pay_syms = phi[start+18::2] when start=0 -> ends at 1656 out of 1658)
    results: List[Tuple[float, np.ndarray, float]] = []
    for score, start_f, init_cfo in top_starts:
        pos = float(start_f) + 18.0
        if pos + 32.0 >= n_samps:
            continue
        z_prev = _interp_unit_phasor(z, pos)
        est_syms = int((n_samps - 1 - pos) // 2.0)
        do_el = est_syms >= 64

        # 2nd-order PI DD-PLL + Early-Late fractional symbol timing tracking
        cfo_rad = init_cfo
        kp = 0.04
        ki = 0.0025
        freq_acc = 0.0
        tau_corr = 0.0
        sym_idx = 0
        bits_list: List[int] = []
        abs_errs: List[float] = []

        while True:
            next_pos = pos + 2.0
            if next_pos >= n_samps:
                break
            z_cur = _interp_unit_phasor(z, min(next_pos, float(n_samps - 1)))
            prod = z_cur * z_prev.conjugate()
            dp = math.atan2(prod.imag, prod.real)
            ang = _wrap_pi(dp - cfo_rad)

            best_k = 0
            best_err = _wrap_pi(ang - angles[0])
            best_abs = abs(best_err)
            for k in range(1, n_angles):
                e = _wrap_pi(ang - angles[k])
                ae = abs(e)
                if ae < best_abs:
                    best_abs = ae
                    best_err = e
                    best_k = k

            bits_list.extend(keys[best_k])
            abs_errs.append(best_abs)

            # 2nd-order PI phase/CFO update clamped tightly around sync CFO estimate
            freq_acc += ki * best_err
            if freq_acc > 0.08:
                freq_acc = 0.08
            elif freq_acc < -0.08:
                freq_acc = -0.08
            cfo_rad += kp * best_err + freq_acc
            if cfo_rad > init_cfo + 0.25:
                cfo_rad = init_cfo + 0.25
            elif cfo_rad < init_cfo - 0.25:
                cfo_rad = init_cfo - 0.25

            # Closed-loop Early-Late timing error check every 8 symbols on long bursts
            step_delta = 0.0
            if do_el and (sym_idx & 7) == 7 and next_pos >= 0.30 and (next_pos + 0.30) < (n_samps - 1):
                ze = _interp_unit_phasor(z, next_pos - 0.25)
                zl = _interp_unit_phasor(z, next_pos + 0.25)
                pe = ze * z_prev.conjugate()
                pl = zl * z_prev.conjugate()
                ee = abs(_wrap_pi(math.atan2(pe.imag, pe.real) - cfo_rad - angles[best_k]))
                el = abs(_wrap_pi(math.atan2(pl.imag, pl.real) - cfo_rad - angles[best_k]))
                if ee + 0.015 < el and tau_corr > -1.0:
                    step_delta = -0.02
                elif el + 0.015 < ee and tau_corr < 1.0:
                    step_delta = +0.02

            pos = next_pos + step_delta
            if pos > n_samps - 1:
                pos = float(n_samps - 1)
            tau_corr += step_delta
            z_prev = _interp_complex_lanczos3(z, pos) if step_delta != 0.0 else z_cur
            sym_idx += 1

        # Exact integer offsets preserve the final sample at pos <= n_samps - 1 (matching pay_syms[start+18::2])
        while int(round(pos)) + 2 < n_samps and (pos + 2.0) >= (n_samps - 1):
            break

        raw_bits = np.array(bits_list, dtype=np.int32)
        full_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), raw_bits]), clk6_1)
        dewh_bits = full_w[18:]
        if len(dewh_bits) >= 32:
            # Exclude up to 18 trailing symbols (~36 silent samples before low-env burst cutoff) from EVM
            evm_slice = abs_errs[: max(16, len(abs_errs) - 18)]
            mean_evm = float(sum(evm_slice) / len(evm_slice)) if evm_slice else 1.0
            results.append((score, dewh_bits, mean_evm))
    return results


def demod_edr_phase_stream(
    phase_u8: bytes, clk6_1: int, uap: int, is_8dpsk: bool = False, max_len: int = 1021
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    """
    Coherent pi/4-DQPSK (2 Mbps: 2-DH1/3/5) & 8DPSK (3 Mbps: 3-DH1/3/5)
    ACL demodulator from PL 2-sps 8-bit CORDIC phase stream (`in_phi[15:8]`).
    Returns (pdu_bytes, crc16_bytes, crc_ok, sync_corr, enc_valid).
    """
    demod_cands = _edr_search_and_demod_bits(phase_u8, clk6_1, is_8dpsk=is_8dpsk)
    if not demod_cands:
        return None

    fallback_e0: Optional[Tuple[bytes, bytes, bool, float, bool]] = None
    best_e0_evm = 1e9

    for score, dewh_bits, mean_evm in demod_cands:
        # EDR ACL 2-byte Payload Header: [1:0]=LLID, [2]=FLOW, [12:3]=LENGTH (0..1021)
        hdr16 = bits_to_bytes_lsb(dewh_bits[:16])
        hdr_val = struct.unpack("<H", hdr16)[0]
        pay_len = (hdr_val >> 3) & 0x3FF
        total_bits_needed = (2 + pay_len + 2) * 8

        if pay_len <= max_len and total_bits_needed <= len(dewh_bits):
            pdu_bits = dewh_bits[: (2 + pay_len) * 8]
            rx_crc_bits = dewh_bits[(2 + pay_len) * 8 : total_bits_needed]
            calc_crc = bt_crc16(pdu_bits, uap)
            if np.array_equal(rx_crc_bits, calc_crc):
                return bits_to_bytes_lsb(pdu_bits), bits_to_bytes_lsb(rx_crc_bits), True, score, True

        # For E0-encrypted bursts, pick the symbol timing phase with lowest constellation EVM
        if mean_evm < best_e0_evm:
            trailer_bits = 6 if is_8dpsk else 4
            n_bytes = min(max_len + 4, max(0, (len(dewh_bits) - trailer_bits) // 8))
            if n_bytes >= 4:
                raw_b = bits_to_bytes_lsb(dewh_bits[: n_bytes * 8])
                fallback_e0 = (raw_b[:-2], raw_b[-2:], False, score, True)
                best_e0_evm = mean_evm

    return fallback_e0


def demod_edr_esco_stream(
    phase_u8: bytes,
    clk6_1: int,
    uap: int,
    is_8dpsk: bool = False,
    max_len: int = 90,
    fixed_len: Optional[int] = None,
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    """
    Coherent EDR eSCO (2-EV3/3-EV3/2-EV5/3-EV5) voice/transparent data demodulator.
    """
    demod_cands = _edr_search_and_demod_bits(phase_u8, clk6_1, is_8dpsk=is_8dpsk)
    return _eval_edr_esco_cands(demod_cands, uap, max_len=max_len, fixed_len=fixed_len)


def _eval_edr_acl_cands(
    demod_cands: List[Tuple[float, np.ndarray, float]],
    uap: int,
    is_8dpsk: bool,
    max_len: int,
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    if not demod_cands:
        return None
    fallback_e0: Optional[Tuple[bytes, bytes, bool, float, bool]] = None
    best_e0_evm = 1e9
    for score, dewh_bits, mean_evm in demod_cands:
        hdr16 = bits_to_bytes_lsb(dewh_bits[:16])
        hdr_val = struct.unpack("<H", hdr16)[0]
        pay_len = (hdr_val >> 3) & 0x3FF
        total_bits_needed = (2 + pay_len + 2) * 8
        if pay_len <= max_len and total_bits_needed <= len(dewh_bits):
            pdu_bits = dewh_bits[: (2 + pay_len) * 8]
            rx_crc_bits = dewh_bits[(2 + pay_len) * 8 : total_bits_needed]
            if np.array_equal(rx_crc_bits, bt_crc16(pdu_bits, uap)):
                return bits_to_bytes_lsb(pdu_bits), bits_to_bytes_lsb(rx_crc_bits), True, score, True
        if mean_evm < best_e0_evm:
            trailer_bits = 6 if is_8dpsk else 4
            n_bytes = min(max_len + 4, max(0, (len(dewh_bits) - trailer_bits) // 8))
            if n_bytes >= 4:
                raw_b = bits_to_bytes_lsb(dewh_bits[: n_bytes * 8])
                fallback_e0 = (raw_b[:-2], raw_b[-2:], False, score, True)
                best_e0_evm = mean_evm
    return fallback_e0


def _eval_edr_esco_cands(
    demod_cands: List[Tuple[float, np.ndarray, float]],
    uap: int,
    max_len: int = 90,
    fixed_len: Optional[int] = None,
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    if not demod_cands:
        return None
    fallback_res: Optional[Tuple[bytes, bytes, bool, float, bool]] = None
    best_esco_evm = 1e9
    for score, dewh_bits, mean_evm in demod_cands:
        res = _find_esco_crc16(dewh_bits, uap, max_len=max_len, fixed_len=fixed_len)
        if res is not None:
            pay_b, crc_b, crc_ok, enc_v = res
            if crc_ok:
                return pay_b, crc_b, True, score, True
            if mean_evm < best_esco_evm:
                fallback_res = (pay_b, crc_b, False, score, enc_v)
                best_esco_evm = mean_evm
            continue
        if fixed_len is None and score >= 0.80 and mean_evm < best_esco_evm:
            max_avail = min(max_len, len(dewh_bits) // 8 - 2)
            if 58 <= max_avail <= 72 and max_len >= 60:
                est_len = 60
            elif 28 <= max_avail <= 40 and max_len >= 30:
                est_len = 30
            elif 86 <= max_avail <= 104 and max_len >= 90:
                est_len = 90
            elif max_avail >= 10:
                est_len = max_avail
            else:
                est_len = 0
            if est_len > 0:
                pay_b = bits_to_bytes_lsb(dewh_bits[: est_len * 8])
                crc_b = bits_to_bytes_lsb(dewh_bits[est_len * 8 : (est_len + 2) * 8])
                fallback_res = (pay_b, crc_b, False, score, True)
                best_esco_evm = mean_evm
    return fallback_res


def _unpack_iq_bytes(iq_bytes: bytes) -> np.ndarray:
    """Unpack SNF10 16-bit interleaved signed I/Q stream ({Q_int8, I_int8} LE) -> complex128."""
    n_pairs = len(iq_bytes) // 2
    if n_pairs == 0:
        return np.zeros(0, dtype=np.complex128)
    arr = np.frombuffer(iq_bytes[: n_pairs * 2], dtype=np.int8).reshape(n_pairs, 2)
    return arr[:, 0].astype(np.float64) + 1j * arr[:, 1].astype(np.float64)


def demod_gfsk_from_iq_stream(
    iq_bytes: bytes, cfo_raw: int, prefix6_bits: Optional[np.ndarray] = None
) -> List[np.ndarray]:
    """Full-precision GFSK demodulation directly from SNF10 2-sps Complex I/Q stream (phy=5)."""
    z = _unpack_iq_bytes(iq_bytes)
    if len(z) < 20:
        return []
    phi_wrapped = np.angle(z)
    phi_u8 = np.clip(np.round(phi_wrapped * (128.0 / math.pi)), -127, 127).astype(np.int8).tobytes()
    return demod_gfsk_from_phase_stream(phi_u8, cfo_raw, prefix6_bits=prefix6_bits)


def _build_rrc_taps_2sps(alpha: float = 0.40, span_syms: int = 6) -> np.ndarray:
    """Design unit-DC Root-Raised-Cosine matched filter for Bluetooth EDR (alpha=0.40, 2 sps)."""
    n_taps = span_syms * 2 + 1
    t = (np.arange(n_taps, dtype=np.float64) - span_syms) * 0.5
    h = np.zeros(n_taps, dtype=np.float64)
    for idx, ti in enumerate(t):
        if abs(ti) < 1e-12:
            h[idx] = 1.0 - alpha + (4.0 * alpha / math.pi)
        elif abs(abs(ti) - 1.0 / (4.0 * alpha)) < 1e-9:
            h[idx] = (alpha / math.sqrt(2.0)) * (
                (1.0 + 2.0 / math.pi) * math.sin(math.pi / (4.0 * alpha))
                + (1.0 - 2.0 / math.pi) * math.cos(math.pi / (4.0 * alpha))
            )
        else:
            num = math.sin(math.pi * ti * (1.0 - alpha)) + 4.0 * alpha * ti * math.cos(math.pi * ti * (1.0 + alpha))
            den = math.pi * ti * (1.0 - (4.0 * alpha * ti) ** 2)
            h[idx] = num / den
    return h / float(np.sum(h))


_EDR_RRC_TAPS = _build_rrc_taps_2sps(alpha=0.40, span_syms=6)


if njit is not None:
    @njit(cache=True)
    def _edr_lanczos3(z, pos):
        """Same 6-tap Lanczos-3 as _interp_complex_lanczos3, compiled for the symbol loop."""
        n = len(z)
        i0 = int(math.floor(pos))
        frac = pos - i0
        if i0 < 0:
            return z[0]
        if i0 >= n - 1:
            return z[n - 1]
        if abs(frac) <= 1e-6:
            return z[i0]
        if i0 < 2 or i0 >= n - 3:
            return (1.0 - frac) * z[i0] + frac * z[i0 + 1]
        acc = 0j
        wsum = 0.0
        pi_f = math.pi
        for k in range(-2, 4):
            dd = frac - k
            if abs(dd) < 1e-9:
                return z[i0 + k]
            pd = pi_f * dd
            w = (math.sin(pd) / pd) * (math.sin(pd / 3.0) / (pd / 3.0))
            acc += w * z[i0 + k]
            wsum += w
        if wsum != 0.0:
            return acc / wsum
        return (1.0 - frac) * z[i0] + frac * z[i0 + 1]

    @njit(cache=True)
    def _edr_wrap_pi(x):
        two_pi = 2.0 * math.pi
        while x > math.pi:
            x -= two_pi
        while x < -math.pi:
            x += two_pi
        return x

    @njit(cache=True)
    def _edr_symbol_loops(z, starts, cfos, angles, key_bits):
        """Per-candidate Gardner loop. Bit-identical to the Python loop on real captures."""
        n_cand = len(starts)
        n_samps = len(z)
        n_angles = len(angles)
        n_key = key_bits.shape[1]
        out_bits = np.empty((n_cand, n_samps * n_key), dtype=np.int32)
        out_err = np.empty((n_cand, n_samps), dtype=np.float64)
        out_n = np.zeros(n_cand, dtype=np.int32)
        out_evm = np.ones(n_cand, dtype=np.float64)
        out_ok = np.zeros(n_cand, dtype=np.int32)
        for ci in range(n_cand):
            pos = starts[ci] + 18.0
            if pos + 32.0 >= n_samps:
                continue
            z_prev = _edr_lanczos3(z, pos)
            est_syms = int((n_samps - 1.0 - pos) // 2.0)
            do_gardner = est_syms >= 32
            cfo_rad = cfos[ci]
            init_cfo = cfos[ci]
            tau_corr = 0.0
            n_sym = 0
            bit_n = 0
            while True:
                next_pos = pos + 2.0
                if next_pos >= n_samps:
                    break
                z_cur = _edr_lanczos3(z, next_pos if next_pos < (n_samps - 1.0) else (n_samps - 1.0))
                prod = z_cur * np.conj(z_prev)
                dp = math.atan2(prod.imag, prod.real)
                ang = _edr_wrap_pi(dp - cfo_rad)
                best_k = 0
                best_err = _edr_wrap_pi(ang - angles[0])
                best_abs = abs(best_err)
                for k in range(1, n_angles):
                    e = _edr_wrap_pi(ang - angles[k])
                    ae = abs(e)
                    if ae < best_abs:
                        best_abs = ae
                        best_err = e
                        best_k = k
                for b in range(n_key):
                    out_bits[ci, bit_n] = key_bits[best_k, b]
                    bit_n += 1
                out_err[ci, n_sym] = best_abs
                cfo_rad += 0.03 * best_err
                if cfo_rad > init_cfo + 0.25:
                    cfo_rad = init_cfo + 0.25
                elif cfo_rad < init_cfo - 0.25:
                    cfo_rad = init_cfo - 0.25
                step_delta = 0.0
                if do_gardner and (pos + 1.0) < (n_samps - 1.0):
                    z_mid = _edr_lanczos3(z, pos + 1.0)
                    rot_cur = complex(math.cos(cfo_rad), -math.sin(cfo_rad))
                    rot_mid = complex(math.cos(0.5 * cfo_rad), -math.sin(0.5 * cfo_rad))
                    u_cur = z_cur * rot_cur
                    u_mid = z_mid * rot_mid
                    den = (z_cur.real * z_cur.real + z_cur.imag * z_cur.imag) + (
                        z_prev.real * z_prev.real + z_prev.imag * z_prev.imag
                    ) + 1e-9
                    e_g = ((u_cur - z_prev) * np.conj(u_mid)).real / den
                    nudge = -0.025 * e_g
                    if nudge > 0.03:
                        nudge = 0.03
                    elif nudge < -0.03:
                        nudge = -0.03
                    if (tau_corr + nudge) > -1.25 and (tau_corr + nudge) < 1.25:
                        step_delta = nudge
                pos = next_pos + step_delta
                if pos > n_samps - 1.0:
                    pos = n_samps - 1.0
                tau_corr += step_delta
                if step_delta != 0.0:
                    z_prev = _edr_lanczos3(z, pos)
                else:
                    z_prev = z_cur
                n_sym += 1
            if bit_n >= 32:
                out_n[ci] = bit_n
                out_ok[ci] = 1
                cut = n_sym - 18
                if cut < 16:
                    cut = 16
                if cut > n_sym:
                    cut = n_sym
                acc = 0.0
                for ei in range(cut):
                    acc += out_err[ci, ei]
                out_evm[ci] = acc / cut if cut else 1.0
        return out_bits, out_n, out_evm, out_ok

    def _edr_iq_candidates_numba(z, top_starts, keys, angles, clk6_1):
        key_bits = np.empty((len(keys), len(keys[0])), dtype=np.int32)
        for i, k in enumerate(keys):
            for b, bit in enumerate(k):
                key_bits[i, b] = int(bit)
        ang = np.asarray(angles, dtype=np.float64)
        keep = [i for i, cand in enumerate(top_starts) if float(cand[1]) + 50.0 < len(z)]
        if not keep:
            return []
        starts = np.empty(len(keep), dtype=np.float64)
        cfos = np.empty(len(keep), dtype=np.float64)
        scores = []
        for j, i in enumerate(keep):
            starts[j] = float(top_starts[i][1])
            cfos[j] = float(top_starts[i][2])
            scores.append(float(top_starts[i][0]))
        bits, ns, evm, ok = _edr_symbol_loops(np.ascontiguousarray(z), starts, cfos, ang, key_bits)
        results = []
        for i, score in enumerate(scores):
            if not ok[i]:
                continue
            raw_bits = bits[i, : int(ns[i])].copy()
            full_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), raw_bits]), clk6_1)
            dewh = full_w[18:]
            if len(dewh) >= 32:
                results.append((score, dewh, float(evm[i])))
        return results


def _edr_iq_demod_from_z(
    z_in: np.ndarray, clk6_1: int, is_8dpsk: bool = False
) -> List[Tuple[float, np.ndarray, float]]:
    """
    Amplitude-weighted EDR sync search + closed-loop Complex Gardner timing recovery
    + CFO-tracking differential PSK demodulator on normalized complex baseband `z_in`.
    """
    n_samps = len(z_in)
    if n_samps < 40:
        return []
    rms = float(np.sqrt(np.mean(z_in.real ** 2 + z_in.imag ** 2)))
    if rms < 1e-9:
        return []
    z = z_in / rms
    sync_ref = np.exp(-1j * EDR_SYNC_TAIL9_DPHI)

    def _sync_corr(zs: np.ndarray) -> Tuple[float, float]:
        dv = zs[1:] * np.conj(zs[:-1])
        m = np.sum(dv * sync_ref) / (float(np.sum(np.abs(dv))) + 1e-9)
        return float(abs(m)), float(math.atan2(m.imag, m.real))

    cands: List[Tuple[float, float, float]] = []
    max_search = min(48, n_samps - 22)
    for start in range(max_search):
        zs = z[start : start + 20 : 2]
        if len(zs) < 10:
            break
        sc, cf = _sync_corr(zs)
        cands.append((sc, float(start), cf))

    if not cands:
        return []
    cands.sort(key=lambda x: x[0], reverse=True)
    if cands[0][0] < 0.70:
        return []

    best_int = int(round(cands[0][1]))
    raw_cands: List[Tuple[float, float, float]] = [cands[0]]
    by_start = {int(round(s)): (sc, s, cf) for sc, s, cf in cands}
    for off in (-1, 1):
        ns = best_int + off
        if ns in by_start and by_start[ns][0] >= 0.65:
            raw_cands.append(by_start[ns])

    idx_sync = np.arange(10, dtype=np.float64) * 2.0
    for mu in (-0.5, -0.25, 0.25, 0.5):
        pos0 = best_int + mu
        if pos0 < 0.0 or pos0 + 18.0 >= n_samps - 1:
            continue
        pts = pos0 + idx_sync
        i0 = np.floor(pts).astype(np.int64)
        frac = pts - i0
        zs = (1.0 - frac) * z[i0] + frac * z[i0 + 1]
        sc, cf = _sync_corr(zs)
        if sc >= 0.68:
            raw_cands.append((sc, float(pos0), cf))

    raw_cands.sort(key=lambda x: x[0], reverse=True)
    top_starts: List[Tuple[float, float, float]] = []
    for cand in raw_cands:
        if all(abs(cand[1] - prev[1]) >= 0.24 for prev in top_starts):
            top_starts.append(cand)
        if len(top_starts) >= 4:
            break

    const_map = DPSK8_MAP if is_8dpsk else PI4_DQPSK_MAP
    keys = tuple(const_map.keys())
    angles = tuple(float(const_map[k]) for k in keys)
    n_angles = len(angles)
    two_pi = 2.0 * math.pi
    if njit is not None and top_starts:
        return _edr_iq_candidates_numba(z, top_starts, keys, angles, clk6_1)

    def _wrap_pi(x: float) -> float:
        while x > math.pi:
            x -= two_pi
        while x < -math.pi:
            x += two_pi
        return x

    results: List[Tuple[float, np.ndarray, float]] = []
    for score, start_f, init_cfo in top_starts:
        pos = float(start_f) + 18.0
        if pos + 32.0 >= n_samps:
            continue
        z_prev = _interp_complex_lanczos3(z, pos)
        est_syms = int((n_samps - 1 - pos) // 2.0)
        do_gardner = est_syms >= 32

        cfo_rad = init_cfo
        tau_corr = 0.0
        bits_list: List[int] = []
        abs_errs: List[float] = []

        while True:
            next_pos = pos + 2.0
            if next_pos >= n_samps:
                break
            z_cur = _interp_complex_lanczos3(z, min(next_pos, float(n_samps - 1)))
            prod = z_cur * z_prev.conjugate()
            dp = math.atan2(prod.imag, prod.real)
            ang = _wrap_pi(dp - cfo_rad)

            best_k = 0
            best_err = _wrap_pi(ang - angles[0])
            best_abs = abs(best_err)
            for k in range(1, n_angles):
                e = _wrap_pi(ang - angles[k])
                ae = abs(e)
                if ae < best_abs:
                    best_abs = ae
                    best_err = e
                    best_k = k

            bits_list.extend(keys[best_k])
            abs_errs.append(best_abs)

            # 1st-order CFO/phase update clamped around sync CFO estimate
            cfo_rad += 0.03 * best_err
            if cfo_rad > init_cfo + 0.25:
                cfo_rad = init_cfo + 0.25
            elif cfo_rad < init_cfo - 0.25:
                cfo_rad = init_cfo - 0.25

            # CFO-invariant Complex Gardner Timing Error Detector
            step_delta = 0.0
            if do_gardner and (pos + 1.0) < (n_samps - 1):
                z_mid = _interp_complex_lanczos3(z, pos + 1.0)
                rot_cur = complex(math.cos(cfo_rad), -math.sin(cfo_rad))
                rot_mid = complex(math.cos(0.5 * cfo_rad), -math.sin(0.5 * cfo_rad))
                u_cur = z_cur * rot_cur
                u_mid = z_mid * rot_mid
                den = (z_cur.real * z_cur.real + z_cur.imag * z_cur.imag) + (
                    z_prev.real * z_prev.real + z_prev.imag * z_prev.imag
                ) + 1e-9
                e_g = ((u_cur - z_prev) * u_mid.conjugate()).real / den
                nudge = max(-0.03, min(0.03, -0.025 * e_g))
                if (tau_corr + nudge) > -1.25 and (tau_corr + nudge) < 1.25:
                    step_delta = nudge

            pos = next_pos + step_delta
            if pos > n_samps - 1:
                pos = float(n_samps - 1)
            tau_corr += step_delta
            z_prev = _interp_complex_lanczos3(z, pos) if step_delta != 0.0 else z_cur

        raw_bits = np.array(bits_list, dtype=np.int32)
        full_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), raw_bits]), clk6_1)
        dewh_bits = full_w[18:]
        if len(dewh_bits) >= 32:
            evm_slice = abs_errs[: max(16, len(abs_errs) - 18)]
            mean_evm = float(sum(evm_slice) / len(evm_slice)) if evm_slice else 1.0
            results.append((score, dewh_bits, mean_evm))
    return results


def demod_edr_iq_stream(
    iq_bytes: bytes, clk6_1: int, uap: int, is_8dpsk: bool = False, max_len: int = 1021
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    """Coherent EDR ACL demodulator on SNF10 16-bit Complex I/Q (`phy=5`) trying raw & RRC matched-filtered paths."""
    z_raw = _unpack_iq_bytes(iq_bytes)
    if len(z_raw) < 40:
        return None
    z_rrc = np.convolve(z_raw, _EDR_RRC_TAPS, mode="same")
    cands: List[Tuple[float, np.ndarray, float]] = []
    for z_try in (z_raw, z_rrc):
        res_try = _edr_iq_demod_from_z(z_try, clk6_1, is_8dpsk=is_8dpsk)
        cands.extend(res_try)
        eval_try = _eval_edr_acl_cands(res_try, uap, is_8dpsk=is_8dpsk, max_len=max_len)
        if eval_try is not None and eval_try[2]:
            return eval_try
    return _eval_edr_acl_cands(cands, uap, is_8dpsk=is_8dpsk, max_len=max_len)


def demod_edr_esco_iq_stream(
    iq_bytes: bytes,
    clk6_1: int,
    uap: int,
    is_8dpsk: bool = False,
    max_len: int = 90,
    fixed_len: Optional[int] = None,
) -> Optional[Tuple[bytes, bytes, bool, float, bool]]:
    """Coherent EDR eSCO demodulator on SNF10 16-bit Complex I/Q (`phy=5`) trying raw & RRC matched-filtered paths."""
    z_raw = _unpack_iq_bytes(iq_bytes)
    if len(z_raw) < 40:
        return None
    z_rrc = np.convolve(z_raw, _EDR_RRC_TAPS, mode="same")
    cands: List[Tuple[float, np.ndarray, float]] = []
    for z_try in (z_raw, z_rrc):
        res_try = _edr_iq_demod_from_z(z_try, clk6_1, is_8dpsk=is_8dpsk)
        cands.extend(res_try)
        eval_try = _eval_edr_esco_cands(res_try, uap, max_len=max_len, fixed_len=fixed_len)
        if eval_try is not None and eval_try[2]:
            return eval_try
    return _eval_edr_esco_cands(cands, uap, max_len=max_len, fixed_len=fixed_len)


_BR_ACL_SPEC = {
    # pkt_type_id -> (is_fec23, hdr_bytes, max_spec_len, name)
    0x3: (True,  1,  17, "DM1"),
    0x4: (False, 1,  27, "DH1"),
    0xA: (True,  2, 121, "DM3"),
    0xB: (False, 2, 183, "DH3"),
    0xE: (True,  2, 224, "DM5"),
    0xF: (False, 2, 339, "DH5"),
}

_BR_ESCO_SPEC = {
    # pkt_type_id -> (is_fec23, max_spec_len, name)
    0x7: (False,  30, "EV3"),
    0xC: (True,  120, "EV4"),
    0xD: (False, 180, "EV5"),
}

_EDR_ACL_MAX_LEN = {
    0x4: ("2-DH1", 54,   False),
    0x8: ("3-DH1", 83,   True),
    0xA: ("2-DH3", 367,  False),
    0xB: ("3-DH3", 552,  True),
    0xE: ("2-DH5", 679,  False),
    0xF: ("3-DH5", 1021, True),
}

_EDR_ESCO_MAX_LEN = {
    0x6: ("2-EV3", 60,  False),
    0x7: ("3-EV3", 90,  True),
    0xC: ("2-EV5", 360, False),
    0xD: ("3-EV5", 540, True),
}


def _decode_br_payload_bits(
    r: dict,
    pkt_type_id: int,
    lt_addr: int,
    pay_raw_bits: np.ndarray,
    matched_clk: int,
    cand_uap: int,
    uap_by_lap: Dict[int, int],
    hdr_info: str,
    esco_len_by_lt: Optional[Dict[int, int]] = None,
) -> bool:
    """
    Decode Classic BR GFSK FHS, DM1/DH1/DM3/DH3/DM5/DH5, or EV3/EV4/EV5 payload.
    Bluetooth Core Spec Vol 2 Part B Section 7.2 Figure 7.1:
      TX order = Whitening -> FEC 2/3, so RX order = FEC 2/3 -> De-Whitening!
    """
    def _dewhiten_payload(bits_uncoded: np.ndarray) -> np.ndarray:
        return bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), bits_uncoded]), matched_clk)[18:]

    if pkt_type_id == 0x2 and len(pay_raw_bits) >= 240:  # FHS (FEC 2/3, 240 coded bits -> 144b + 16b CRC)
        dec_w, corr_p = fec23_decode(pay_raw_bits[:240])
        r["corr_pay_bits"] = corr_p
        dec_bits = _dewhiten_payload(dec_w)
        r["raw_dewh_bytes"] = bits_to_bytes_lsb(dec_bits[: (len(dec_bits) // 8) * 8])
        if len(dec_bits) >= 160:
            pdu_b = dec_bits[:144]
            crc_b = dec_bits[144:160]
            calc_crc = bt_crc16(pdu_b, cand_uap)
            r["crc_ok"] = bool(np.array_equal(crc_b, calc_crc))
            if not r["crc_ok"]:
                fix = bt_crc16_correct_1bit(pdu_b, crc_b, cand_uap)
                if fix is not None:
                    fp, fc, _ = fix
                    if _valid_fhs_parity(fp):
                        pdu_b, crc_b = fp, fc
                        r["crc_ok"] = True
                        r["corr_pay_bits"] += 1
            # CRC collisions also occur without software correction. Don't let an
            # inconsistent candidate change the shared address map or clock.
            r["crc_ok"] = r["crc_ok"] and _valid_fhs_parity(pdu_b)
            r["payload_bytes"] = bits_to_bytes_lsb(pdu_b)
            r["crc16_bytes"] = bits_to_bytes_lsb(crc_b)
            fhs = decode_fhs_payload(pdu_b)
            r["details"] = (
                f"{hdr_info} | FHS CRC={'PASS' if r['crc_ok'] else 'FAIL'} "
                f"BD_ADDR={fhs['bd_addr']} CoD=0x{fhs['cod']:06X} "
                f"CLK27_2=0x{fhs['clk27_2']:07X} EIR={fhs['eir']}"
            )
            return True

    if pkt_type_id in _BR_ACL_SPEC and len(pay_raw_bits) >= 24:
        is_fec23, hdr_bytes, max_spec_len, type_name = _BR_ACL_SPEC[pkt_type_id]
        if is_fec23:
            max_fec_bits = (((hdr_bytes + max_spec_len + 2) * 8 + 9) // 10) * 15
            dec_w, corr_p = fec23_decode(pay_raw_bits[:max_fec_bits])
            r["corr_pay_bits"] = corr_p
            dec_bits = _dewhiten_payload(dec_w)
        else:
            dec_bits = _dewhiten_payload(pay_raw_bits)
        r["raw_dewh_bytes"] = bits_to_bytes_lsb(dec_bits[: (len(dec_bits) // 8) * 8])
        if len(dec_bits) >= (hdr_bytes + 2) * 8:
            if hdr_bytes == 1:
                p_hdr = bits_to_bytes_lsb(dec_bits[:8])[0]
                llid = p_hdr & 0x03
                plen = (p_hdr >> 3) & 0x1F
            else:
                p_hdr = struct.unpack("<H", bits_to_bytes_lsb(dec_bits[:16]))[0]
                llid = p_hdr & 0x03
                plen = (p_hdr >> 3) & 0x1FF
            tot_b = (hdr_bytes + plen + 2) * 8
            if plen <= max_spec_len and tot_b <= len(dec_bits):
                pdu_b = dec_bits[: (hdr_bytes + plen) * 8]
                crc_b = dec_bits[(hdr_bytes + plen) * 8 : tot_b]
                calc_crc = bt_crc16(pdu_b, cand_uap)
                r["crc_ok"] = bool(np.array_equal(crc_b, calc_crc))
                # Strict O(1) 1-bit CRC-16 syndrome correction ONLY for plaintext DM1/LMP frames
                if not r["crc_ok"] and pkt_type_id == 0x3 and llid == 3 and 1 <= plen <= 17:
                    fix = bt_crc16_correct_1bit(pdu_b, crc_b, cand_uap)
                    if fix is not None:
                        fp, fc, _ = fix
                        fix_bytes = bits_to_bytes_lsb(fp)
                        fix_llid = fix_bytes[0] & 0x03
                        fix_plen = (fix_bytes[0] >> 3) & 0x1F
                        if fix_llid == 3 and fix_plen == plen and len(fix_bytes) >= 2:
                            op = (fix_bytes[1] >> 1) & 0x7F
                            if op in _LMP_STRICT_LEN_BY_OP:
                                exp_len = _LMP_STRICT_LEN_BY_OP[op]
                                if (exp_len is None and fix_plen >= 3) or (exp_len == fix_plen):
                                    pdu_b, crc_b = fp, fc
                                    r["crc_ok"] = True
                                    r["corr_pay_bits"] += 1
                                    r["encrypted_payload_valid"] = False
                r["pkt_type"] = type_name
                r["rate_code"] = 0
                r["payload_bytes"] = bits_to_bytes_lsb(pdu_b)
                r["crc16_bytes"] = bits_to_bytes_lsb(crc_b)
                # Multi-slot types 0xA/0xB/0xE/0xF collide with EDR 2-DH3/3-DH3/2-DH5/3-DH5 in BR-Bits mode:
                # only trust DM1/DH1 plaintext-or-encrypted ACL fallback when CRC fails, not bogus BR DM5/DH5.
                if not r["crc_ok"] and llid in (1, 2, 3) and pkt_type_id not in (0xA, 0xB, 0xE, 0xF):
                    r["encrypted_payload_valid"] = True
                body = r["payload_bytes"][hdr_bytes:]
                ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in body[:20])
                r["details"] = (
                    f"{hdr_info} | {type_name} CRC={'PASS' if r['crc_ok'] else 'ENC/FAIL'} "
                    f"LLID={llid} Len={plen}B Data={body.hex()[:28]} '{ascii_preview}'"
                )
                return True
        if pkt_type_id == 0x3:
            # DM1 (always BR GFSK, carries encrypted LMP after encryption start):
            # E0 encrypts the 1B payload header too, so retain full decoded burst on CRC fail.
            n_bytes = min(hdr_bytes + max_spec_len + 2, len(dec_bits) // 8)
            if n_bytes >= hdr_bytes + 2:
                raw_b = bits_to_bytes_lsb(dec_bits[: n_bytes * 8])
                r["crc_ok"] = False
                r["pkt_type"] = type_name
                r["rate_code"] = 0
                r["payload_bytes"] = raw_b[:-2]
                r["crc16_bytes"] = raw_b[-2:]
                r["encrypted_payload_valid"] = True
                r["details"] = f"{hdr_info} | {type_name} CRC=ENC Len={len(raw_b) - 3}B"
                return True

    if pkt_type_id in _BR_ESCO_SPEC and len(pay_raw_bits) >= 24:
        is_fec23, max_spec_len, type_name = _BR_ESCO_SPEC[pkt_type_id]
        if is_fec23:
            max_fec_bits = (((max_spec_len + 2) * 8 + 9) // 10) * 15
            dec_w, corr_p = fec23_decode(pay_raw_bits[:max_fec_bits])
            r["corr_pay_bits"] = corr_p
            dec_bits = _dewhiten_payload(dec_w)
        else:
            dec_bits = _dewhiten_payload(pay_raw_bits)
        r["raw_dewh_bytes"] = bits_to_bytes_lsb(dec_bits[: (len(dec_bits) // 8) * 8])
        fixed_len = esco_len_by_lt.get(lt_addr, esco_len_by_lt.get(-1)) if esco_len_by_lt else None
        esco_res = _find_esco_crc16(dec_bits, cand_uap, max_len=max_spec_len, fixed_len=fixed_len)
        if esco_res is not None:
            pay_b, crc_b, crc_ok, enc_v = esco_res
            r["pkt_type"] = type_name
            r["rate_code"] = 0
            r["crc_ok"] = crc_ok
            r["payload_bytes"] = pay_b
            r["crc16_bytes"] = crc_b
            r["encrypted_payload_valid"] = enc_v and (not crc_ok)
            r["details"] = (
                f"{hdr_info} | {type_name} eSCO CRC={'PASS' if crc_ok else 'ENC/FAIL'} "
                f"Len={len(pay_b)}B Data={pay_b.hex()[:28]}"
            )
            return True

    return False


def br_check_stats(packets: List[dict]) -> Dict[str, int]:
    """Count headers separately from ID and payload CRCs separately from NULL/POLL."""
    stats = dict(id=0, headers=0, hec_pass=0, crc_checked=0, crc_pass=0)
    for p in packets:
        if p.get("is_id_pkt"):
            stats["id"] += 1
            continue
        stats["headers"] += 1
        if not p["hec_ok"]:
            continue
        stats["hec_pass"] += 1
        if (p["pkt_type_id"] not in (0, 1) and len(p.get("crc16_bytes", b"")) == 2
                and not p.get("encrypted_payload_valid")):
            stats["crc_checked"] += 1
            stats["crc_pass"] += int(p["crc_ok"])
    return stats


def decode_pfbr_frame(
    fr: dict,
    uap_by_lap: Dict[int, int],
    clk_lock_by_lap: Optional[Dict[int, Tuple[int, int, int]]] = None,
    esco_len_by_lt: Optional[Dict[int, int]] = None,
) -> dict:
    """Decode a single hardware `"PFBR"` Classic BR/EDR frame."""
    lap = fr["lap"]
    ver_flags = fr["ver_flags"]
    phy_nibble = (ver_flags >> 8) & 0x0F
    is_edr_iq_capture = phy_nibble == 5
    is_edr_capture = phy_nibble in (3, 5)
    is_id_capture = (phy_nibble == 4) and (len(fr["pay_bytes"]) == 0)
    is_promisc = bool((ver_flags >> 7) & 0x01)
    ac_err = (ver_flags >> 4) & 0x07
    slot = ver_flags & 0x03
    raw_pay = fr["pay_bytes"]

    cfo_khz = (fr["cfo_raw"] * (FS_CH / 65536.0)) / 1e3
    rssi_dbm = int(round(20.0 * math.log10(max(fr["rssi_raw"] * 2.0, 1.0) / 32768.0) - 20.0))
    noise_dbm = int(round(20.0 * math.log10(max(fr["noise_raw"] * 2.0, 1.0) / 32768.0) - 20.0))

    res = {
        "seq": fr["seq"],
        "slot": slot,
        "promisc": is_promisc,
        "rf_ch": fr["rf_ch"],
        "freq_mhz": 2402 + fr["rf_ch"],
        "ts_ns": fr["ts_ns"],
        "lap": lap,
        "uap": uap_by_lap.get(lap, 0x00),
        "ac_err": ac_err,
        "rssi_dbm": rssi_dbm,
        "noise_dbm": noise_dbm,
        "cfo_khz": cfo_khz,
        "hec_ok": False,
        "crc_ok": False,
        "is_id_pkt": False,
        "encrypted_payload_valid": False,
        "apple_hdr": False,
        "clk27_exact": bool(fr.get("clk27_exact", False)),
        "clk6_1": -1,
        "clock_28": 0,
        "pkt_type": "ID/RAW",
        "pkt_type_id": -1,
        "hdr18": 0,
        "corr_hdr_bits": 0,
        "corr_pay_bits": 0,
        "rate_code": 0,  # 0=BR, 1=pi/4-DQPSK, 2=8DPSK
        "payload_bytes": b"",
        "crc16_bytes": b"",
        "details": f"raw={len(raw_pay)}B",
    }

    if is_id_capture:
        res["pkt_type"] = "ID"
        res["is_id_pkt"] = True
        res["details"] = "68us ID Burst"
        if clk_lock_by_lap and lap in clk_lock_by_lap:
            luap, c0, t0 = clk_lock_by_lap[lap]
            t0_eff = fr.get("_t0_eff_ns", t0)
            if bool(fr.get("clk27_exact", False)) or c0 > 0x3F:
                slot_off = int(round((fr["ts_ns"] - t0_eff) / 625000.0))
                res["clock_28"] = ((c0 + slot_off) << 1) & 0x0FFFFFFF
                res["clk6_1"] = (res["clock_28"] >> 1) & 0x3F
                res["clk27_exact"] = True
            res["uap"] = luap
        return res

    if len(raw_pay) < 8:
        return res

    # First 8 bytes = 4-bit Trailer + 54-bit FEC 1/3 Header (+ 6 extra bits)
    hdr_region_bits = bytes_to_bits_lsb(raw_pay[:8])
    hdr54_bits = hdr_region_bits[4:58]
    hdr18_whitened, corr_hdr = fec13_decode(hdr54_bits)
    res["corr_hdr_bits"] = corr_hdr

    # Prefer exact 28-bit clock or slot-locked CLK[6:1]; only brute-force all 64 seeds for unlocked/unknown LAPs
    known_uap = uap_by_lap.get(lap, 0x00 if lap in (BT_GIAC_LAP, BT_LIAC_LAP) else None)
    hdr_cands: List[Tuple[int, np.ndarray, int, int, bool]] = []  # (clk6_1, hdr18_bits, uap, clock_28, exact27)
    is_locked_lap = bool(clk_lock_by_lap and lap in clk_lock_by_lap)

    if is_locked_lap:
        luap, c0, t0 = clk_lock_by_lap[lap]
        t0_eff = fr.get("_t0_eff_ns", t0)
        is_exact27 = bool(fr.get("clk27_exact", False)) or (c0 > 0x3F)
        sd = int(round((fr["ts_ns"] - t0_eff) / 625000.0))
        for d_slot in (0, 1, -1):
            clk_cand = (c0 + sd + d_slot) & 0x3F
            cand_hdr = bt_whiten(hdr18_whitened, clk_cand)
            if np.array_equal(bt_hec_crc8(cand_hdr[:10], luap), cand_hdr[10:18]):
                hdr_cands.append((clk_cand, cand_hdr, luap, ((c0 + sd + d_slot) << 1) & 0x0FFFFFFF, is_exact27))
                break

    fhs_fallback = False
    if not hdr_cands and known_uap is not None:
        if not is_locked_lap:
            for clk_cand in range(64):
                cand_hdr = bt_whiten(hdr18_whitened, clk_cand)
                if np.array_equal(bt_hec_crc8(cand_hdr[:10], known_uap), cand_hdr[10:18]):
                    hdr_cands.append((clk_cand, cand_hdr, known_uap, (clk_cand << 1) & 0x0FFFFFFF, False))
        elif corr_hdr <= 3 and len(raw_pay) >= 30:
            # Allow off-clock Paging/Inquiry FHS frames (e.g. Master Pager using Slave's LAP+UAP with Pager's CLKN)
            for clk_cand in range(64):
                cand_hdr = bt_whiten(hdr18_whitened, clk_cand)
                # pkt_type_id == 0x2 (FHS) -> bits[6:3] LSB-first = (0, 1, 0, 0)
                if cand_hdr[3] == 0 and cand_hdr[4] == 1 and cand_hdr[5] == 0 and cand_hdr[6] == 0:
                    if np.array_equal(bt_hec_crc8(cand_hdr[:10], known_uap), cand_hdr[10:18]):
                        hdr_cands.append((clk_cand, cand_hdr, known_uap, (clk_cand << 1) & 0x0FFFFFFF, False))
                        fhs_fallback = True

    if not hdr_cands:
        res["details"] = f"ID/UnmatchedHEC (raw={len(raw_pay)}B, hdr_err={corr_hdr})"
        return res

    def _eval_gfsk_from_edr(
        base_r: dict, pkt_type_id: int, lt_addr: int, matched_clk: int, cand_uap: int, hdr_info: str
    ) -> Optional[dict]:
        prefix6 = hdr_region_bits[58:64]
        best_r: Optional[dict] = None
        cand_fn = demod_gfsk_from_iq_stream if is_edr_iq_capture else demod_gfsk_from_phase_stream
        for cand_bits in cand_fn(raw_pay[8:], fr["cfo_raw"], prefix6):
            rc = dict(base_r)
            if _decode_br_payload_bits(
                rc, pkt_type_id, lt_addr, cand_bits, matched_clk, cand_uap, uap_by_lap, hdr_info,
                esco_len_by_lt=esco_len_by_lt,
            ):
                if rc["crc_ok"]:
                    return rc
                if best_r is None or (
                    (rc.get("encrypted_payload_valid", False), -rc["corr_pay_bits"])
                    > (best_r.get("encrypted_payload_valid", False), -best_r["corr_pay_bits"])
                ):
                    best_r = rc
        return best_r

    def _eval_candidate(
        matched_clk: int, matched_hdr18: np.ndarray, cand_uap: int, cand_clk28: int, exact27: bool
    ) -> dict:
        r = dict(res)
        r["uap"] = cand_uap
        r["hec_ok"] = True
        r["clk6_1"] = matched_clk
        r["clock_28"] = cand_clk28
        r["clk27_exact"] = exact27
        hdr_u32 = 0
        for i in range(18):
            if matched_hdr18[i]:
                hdr_u32 |= 1 << i
        r["hdr18"] = hdr_u32

        lt_addr = hdr_u32 & 0x07
        pkt_type_id = (hdr_u32 >> 3) & 0x0F
        flow = (hdr_u32 >> 7) & 1
        arqn = (hdr_u32 >> 8) & 1
        seqn = (hdr_u32 >> 9) & 1
        r["pkt_type_id"] = pkt_type_id
        r["pkt_type"] = BR_PKT_TYPES.get(pkt_type_id, f"TYPE_{pkt_type_id}")
        hdr_info = f"LT={lt_addr} F={flow} A={arqn} S={seqn} CLK6_1=0x{matched_clk:02X}"

        if pkt_type_id in (0x0, 0x1):  # NULL / POLL (header-only)
            r["details"] = f"{hdr_info} (Header-only packet)"
            return r

        # EDR hybrid capture mode: phy=3 (8b CORDIC phase) or phy=5 (16b AGC Complex I/Q)
        if is_edr_capture:
            if pkt_type_id in (0x2, 0x3):  # FHS / DM1 (always BR GFSK)
                gfsk_r = _eval_gfsk_from_edr(r, pkt_type_id, lt_addr, matched_clk, cand_uap, hdr_info)
                if gfsk_r is not None:
                    return gfsk_r

            if pkt_type_id in _EDR_ACL_MAX_LEN:
                edr_name, max_len, is_8dpsk = _EDR_ACL_MAX_LEN[pkt_type_id]
                edr_fn = demod_edr_iq_stream if is_edr_iq_capture else demod_edr_phase_stream
                edr_res = edr_fn(
                    raw_pay[8:], matched_clk, cand_uap, is_8dpsk=is_8dpsk, max_len=max_len
                )
                if is_edr_iq_capture:
                    z_ap = _unpack_iq_bytes(raw_pay[8:128])
                    phase_ap = np.clip(np.round(np.angle(z_ap) * (128.0 / math.pi)), -127, 127).astype(np.int8).tobytes()
                else:
                    phase_ap = raw_pay[8:]
                hdr_sc = (
                    _detect_apple_hdr_phase(phase_ap)
                    if (pkt_type_id in (0xA, 0xB, 0xE, 0xF) and len(phase_ap) >= 60)
                    else 0.0
                )
                accept_edr = False
                if edr_res is not None:
                    _, _, crc_ok_t, sync_t, _ = edr_res
                    if crc_ok_t or (sync_t >= 0.78 and hdr_sc < 0.62):
                        accept_edr = True

                if accept_edr and edr_res is not None:
                    pdu_bytes, crc16_bytes, crc_ok, sync_corr, enc_valid = edr_res
                    r["rate_code"] = 2 if is_8dpsk else 1
                    r["pkt_type"] = edr_name
                    r["crc_ok"] = crc_ok
                    r["encrypted_payload_valid"] = enc_valid and (not crc_ok)
                    r["payload_bytes"] = pdu_bytes
                    r["crc16_bytes"] = crc16_bytes
                    pay_body = pdu_bytes[2:]
                    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in pay_body[:24])
                    r["details"] = (
                        f"{hdr_info} | EDR({'8DPSK' if is_8dpsk else 'pi/4-DQPSK'}) "
                        f"Sync={sync_corr:.2f} CRC={'PASS' if crc_ok else ('ENC' if enc_valid else 'FAIL')} "
                        f"Len={len(pay_body)}B Data={pay_body.hex()[:24]} '{ascii_preview}'"
                    )
                    return r

                if hdr_sc >= 0.62:
                    n_s = (len(raw_pay) - 8) // (2 if is_edr_iq_capture else 1)
                    r["apple_hdr"] = True
                    r["rate_code"] = 2 if is_8dpsk else 1
                    r["pkt_type"] = f"{edr_name}/Apple-HDR"
                    r["details"] = (
                        f"{hdr_info} | Apple-HDR4/8 (4MHz proprietary, corr={hdr_sc:.2f}, "
                        f"{n_s} samples @ 2 MSPS)"
                    )
                    return r

                if edr_res is not None:
                    pdu_bytes, crc16_bytes, crc_ok, sync_corr, enc_valid = edr_res
                    r["rate_code"] = 2 if is_8dpsk else 1
                    r["pkt_type"] = edr_name
                    r["crc_ok"] = crc_ok
                    r["encrypted_payload_valid"] = enc_valid and (not crc_ok)
                    r["payload_bytes"] = pdu_bytes
                    r["crc16_bytes"] = crc16_bytes
                    pay_body = pdu_bytes[2:]
                    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in pay_body[:24])
                    r["details"] = (
                        f"{hdr_info} | EDR({'8DPSK' if is_8dpsk else 'pi/4-DQPSK'}) "
                        f"Sync={sync_corr:.2f} CRC={'PASS' if crc_ok else ('ENC' if enc_valid else 'FAIL')} "
                        f"Len={len(pay_body)}B Data={pay_body.hex()[:24]} '{ascii_preview}'"
                    )
                    return r

                if pkt_type_id in _BR_ACL_SPEC:
                    gfsk_r = _eval_gfsk_from_edr(r, pkt_type_id, lt_addr, matched_clk, cand_uap, hdr_info)
                    if gfsk_r is not None and (
                        gfsk_r["crc_ok"]
                        or (not is_edr_iq_capture and _looks_like_gfsk_phase(raw_pay[8:]))
                    ):
                        return gfsk_r
                r["rate_code"] = 2 if is_8dpsk else 1
                r["pkt_type"] = edr_name
                r["details"] = f"{hdr_info} | EDR-{'IQ' if is_edr_iq_capture else 'Phase'} captured (encrypted/non-std sync)"
                return r

            if pkt_type_id in _EDR_ESCO_MAX_LEN:
                esco_name, max_len, is_8dpsk = _EDR_ESCO_MAX_LEN[pkt_type_id]
                fixed_len = esco_len_by_lt.get(lt_addr, esco_len_by_lt.get(-1)) if esco_len_by_lt else None
                esco_fn = demod_edr_esco_iq_stream if is_edr_iq_capture else demod_edr_esco_stream
                esco_res = esco_fn(
                    raw_pay[8:], matched_clk, cand_uap, is_8dpsk=is_8dpsk, max_len=max_len, fixed_len=fixed_len
                )
                if esco_res is not None:
                    pay_b, crc_b, crc_ok, sync_corr, enc_valid = esco_res
                    r["rate_code"] = 2 if is_8dpsk else 1
                    r["pkt_type"] = esco_name
                    r["crc_ok"] = crc_ok
                    r["encrypted_payload_valid"] = enc_valid and (not crc_ok)
                    r["payload_bytes"] = pay_b
                    r["crc16_bytes"] = crc_b
                    r["details"] = (
                        f"{hdr_info} | {esco_name}({'8DPSK' if is_8dpsk else 'pi/4-DQPSK'}) "
                        f"Sync={sync_corr:.2f} CRC={'PASS' if crc_ok else ('ENC' if enc_valid else 'FAIL')} "
                        f"Len={len(pay_b)}B Data={pay_b.hex()[:24]}"
                    )
                    return r
                if pkt_type_id in _BR_ESCO_SPEC:
                    gfsk_r = _eval_gfsk_from_edr(r, pkt_type_id, lt_addr, matched_clk, cand_uap, hdr_info)
                    if gfsk_r is not None and (
                        gfsk_r["crc_ok"]
                        or (not is_edr_iq_capture and _looks_like_gfsk_phase(raw_pay[8:]))
                    ):
                        return gfsk_r
                r["rate_code"] = 2 if is_8dpsk else 1
                r["pkt_type"] = esco_name
                r["details"] = f"{hdr_info} | {esco_name}-Phase captured ({len(raw_pay)-8} samples @ 2 MSPS, no sync)"
                return r

            r["details"] = f"{hdr_info} (EDR-Phase mode, phase_samples={len(raw_pay)-8})"
            return r

        # Handle Classic BR Bitstream Mode payloads
        all_bits = bytes_to_bits_lsb(raw_pay)
        pay_raw_bits = all_bits[58:]
        if _decode_br_payload_bits(
            r, pkt_type_id, lt_addr, pay_raw_bits, matched_clk, cand_uap, uap_by_lap, hdr_info,
            esco_len_by_lt=esco_len_by_lt,
        ):
            return r

        r["details"] = f"{hdr_info} (Payload raw={len(raw_pay)-7}B)"
        return r

    evals = [_eval_candidate(c, h, u, c28, ex27) for (c, h, u, c28, ex27) in hdr_cands]
    # Prefer CRC-verified payload > valid encrypted payload > header-only NULL/POLL > lower LT_ADDR
    def _rank(r: dict) -> Tuple[int, int, int, int]:
        has_pay_crc = 1 if (r["crc_ok"] and len(r["payload_bytes"]) > 0) else 0
        has_enc_val = 1 if r.get("encrypted_payload_valid", False) else 0
        is_null_ok = int(r["pkt_type_id"] in (0, 1))
        lt_good = 1 if (r["hdr18"] & 7) in (0, 1, 2, 5) else 0
        return (has_pay_crc, has_enc_val, is_null_ok, lt_good)

    best = max(evals, key=_rank)
    if (
        is_locked_lap
        and known_uap is not None
        and (not fhs_fallback)
        and corr_hdr <= 3
        and len(raw_pay) >= 30
        and not (best.get("crc_ok") and best["payload_bytes"])
    ):
        # Clock-locked LAP (e.g. TWS clock) can hit a random 8-bit HEC collision at d_slot=(0,1,-1)
        # while carrying a real off-clock Paging FHS packet.
        for clk_cand in range(64):
            cand_hdr = bt_whiten(hdr18_whitened, clk_cand)
            if cand_hdr[3] == 0 and cand_hdr[4] == 1 and cand_hdr[5] == 0 and cand_hdr[6] == 0:
                if np.array_equal(bt_hec_crc8(cand_hdr[:10], known_uap), cand_hdr[10:18]):
                    fhs_try = _eval_candidate(
                        clk_cand, cand_hdr, known_uap, (clk_cand << 1) & 0x0FFFFFFF, False
                    )
                    if (
                        fhs_try.get("crc_ok")
                        and fhs_try.get("pkt_type_id") == 0x2
                        and len(fhs_try.get("payload_bytes", b"")) == 18
                    ):
                        best = fhs_try
                        break
    if fhs_fallback and not best.get("crc_ok", False):
        res["details"] = f"ID/UnmatchedHEC (raw={len(raw_pay)}B, hdr_err={corr_hdr})"
        return res
    best["header_ambiguous"] = len(evals) > 1 and not (best["crc_ok"] and best["payload_bytes"])
    if best["pkt_type_id"] == 2:
        if best["crc_ok"]:
            sender = decode_fhs_payload(bytes_to_bits_lsb(best["payload_bytes"]))
            uap_by_lap.setdefault(sender["lap"], sender["uap"])
        else:
            best["pkt_type"] = "FHS/unverified"
    return best


def build_br_hdr3(lt_addr: int, pkt_type: int, flow: int, arqn: int, seqn: int, uap: int) -> bytes:
    """Build 3-byte LE 18-bit Classic BR header (10-bit header + 8-bit CRC-8 HEC)."""
    hdr10 = np.array(
        [(lt_addr >> i) & 1 for i in range(3)]
        + [(pkt_type >> i) & 1 for i in range(4)]
        + [flow & 1, arqn & 1, seqn & 1],
        dtype=np.int32,
    )
    hec8 = bt_hec_crc8(hdr10, uap)
    hdr18_bits = np.concatenate([hdr10, hec8])
    hdr18 = 0
    for i, b in enumerate(hdr18_bits):
        if b:
            hdr18 |= 1 << i
    return struct.pack("<I", hdr18)[:3]


def build_fhs_rawdata(
    master_lap: int,
    master_uap: int,
    paged_uap: int,
    lt_addr: int,
    clk27_2: int,
    master_nap: int = 0x0000,
    cod: int = 0x5A020C,
    sr: int = 1,
    hdr_lt_addr: int = 0,
    hdr_seqn: int = 0,
) -> bytes:
    """
    Build exact 23-byte Ellisys `fec_decoded` FHS rawdata:
      3B Header (LT=`hdr_lt_addr`, TYPE=2 FHS, FLOW=1, SEQN=`hdr_seqn`, HEC over paged_uap)
    + 18B FHS Payload (34-bit Sync Word parity + LAP + EIR/SR/SP + UAP + NAP + CoD + LT_ADDR + CLK27_2 + PSM)
    + 2B CRC-16 (over paged_uap).
    Verified byte-for-byte against official Ellisys HfpSco.bttrp L1314 & A2dpMusicStreaming.bttrp L8633!
    """
    hdr3 = build_br_hdr3(hdr_lt_addr, 2, 1, 0, hdr_seqn, paged_uap)
    par34 = lap_to_sync_word(master_lap) & ((1 << 34) - 1)
    bits = np.zeros(144, dtype=np.int32)

    def put_u(lo: int, hi: int, val: int):
        for idx in range(lo, hi):
            bits[idx] = (val >> (idx - lo)) & 1

    put_u(0, 34, par34)
    put_u(34, 58, master_lap & 0xFFFFFF)
    put_u(58, 59, 0)          # EIR = 0
    put_u(59, 60, 0)          # Undefined = 0
    put_u(60, 62, sr & 0x3)   # SR = 1
    put_u(62, 64, 2)          # SP = 2 (mandatory 10b)
    put_u(64, 72, master_uap & 0xFF)
    put_u(72, 88, master_nap & 0xFFFF)
    put_u(88, 112, cod & 0xFFFFFF)
    put_u(112, 115, lt_addr & 0x7)
    put_u(115, 141, clk27_2 & 0x3FFFFFF)
    put_u(141, 144, 0)        # Page Scan Mode = 0

    pay18 = bits_to_bytes_lsb(bits)
    crc2 = bits_to_bytes_lsb(bt_crc16(bits, paged_uap))
    return hdr3 + pay18 + crc2


def ellisys_declare_bdaddr(nap: int, uap: int, lap: int) -> str:
    """Format one Ellisys `Declare bdaddr` line for Bluetooth Analyzer import.

    Ellisys Bluetooth Analyzer 5.0.9657 reads the NAP and LAP bytes of this
    declaration in little-endian order and leaves UAP in place. Writing the
    usual display order makes the importer bind the wrong address, fall back
    to an unknown UAP, and report HEC against that placeholder.
    Display `E0:0A:F6:84:8C:7E` is therefore written `0A:E0:F6:7E:8C:84`.
    """
    nap &= 0xFFFF
    uap &= 0xFF
    lap &= 0xFFFFFF
    return (
        "Declare bdaddr='"
        f"{nap & 0xFF:02X}:{(nap >> 8) & 0xFF:02X}:{uap:02X}:"
        f"{lap & 0xFF:02X}:{(lap >> 8) & 0xFF:02X}:{(lap >> 16) & 0xFF:02X}'"
    )


def write_ellisys_bredr_bttrp(
    br_pkts: List[dict],
    out_path: Path,
    include_hec_fail: bool = False,
    bootstrap_piconet: bool = True,
    keep_encrypted: bool = False,
    master_nap_by_lap: Optional[Dict[int, int]] = None,
    slave_addr: Optional[Tuple[int, int, int]] = None,
    infer_missing_lmp_enc_reqs: bool = True,
    gate_encrypted_by_handshake: bool = True,
    include_id_pkts: bool = True,
    smart_bootstrap: bool = True,
    ota_mac_complete: bool = False,
    raw_ota: bool = False,
    pair_addrs: Optional[Tuple[Tuple[int, int, int], Tuple[int, int, int]]] = None,
    strict_raw: bool = False,
) -> int:
    """
    Export decoded Classic Bluetooth BR/EDR over-the-air packets to official
    Ellisys `.bttrp` (`ItemFormat:BrEdr version=1.0`), verified bit-for-bit
    against Ellisys Bluetooth Analyzer exported `HfpSco.bttrp`!

    When `bootstrap_piconet=True`, for every mid-stream active Master LAP without
    a real captured 18-byte CRC-verified FHS packet, emits an atomic 5-frame
    PageResp->FHS->FHS_ACK->POLL->NULL Piconet Bootstrap sequence (declaring each
    known address so Ellisys can verify the matching UAP, and anchored in
    a clean preamble or verified >=2.6 ms quiet gap before late devices) so Ellisys
    creates every Piconet and unlocks `Channels -> BR/EDR`.

    Stage 5E upgrades:
      - `keep_encrypted=True`: preserves demodulated encrypted ACL/eSCO payload
        + CRC-16 bytes in `rawdata="..."` so Ellisys can run E0/AES-CCM decryption.
      - `master_nap_by_lap`: supplies exact 16-bit NAP (48-bit Central BD_ADDR).
      - `slave_addr`: optional `(nap, uap, lap)` for exact 48-bit Peripheral BD_ADDR.
      - `pair_addrs`: two unordered `(nap, uap, lap)` addresses; derive roles from traffic.
      - `raw_ota`: only captured, representable packets; no inference, bootstrap or deduplication.
        `ota_mac_complete` is still honored for the role-switch frames Ellisys
        uses after the declared addresses are bound.
      - `strict_raw`: no synthetic events, no address completion, no deduplication.
        Preserve available decoded payload and CRC bytes even when unverified.
        This is a decoded view, not a substitute for the original PFBR data.
      - Automatically preserves exact 28-bit `CLK[27:0]` (`base_clk_offset=0`)
        whenever `p0["clk27_exact"]` is True.

    Import in Ellisys Bluetooth Analyzer:
      File -> Import -> Bluetooth packets -> Select `<out_path>`
    `Declare bdaddr` uses the importer byte order from `ellisys_declare_bdaddr`.
    Every supplied full address is declared so Ellisys can recover each UAP.
    """
    from bisect import bisect_left, bisect_right
    from collections import Counter, defaultdict

    if strict_raw:
        raw_ota = include_id_pkts = True
        ota_mac_complete = False
    if raw_ota:
        bootstrap_piconet = infer_missing_lmp_enc_reqs = False
        gate_encrypted_by_handshake = False
        include_hec_fail = False  # A failed header is not a real headerless ID.
    filtered = [
        p for p in br_pkts
        if (include_id_pkts if p.get("is_id_pkt") else (include_hec_fail or p["hec_ok"]))
        and (p["pkt_type_id"] != 2 or p["crc_ok"])
    ]
    filtered.sort(key=lambda p: p["ts_ns"])
    if not filtered:
        if strict_raw:
            # Don't leave a stale diagnostic export from an earlier run.
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text("FileFormat:Bluetooth version=1.0\n\nItemFormat:BrEdr version=1.0\n",
                                encoding="ascii")
        return 0

    def _dup_rank(p: dict) -> Tuple[int, int, int, int]:
        return (
            int(p["crc_ok"] or p["pkt_type_id"] in (0, 1)),
            1 if (p.get("encrypted_payload_valid", False) and len(p["payload_bytes"]) > 0) else 0,
            len(p["payload_bytes"]),
            int(p["rssi_dbm"]),
        )

    deduped: List[dict] = []
    last_slot_idx: Dict[Tuple[int, int], int] = {}
    for p in (() if raw_ota else filtered):
        key = (p["lap"] & 0xFFFFFF, int(p["clock_28"]) & 0x0FFFFFFF)
        if p["hec_ok"] and (not p.get("is_id_pkt", False)) and key[1] != 0 and key in last_slot_idx:
            prev_i = last_slot_idx[key]
            if abs(int(p["ts_ns"]) - int(deduped[prev_i]["ts_ns"])) <= 300_000:
                if _dup_rank(p) > _dup_rank(deduped[prev_i]):
                    deduped[prev_i] = p
                continue
        if not p.get("is_id_pkt", False):
            last_slot_idx[key] = len(deduped)
        deduped.append(p)
    if not raw_ota:
        filtered = deduped

    t0_ns = filtered[0]["ts_ns"]
    declared: Dict[int, int] = {}
    has_real_fhs: set = set()
    real_fhs_ts_by_lap: Dict[int, List[int]] = defaultdict(list)
    real_fhs_paged_laps: List[int] = []
    all_real_fhs_ts: List[int] = []
    lt_counts: Dict[int, Counter] = defaultdict(Counter)
    first_pkt_by_lap: Dict[int, dict] = {}
    peers = {addr[2]: addr for addr in (pair_addrs or ())}
    for p in filtered:
        lap = p["lap"] & 0xFFFFFF
        if lap not in (BT_GIAC_LAP, BT_LIAC_LAP):
            if lap not in declared:
                declared[lap] = p["uap"]
                first_pkt_by_lap[lap] = p
            elif first_pkt_by_lap[lap].get("is_id_pkt", False) and not p.get("is_id_pkt", False):
                first_pkt_by_lap[lap] = p
                declared[lap] = p["uap"]
            if (
                p["hec_ok"]
                and (not p.get("is_id_pkt", False))
                and p["pkt_type_id"] == 0x2
                and p["crc_ok"]
                and len(p["payload_bytes"]) == 18
            ):
                fhs_info = decode_fhs_payload(bytes_to_bits_lsb(p["payload_bytes"]))
                fhs_m_lap = fhs_info["lap"] & 0xFFFFFF
                if pair_addrs and (lap not in peers or lap == fhs_m_lap or
                                   peers.get(fhs_m_lap) != (fhs_info["nap"], fhs_info["uap"], fhs_m_lap)):
                    continue
                has_real_fhs.add(fhs_m_lap)
                real_fhs_ts_by_lap[fhs_m_lap].append(int(p["ts_ns"]))
                real_fhs_ts_by_lap[lap].append(int(p["ts_ns"]))
                all_real_fhs_ts.append(int(p["ts_ns"]))
                if lap not in real_fhs_paged_laps:
                    real_fhs_paged_laps.append(lap)
            lt = p["hdr18"] & 7
            if p["hec_ok"] and p["pkt_type_id"] != 2 and not p.get("is_id_pkt") and lt:
                if pair_addrs:
                    if lt == 7 or p.get("header_ambiguous") or lap not in peers or p["uap"] != peers[lap][1]:
                        continue
                    if not lt_counts[lap]:
                        first_pkt_by_lap[lap] = p
                        declared[lap] = p["uap"]
                lt_counts[lap][lt] += 1

    # In --pair, argument order does not encode a direction. An FHS access
    # code belongs to the paged device, not necessarily the active central.
    if pair_addrs:
        master_nap_by_lap = {**(master_nap_by_lap or {}), **{lp: a[0] for lp, a in peers.items()}}
        central_laps = {lp for lp in peers if lt_counts[lp]} | has_real_fhs
        paged = [lp for lp in real_fhs_paged_laps if lp in peers]
        if len(central_laps) == 1 and len(peers) == 2:
            slave_addr = next(addr for lp, addr in peers.items() if lp not in central_laps)
        elif len(peers) == 2 and len(paged) == 1:
            # Page FHS access code is the peripheral, even if that peripheral
            # later sends its own FHS or takes master slots.
            slave_addr = peers[paged[0]]
        elif len(peers) == 2:
            ranked = sorted(peers, key=lambda lp: sum(lt_counts[lp].values()), reverse=True)
            hi = sum(lt_counts[ranked[0]].values())
            lo = sum(lt_counts[ranked[1]].values())
            if hi > lo and hi >= 10:
                slave_addr = peers[ranked[1]]
            else:
                slave_addr = None
        else:
            slave_addr = None

    def _has_real_fhs_near(lap_q: int, ref_ts_ns: int, win_ns: int = 50_000_000) -> bool:
        for fts in real_fhs_ts_by_lap.get(lap_q, []):
            if abs(fts - ref_ts_ns) <= win_ns:
                return True
        return False

    # Build per-LAP (and per active LT_ADDR) Piconet Bootstrap entries, sorted by first packet time
    boot_entries: List[Tuple[int, int]] = []
    if bootstrap_piconet:
        for lap in declared:
            p0_lap = first_pkt_by_lap[lap]
            if smart_bootstrap and not (slave_addr is not None and (slave_addr[0] & 0xFFFF) != 0):
                if _has_real_fhs_near(lap, int(p0_lap["ts_ns"])):
                    continue
            elif (not smart_bootstrap) and (lap in has_real_fhs):
                continue
            if p0_lap.get("is_id_pkt", False):
                continue
            c = lt_counts[lap]
            if not c:
                boot_entries.append((lap, 1))
            else:
                total = sum(c.values())
                for idx_lt, (lt, cnt) in enumerate(c.most_common()):
                    if idx_lt == 0 or (cnt >= 10 and cnt * 10 >= total):
                        boot_entries.append((lap, lt))
        if master_nap_by_lap:
            # Drop stray pre-filter promiscuous LAPs (e.g. captured in the ~50ms window before PAIR 1)
            non_stray_promisc = [
                e for e in boot_entries
                if not (
                    first_pkt_by_lap[e[0]].get("promisc", False)
                    and ((e[0] & 0xFFFFFF) not in master_nap_by_lap)
                )
            ]
            if non_stray_promisc:
                boot_entries = non_stray_promisc
        if pair_addrs:
            # Keep both real directions; don't manufacture a standalone
            # network from an ID/FHS-only address or a TWS-only LT=7 stream.
            boot_entries = [e for e in boot_entries if lt_counts[e[0]]]
            if slave_addr is not None and (slave_addr[0] & 0xFFFF) != 0:
                sl_lap_chk = slave_addr[2] & 0xFFFFFF
                non_slave = [e for e in boot_entries if (e[0] & 0xFFFFFF) != sl_lap_chk]
                if non_slave:
                    sl_cnt = sum(lt_counts[sl_lap_chk].values())
                    dom_cnt = max(sum(lt_counts[e[0]].values()) for e in non_slave)
                    # When the peripheral only took transient master slots (e.g.
                    # paging before Role-Switch) or already has a real FHS, keep
                    # single-connection Role-Switch bootstrap on the dominant central
                    # instead of inventing a dummy 00:00:7D:21:38:CD peripheral.
                    if (sl_lap_chk in has_real_fhs) or (sl_cnt * 5 <= dom_cnt):
                        boot_entries = non_slave
        elif slave_addr is not None:
            sl_lap_chk = slave_addr[2] & 0xFFFFFF
            non_slave = [e for e in boot_entries if (e[0] & 0xFFFFFF) != sl_lap_chk]
            if non_slave:
                # Filter out standalone Paging-response / TWS LAPs when Central traffic exists and we use Role-Switch or non-TWS
                if (slave_addr[0] & 0xFFFF) != 0:
                    boot_entries = [
                        e for e in non_slave
                        if not ((e[0] & 0xFFFFFF) not in (master_nap_by_lap or {}) and first_pkt_by_lap[e[0]].get("promisc", False))
                    ] or non_slave
                else:
                    boot_entries = [e for e in boot_entries if not ((e[0] & 0xFFFFFF) == sl_lap_chk and e[1] == 7)]
        boot_entries.sort(key=lambda x: first_pkt_by_lap[x[0]]["ts_ns"])
        if slave_addr is not None and (slave_addr[0] & 0xFFFF) != 0 and len(boot_entries) > 1:
            uniq_boot_laps = {e[0] & 0xFFFFFF for e in boot_entries}
            sl_lap_chk = slave_addr[2] & 0xFFFFFF
            if len(uniq_boot_laps) == 1 and next(iter(uniq_boot_laps)) != sl_lap_chk:
                # Single Central reconnecting with incrementing LT_ADDRs (e.g. iPhone LT=4->5->6):
                # keep one entry so Multi-Reconnect Role-Switch Bootstrap handles every reconnect LT_ADDR.
                only_lap = boot_entries[0][0]
                first_lt = (first_pkt_by_lap[only_lap]["hdr18"] & 7) or boot_entries[0][1]
                boot_entries = [(only_lap, first_lt)]

    # Placeholder peripheral used only when the capture has no supplied slave address.
    if slave_addr is not None:
        slave_nap, slave_uap, slave_lap = slave_addr
    else:
        slave_nap = 0x0000
        slave_lap = 0x2138CD
        while slave_lap in declared:
            slave_lap += 1
        slave_uap = 0x7D
    slave_ac = f"{slave_lap & 0xFF:02X} {(slave_lap >> 8) & 0xFF:02X} {(slave_lap >> 16) & 0xFF:02X}"

    def _is_plain_lmp_op(pkt: dict) -> Optional[int]:
        if not (pkt["hec_ok"] and pkt["pkt_type_id"] == 0x3 and pkt["crc_ok"]):
            return None
        pb = pkt.get("payload_bytes", b"")
        if len(pb) < 2 or (pb[0] & 0x03) != 3:
            return None
        return (pb[1] >> 1) & 0x7F

    _CONN_SETUP_OPS = {11, 12, 15, 16, 17, 37, 38, 39, 40, 49, 51, 127}

    # Optional OTA minimal MAC-only completion: anchors 13/15-frame Role-Switch strictly at real connections
    ota_mc_lap = -1
    ota_mc_pkts: List[dict] = []
    ota_mc_anchors: List[Tuple[dict, int, int, int]] = []  # (p_anchor, clk_p, b_lt, include_poll_null)
    if (
        (not bootstrap_piconet)
        and ota_mac_complete
        and slave_addr is not None
        and (slave_nap & 0xFFFF) != 0
    ):
        sl_lap_chk = slave_lap & 0xFFFFFF
        cands = [
            lp for lp, p0_l in first_pkt_by_lap.items()
            if (lp & 0xFFFFFF) != sl_lap_chk and not p0_l.get("is_id_pkt", False)
        ]
        if master_nap_by_lap:
            pref = [lp for lp in cands if (lp & 0xFFFFFF) in master_nap_by_lap]
            if pref:
                cands = pref
        if cands:
            ota_mc_lap = max(cands, key=lambda lp: sum(lt_counts[lp].values()))
            ota_mc_pkts = [p for p in filtered if (p["lap"] & 0xFFFFFF) == ota_mc_lap]
            def_lt = lt_counts[ota_mc_lap].most_common(1)[0][0] if lt_counts[ota_mc_lap] else 1

            def _find_conn_anchor(start_idx: int, win_end_ns: int) -> Optional[Tuple[int, dict, int]]:
                for k in range(start_idx, len(ota_mc_pkts)):
                    pk = ota_mc_pkts[k]
                    ts_k = int(pk["ts_ns"])
                    if ts_k > win_end_ns:
                        break
                    if _has_real_fhs_near(ota_mc_lap, ts_k):
                        # Prefer the first real Master even-slot POLL/packet right after FHS
                        for m in range(k, min(len(ota_mc_pkts), k + 8)):
                            pm = ota_mc_pkts[m]
                            if (
                                pm["hec_ok"]
                                and (not pm.get("is_id_pkt", False))
                                and (int(pm["clock_28"]) & 2) == 0
                            ):
                                return m, pm, 0
                        return k, pk, 1
                    if _is_plain_lmp_op(pk) in _CONN_SETUP_OPS:
                        # Prefer the earliest packet in this setup burst (within 15ms before first LMP)
                        return start_idx, ota_mc_pkts[start_idx], 1
                return None

            def _mac_preamble_free(t_anchor_raw: int) -> bool:
                lo = t_anchor_raw - 10_700_000
                for pkt in filtered:
                    ts_pkt = int(pkt["ts_ns"])
                    if lo <= ts_pkt < t_anchor_raw:
                        return False
                return True

            first_hit = _find_conn_anchor(0, int(ota_mc_pkts[0]["ts_ns"]) + 10_000_000_000) if ota_mc_pkts else None
            if first_hit is None:
                # Mid-stream captures often have no FHS in the opening window.
                # Place one completion before the first central packet whose
                # 10.7 ms preamble is empty, so the peripheral NAP applies to
                # the packets that follow.
                for k, pk in enumerate(ota_mc_pkts):
                    if not (pk["hec_ok"] and not pk.get("is_id_pkt", False)):
                        continue
                    even = (int(pk["clock_28"]) & 2) == 0
                    clk_pk = int(pk["clock_28"]) & 0x0FFFFFFF
                    dt_pk = 0 if even else (8 + (clk_pk & 2))
                    if _mac_preamble_free(int(pk["ts_ns"]) - dt_pk * 312500):
                        first_hit = (k, pk, 0 if even else 1)
                        break
            seen_enc_ota = False
            last_mc_ts_raw = -10_000_000_000

            def _anchor_before_page(p_ai, inc_pni, t_prev):
                """Return (pkt, clk, include_poll_null, t_cand) with a clean Role-Switch anchor.

                When a real Central->Peripheral FHS sits right before `p_ai`, anchor directly
                at `p_ai` so the 13-frame Role-Switch supersedes that NAP-less FHS (Ellisys
                would otherwise start a new xx:xx:UAP:LAP connection on the bare FHS).
                Otherwise, if a slave-only page train occupies the 10.7 ms preamble, walk
                backwards to the start of that contiguous train.
                """
                clk_i = int(p_ai["clock_28"]) & 0x0FFFFFFF
                dt_i = 0 if inc_pni == 0 else (8 + (clk_i & 2))
                t_cand = int(p_ai["ts_ns"]) - dt_i * 312500
                anchor_clk = (clk_i - dt_i) & 0x0FFFFFFF
                if _has_real_fhs_near(ota_mc_lap, int(p_ai["ts_ns"])):
                    return p_ai, anchor_clk, inc_pni, t_cand
                blockers = [
                    pk for pk in filtered
                    if t_cand - 10_700_000 <= int(pk["ts_ns"]) < t_cand
                ]
                slave_only = bool(blockers) and all(
                    (pk["lap"] & 0xFFFFFF) == (slave_lap & 0xFFFFFF) for pk in blockers
                )
                if not slave_only:
                    return p_ai, anchor_clk, inc_pni, t_cand
                lead = min(blockers, key=lambda pk: int(pk["ts_ns"]))
                guard = 0
                while guard < 100000:
                    guard += 1
                    t_cur_lead = int(lead["ts_ns"])
                    lo_bound = t_cur_lead - 10_700_000
                    if t_prev is not None and lo_bound <= t_prev:
                        lo_bound = t_prev + 1
                    earlier = [
                        pk for pk in filtered
                        if lo_bound <= int(pk["ts_ns"]) < t_cur_lead
                    ]
                    if not earlier:
                        break
                    lead = min(earlier, key=lambda pk: int(pk["ts_ns"]))
                t_lead = int(lead["ts_ns"])
                if not _mac_preamble_free(t_lead):
                    return None
                ticks = int(round((t_cand - t_lead) / 312_500.0))
                return lead, (anchor_clk - ticks) & 0x0FFFFFFC, 0, t_lead

            if first_hit is not None:
                _, p_a0, inc_pn0 = first_hit
                placed = _anchor_before_page(p_a0, inc_pn0, None)
                if placed is not None:
                    pkt0, clk0, inc0, t0_mc = placed
                    lt0 = (pkt0["hdr18"] & 7) or (p_a0["hdr18"] & 7) or def_lt
                    ota_mc_anchors.append((pkt0, clk0, lt0, inc0))
                    last_mc_ts_raw = t0_mc

            for i in range(1, len(ota_mc_pkts)):
                op_prev = _is_plain_lmp_op(ota_mc_pkts[i - 1])
                if op_prev == 17:
                    seen_enc_ota = True
                ts_i = int(ota_mc_pkts[i]["ts_ns"])
                gap_ns = ts_i - int(ota_mc_pkts[i - 1]["ts_ns"])
                win_end = 0
                if gap_ns >= 1_000_000_000:
                    win_end = ts_i + 3_000_000_000
                elif seen_enc_ota and gap_ns >= 20_000_000:
                    win_end = ts_i + 500_000_000
                if gap_ns >= 1_000_000_000:
                    # A long central gap filled by the peripheral's own access code
                    # is a page or a peripheral-as-master stretch. Its NAP is not on
                    # the air, so bind it at the start of that stretch.
                    t_prev_gap = int(ota_mc_pkts[i - 1]["ts_ns"])
                    periph_run = [
                        pk for pk in filtered
                        if t_prev_gap < int(pk["ts_ns"]) < ts_i
                        and (pk["lap"] & 0xFFFFFF) == (slave_lap & 0xFFFFFF)
                    ]
                    if len(periph_run) >= 8:
                        lead_run = periph_run[0]
                        t_run = int(lead_run["ts_ns"])
                        if _mac_preamble_free(t_run) and (t_run - last_mc_ts_raw) >= 1_000_000_000:
                            p_prev = ota_mc_pkts[i - 1]
                            clk_prev = int(p_prev["clock_28"]) & 0x0FFFFFFF
                            ticks_run = int(round((t_run - t_prev_gap) / 312_500.0))
                            lt_next = 0
                            for pk_n in ota_mc_pkts[i : i + 16]:
                                lt_c = int(pk_n["hdr18"]) & 7
                                if lt_c != 0:
                                    lt_next = lt_c
                                    break
                            lt_run = lt_next or (p_prev["hdr18"] & 7) or def_lt
                            ota_mc_anchors.append((
                                lead_run, (clk_prev + ticks_run) & 0x0FFFFFFC, lt_run, 0,
                            ))
                            last_mc_ts_raw = t_run
                if win_end <= 0:
                    continue
                hit_i = _find_conn_anchor(i, win_end)
                if hit_i is None:
                    continue
                _, p_ai, inc_pni = hit_i
                placed_i = _anchor_before_page(p_ai, inc_pni, int(ota_mc_pkts[i - 1]["ts_ns"]))
                if placed_i is None:
                    continue
                anchor_pkt, anchor_clk, anchor_inc, t_cand_raw = placed_i
                if (t_cand_raw - last_mc_ts_raw) < 1_000_000_000:
                    continue
                lt_i = (anchor_pkt["hdr18"] & 7) or (p_ai["hdr18"] & 7) or def_lt
                ota_mc_anchors.append((anchor_pkt, anchor_clk, lt_i, anchor_inc))
                last_mc_ts_raw = t_cand_raw
                seen_enc_ota = False

    # Pass 1: Quiet-Gap + Clean-Preamble Scheduler (atomic traffic-free Role-Switch or 5-frame Paging windows)
    use_role_switch = bool(
        boot_entries
        and len(boot_entries) == 1
        and slave_addr is not None
        and (slave_nap & 0xFFFF) != 0
        and (boot_entries[0][0] & 0xFFFFFF) != (slave_lap & 0xFFFFFF)
    )
    preamble_slot = 4_000_000
    extra_rs_ns = 12_000_000 if use_role_switch else 0
    real_time_offset_ns = (len(boot_entries) * preamble_slot + 5_000_000 + extra_rs_ns) if boot_entries else 0
    if ota_mc_anchors:
        first_mc_raw = int(ota_mc_anchors[0][0]["ts_ns"] - t0_ns) - (
            0 if ota_mc_anchors[0][3] == 0 else (8 + (int(ota_mc_anchors[0][0]["clock_28"]) & 2)) * 312500
        )
        if first_mc_raw < 11_000_000:
            real_time_offset_ns = max(real_time_offset_ns, 11_500_000 - first_mc_raw)
    pre_poll_ns = 10_625_000 if use_role_switch else 1_875_000
    post_poll_ns = 625_000
    min_boot_base = 8
    real_ts = sorted(int(p["ts_ns"] - t0_ns) + real_time_offset_ns for p in filtered)
    used_windows: List[Tuple[int, int]] = []
    preamble_next_end = real_time_offset_ns - 500_000
    base_clk_offset_by_lap: Dict[int, int] = {}
    max_dt_by_lap: Dict[int, int] = {}
    boot_plan: List[Tuple[int, int, int, int, int, dict]] = []

    def is_window_free(lo: int, hi: int) -> bool:
        if lo < 0:
            return False
        idx = bisect_left(real_ts, lo - 50_000)
        if idx < len(real_ts) and real_ts[idx] <= hi + 50_000:
            return False
        for u_lo, u_hi in used_windows:
            if not (hi + 500_000 < u_lo or lo - 500_000 > u_hi):
                return False
        return True

    for (b_lap, b_lt) in reversed(boot_entries):
        p0 = first_pkt_by_lap[b_lap]
        t_first = int(p0["ts_ns"] - t0_ns) + real_time_offset_ns
        p0_clk_raw = int(p0["clock_28"]) & 0x0FFFFFFF
        rem = p0_clk_raw & 2  # 0 for Master even slot, 2 for Slave odd slot
        chosen: Optional[Tuple[int, int]] = None

        if t_first - real_time_offset_ns >= 150_000_000:
            for k in range(2, 401):
                dt_ticks = 4 * k + rem
                cand_poll = t_first - dt_ticks * 312500
                lo, hi = cand_poll - pre_poll_ns, cand_poll + post_poll_ns
                if is_window_free(lo, hi):
                    chosen = (cand_poll, dt_ticks)
                    break

        if chosen is None:
            t_poll_upper = min(t_first - (min_boot_base + rem) * 312500, preamble_next_end - post_poll_ns)
            min_dt_ns = t_first - t_poll_upper
            min_ticks = max(min_boot_base + rem, (min_dt_ns + 312499) // 312500)
            k_slots = (min_ticks - rem + 3) // 4
            dt_ticks = 4 * k_slots + rem
            cand_poll = t_first - dt_ticks * 312500
            preamble_next_end = (cand_poll - pre_poll_ns) - 1_000_000
            chosen = (cand_poll, dt_ticks)

        t_poll, dt_ticks = chosen
        used_windows.append((t_poll - pre_poll_ns, t_poll + post_poll_ns))
        max_dt_by_lap[b_lap] = max(max_dt_by_lap.get(b_lap, 0), dt_ticks)
        boot_plan.append((b_lap, b_lt, t_poll, dt_ticks, p0_clk_raw, p0))

    boot_plan.reverse()

    for b_lap, max_dt in max_dt_by_lap.items():
        p0 = first_pkt_by_lap[b_lap]
        p0_clk_raw = int(p0["clock_28"]) & 0x0FFFFFFF
        if p0.get("clk27_exact"):
            base_clk_offset_by_lap[b_lap] = 0  # Preserve exact 28-bit CLK[27:0] for E0/AES-CCM decryption!
        else:
            target_min = ((max_dt + 2048 + 127) // 128) * 128
            base_clk_offset_by_lap[b_lap] = (target_min - (p0_clk_raw & ~0x7F)) & 0x0FFFFF80

    # Pass 2: Build unified time-sorted event stream (15-frame Single-Connection Role-Switch or 5-frame Paging bootstraps + Real packets)
    events: List[Tuple[int, int, str]] = []
    enable_enc_gate = False
    seg_starts_ts: List[int] = []
    seg_dec_start_ts: Dict[int, int] = {}
    rs_exclude_windows: List[Tuple[int, int]] = []
    rs_any_exclude_windows: List[Tuple[int, int]] = []
    rs_lap = -1
    rs_emitted_any = False

    def _emit_role_switch_for_lap(
        rs_cfg_lap: int,
        rs_cfg_uap: int,
        rs_cfg_nap: int,
        rs_cfg_lt: int,
    ):
        from bt_classic_hop_tracker import bt_hop_connection

        m_ac = f"{rs_cfg_lap & 0xFF:02X} {(rs_cfg_lap >> 8) & 0xFF:02X} {(rs_cfg_lap >> 16) & 0xFF:02X}"
        old_addr28 = ((slave_uap & 0xF) << 24) | (slave_lap & 0xFFFFFF)
        new_addr28 = ((rs_cfg_uap & 0xF) << 24) | (rs_cfg_lap & 0xFFFFFF)
        hop_old = lambda c28: bt_hop_connection(old_addr28, (c28 >> 1) & 0x7FFFFFF)
        hop_new = lambda c28: bt_hop_connection(new_addr28, (c28 >> 1) & 0x7FFFFFF)

        def _emit_one(
            t_p: int, clk_p: int, tgt_lt: int, old_base: int, include_poll_null: bool = True
        ) -> None:
            p_poll0_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 1, 1, 0, 0, slave_uap))
            p_null0_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 0, 1, 0, 0, slave_uap))
            p_poll_ack_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 1, 1, 1, 0, slave_uap))
            so_pdu = bytes([
                0x4F, 0x69, 0x00, 0x00,
                rs_cfg_lap & 0xFF, (rs_cfg_lap >> 8) & 0xFF, (rs_cfg_lap >> 16) & 0xFF,
                rs_cfg_uap & 0xFF, rs_cfg_nap & 0xFF, (rs_cfg_nap >> 8) & 0xFF,
            ])
            so_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(so_pdu), slave_uap))
            so_hex = " ".join(
                f"{b:02X}" for b in (build_br_hdr3(tgt_lt, 3, 1, 1, 0, slave_uap) + so_pdu + so_crc)
            )
            sw_acc_pdu = bytes([0x17, 0x07, 0x13])
            sw_acc_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(sw_acc_pdu), slave_uap))
            sw_acc_hex = " ".join(
                f"{b:02X}" for b in (build_br_hdr3(tgt_lt, 3, 1, 1, 1, slave_uap) + sw_acc_pdu + sw_acc_crc)
            )
            p_null_ack_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 0, 1, 1, 1, slave_uap))
            m_poll_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 1, 1, 0, 0, rs_cfg_uap))
            m_null_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(tgt_lt, 0, 1, 0, 0, rs_cfg_uap))

            clk_n = (clk_p + 2) & 0x0FFFFFFF
            clk27_2_fhs_m = ((clk_p - 4) & 0x0FFFFFFF) >> 2
            clk27_2_periph_fhs = ((old_base - 4) & 0x0FFFFFFF) >> 2
            clk_sw = (old_base + 24) & 0x0FFFFFFF
            sw_instant = clk_sw >> 1

            periph_fhs_hex = " ".join(
                f"{b:02X}"
                for b in build_fhs_rawdata(
                    slave_lap, slave_uap, rs_cfg_uap, tgt_lt, clk27_2_periph_fhs, master_nap=slave_nap,
                    cod=0x240404, hdr_lt_addr=0, hdr_seqn=1,
                )
            )
            sw_req_pdu = bytes([0x2F, 0x27]) + struct.pack("<I", sw_instant)
            sw_req_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(sw_req_pdu), slave_uap))
            sw_req_hex = " ".join(
                f"{b:02X}" for b in (build_br_hdr3(tgt_lt, 3, 1, 1, 1, slave_uap) + sw_req_pdu + sw_req_crc)
            )
            master_fhs_hex = " ".join(
                f"{b:02X}"
                for b in build_fhs_rawdata(
                    rs_cfg_lap, rs_cfg_uap, slave_uap, tgt_lt, clk27_2_fhs_m, master_nap=rs_cfg_nap,
                    hdr_lt_addr=tgt_lt, hdr_seqn=1,
                )
            )
            ch_rs_fhs = hop_old(clk_sw)
            events.extend([
                (t_p - 10_625_000, -10, f'accesscode="{m_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=18 clock=0'),
                (t_p - 10_000_000,  -9, f'accesscode="{m_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=37 clock=66 rawdata="{periph_fhs_hex}"'),
                (t_p -  9_375_000,  -8, f'accesscode="{m_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=22 clock=0'),
                (t_p -  8_750_000,  -7, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base)} clock={old_base} rawdata="{p_poll0_hex}"'),
                (t_p -  8_125_000,  -6, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 2)} clock={old_base + 2} rawdata="{p_null0_hex}"'),
                (t_p -  7_500_000,  -5, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 4)} clock={old_base + 4} rawdata="{p_poll_ack_hex}"'),
                (t_p -  6_875_000,  -4, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 6)} clock={old_base + 6} rawdata="{so_hex}"'),
                (t_p -  6_250_000,  -3, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 8)} clock={old_base + 8} rawdata="{p_poll_ack_hex}"'),
                (t_p -  5_625_000,  -2, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 10)} clock={old_base + 10} rawdata="{sw_req_hex}"'),
                (t_p -  5_000_000,  -1, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 12)} clock={old_base + 12} rawdata="{sw_acc_hex}"'),
                (t_p -  4_375_000,   0, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_old(old_base + 14)} clock={old_base + 14} rawdata="{p_null_ack_hex}"'),
                (t_p -  1_250_000,   1, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={ch_rs_fhs} clock={clk_sw} rawdata="{master_fhs_hex}"'),
                (t_p -    625_000,   2, f'accesscode="{slave_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={ch_rs_fhs} clock=0'),
            ])
            if include_poll_null:
                events.extend([
                    (t_p,              3, f'accesscode="{m_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_new(clk_p)} clock={clk_p} rawdata="{m_poll_hex}"'),
                    (t_p +  625_000,   4, f'accesscode="{m_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={hop_new(clk_n)} clock={clk_n} rawdata="{m_null_hex}"'),
                ])

        return _emit_one

    if use_role_switch and boot_plan:
        b_lap, b_lt, t_poll, dt_ticks, p0_clk_raw, p0 = boot_plan[0]
        b_uap = declared[b_lap]
        first_clk = (p0_clk_raw + base_clk_offset_by_lap[b_lap]) & 0x0FFFFFFF
        m_nap = (master_nap_by_lap or {}).get(b_lap, 0)
        _emit_role_switch = _emit_role_switch_for_lap(b_lap, b_uap, m_nap, b_lt)

        _emit_role_switch(t_poll, (first_clk - dt_ticks) & 0x0FFFFFFF, b_lt, 1024, include_poll_null=True)
        rs_lap = b_lap
        rs_emitted_any = True
        seg_starts_ts = [0]

        lap_pkts = [p for p in filtered if (p["lap"] & 0xFFFFFF) == b_lap]
        lap_real_ts = sorted(int(p["ts_ns"] - t0_ns) + real_time_offset_ns for p in lap_pkts)

        def is_lap_window_free(lo: int, hi: int) -> bool:
            if lo < 0:
                return False
            idx_l = bisect_left(lap_real_ts, lo - 50_000)
            if idx_l < len(lap_real_ts) and lap_real_ts[idx_l] <= hi + 50_000:
                return False
            for u_lo, u_hi in used_windows:
                if not (hi + 500_000 < u_lo or lo - 500_000 > u_hi):
                    return False
            return True

        seen_enc_start = False
        last_reboot_t = t_poll
        prev_old_base = 1024
        for i in range(1, len(lap_pkts)):
            op_prev = _is_plain_lmp_op(lap_pkts[i - 1])
            if op_prev == 17:
                seen_enc_start = True
            ts_i = int(lap_pkts[i]["ts_ns"])
            gap_ns = ts_i - int(lap_pkts[i - 1]["ts_ns"])
            win_end = 0
            if gap_ns >= 1_000_000_000:
                win_end = ts_i + 3_000_000_000
            elif seen_enc_start and gap_ns >= 20_000_000:
                win_end = ts_i + 500_000_000
            if win_end <= 0:
                continue
            has_conn_setup = False
            setup_pkt: Optional[dict] = None
            fhs_anchor_cand: Optional[dict] = None
            for j in range(i, len(lap_pkts)):
                pj = lap_pkts[j]
                if int(pj["ts_ns"]) > win_end:
                    break
                if (
                    fhs_anchor_cand is None
                    and _has_real_fhs_near(b_lap, int(pj["ts_ns"]))
                    and pj["hec_ok"]
                    and (not pj.get("is_id_pkt", False))
                    and ((int(pj["clock_28"]) & 2) == 0)
                ):
                    fhs_anchor_cand = pj
                if _is_plain_lmp_op(pj) in _CONN_SETUP_OPS:
                    has_conn_setup = True
                    setup_pkt = pj
                    break
            if not has_conn_setup and fhs_anchor_cand is None:
                continue
            p_cur = fhs_anchor_cand if fhs_anchor_cand is not None else lap_pkts[i]
            t_cur = int(p_cur["ts_ns"] - t0_ns) + real_time_offset_ns
            if (t_cur - last_reboot_t) < 1_000_000_000:
                continue
            cur_clk = (int(p_cur["clock_28"]) + base_clk_offset_by_lap[b_lap]) & 0x0FFFFFFF
            if fhs_anchor_cand is not None:
                old_base = max(prev_old_base + 4096, 1024 + ((t_cur // 312500) & ~0x7F)) & 0x07FFFF80
                if old_base < 1024:
                    old_base = prev_old_base + 4096
                lt_re = ((setup_pkt["hdr18"] & 7) if setup_pkt is not None else 0) or (p_cur["hdr18"] & 7) or b_lt
                _emit_role_switch(t_cur, cur_clk, lt_re, old_base, include_poll_null=False)
                used_windows.append((t_cur - 10_625_000, t_cur - 100_000))
                rs_any_exclude_windows.append((t_cur - 10_675_000, t_cur - 100_000))
                seg_starts_ts.append(t_cur - 10_625_000)
                last_reboot_t = t_cur
                prev_old_base = old_base
                seen_enc_start = False
                continue
            dt_re = 8 + (cur_clk & 2)
            t_re_poll = t_cur - dt_re * 312500
            if is_lap_window_free(t_re_poll - pre_poll_ns, t_re_poll + post_poll_ns):
                old_base = max(prev_old_base + 4096, 1024 + ((t_re_poll // 312500) & ~0x7F)) & 0x07FFFF80
                if old_base < 1024:
                    old_base = prev_old_base + 4096
                lt_re = ((setup_pkt["hdr18"] & 7) if setup_pkt is not None else 0) or (p_cur["hdr18"] & 7) or b_lt
                _emit_role_switch(t_re_poll, (cur_clk - dt_re) & 0x0FFFFFFF, lt_re, old_base, include_poll_null=True)
                used_windows.append((t_re_poll - pre_poll_ns, t_re_poll + post_poll_ns))
                rs_exclude_windows.append((t_re_poll - pre_poll_ns - 50_000, t_re_poll + post_poll_ns + 50_000))
                seg_starts_ts.append(t_re_poll)
                last_reboot_t = t_re_poll
                prev_old_base = old_base
                seen_enc_start = False

        # Gate encrypted ciphertext emission per connection segment by complete 3/3 handshake (AU_RAND -> SRES -> START_ENC)
        seg_hs: Dict[int, List[bool]] = {}
        any_hs_seen = False
        for pkt in lap_pkts:
            op_s = _is_plain_lmp_op(pkt)
            if op_s is None:
                continue
            ts_s = int(pkt["ts_ns"] - t0_ns) + real_time_offset_ns
            s_idx = bisect_right(seg_starts_ts, ts_s) - 1
            st_s = seg_hs.setdefault(s_idx, [False, False])
            plen_s = len(pkt.get("payload_bytes", b""))
            if op_s == 11 and plen_s >= 18:
                st_s[0] = True
                st_s[1] = False
                any_hs_seen = True
            elif op_s == 12 and plen_s >= 6 and st_s[0]:
                st_s[1] = True
            elif op_s == 17 and plen_s >= 18:
                any_hs_seen = True
                if st_s[1] and s_idx not in seg_dec_start_ts:
                    seg_dec_start_ts[s_idx] = ts_s
        enable_enc_gate = bool(
            keep_encrypted and gate_encrypted_by_handshake and ((len(seg_starts_ts) >= 2) or any_hs_seen)
        )
    elif ota_mc_anchors:
        b_uap = declared[ota_mc_lap]
        m_nap = (master_nap_by_lap or {}).get(ota_mc_lap, 0)
        def_lt_mc = lt_counts[ota_mc_lap].most_common(1)[0][0] if lt_counts[ota_mc_lap] else 1
        _emit_ota_rs = _emit_role_switch_for_lap(ota_mc_lap, b_uap, m_nap, def_lt_mc)
        rs_lap = ota_mc_lap
        rs_emitted_any = True
        prev_old_base = 1024
        for idx_mc, (p_anchor, clk_p_mc, lt_mc, inc_pn) in enumerate(ota_mc_anchors):
            t_anc = int(p_anchor["ts_ns"] - t0_ns) + real_time_offset_ns
            dt_anc = 0 if inc_pn == 0 else (8 + (int(p_anchor["clock_28"]) & 2))
            t_p_mc = t_anc - dt_anc * 312500
            old_base = 1024 if idx_mc == 0 else max(prev_old_base + 4096, 1024 + ((t_p_mc // 312500) & ~0x7F)) & 0x07FFFF80
            if old_base < 1024:
                old_base = prev_old_base + 4096
            _emit_ota_rs(t_p_mc, clk_p_mc, lt_mc, old_base, include_poll_null=bool(inc_pn))
            if inc_pn:
                rs_any_exclude_windows.append((t_p_mc - 10_675_000, t_p_mc + 675_000))
            else:
                rs_any_exclude_windows.append((t_p_mc - 10_675_000, t_p_mc - 100_000))
            prev_old_base = old_base
    else:
        for (b_lap, b_lt, t_poll, dt_ticks, p0_clk_raw, p0) in boot_plan:
            b_uap = declared[b_lap]
            first_clk = (p0_clk_raw + base_clk_offset_by_lap[b_lap]) & 0x0FFFFFFF
            clk_poll = (first_clk - dt_ticks) & 0x0FFFFFFF
            clk_null = (clk_poll + 2) & 0x0FFFFFFF
            clk27_2_fhs = ((clk_poll - 4) & 0x0FFFFFFF) >> 2

            master_ac = f"{b_lap & 0xFF:02X} {(b_lap >> 8) & 0xFF:02X} {(b_lap >> 16) & 0xFF:02X}"
            rf0 = max(0, min(78, int(p0["rf_ch"])))
            m_nap = (master_nap_by_lap or {}).get(b_lap, 0)
            eff_s_uap, eff_s_lap, eff_s_ac = slave_uap, slave_lap, slave_ac
            if (b_lap & 0xFFFFFF) == (eff_s_lap & 0xFFFFFF):
                eff_s_uap = 0x7D
                eff_s_lap = 0x2138CD
                while eff_s_lap in declared or eff_s_lap == b_lap:
                    eff_s_lap += 1
                eff_s_ac = f"{eff_s_lap & 0xFF:02X} {(eff_s_lap >> 8) & 0xFF:02X} {(eff_s_lap >> 16) & 0xFF:02X}"

            fhs_hex = " ".join(
                f"{b:02X}"
                for b in build_fhs_rawdata(b_lap, b_uap, eff_s_uap, b_lt, clk27_2_fhs, master_nap=m_nap)
            )
            poll_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(b_lt, 1, 1, 0, 1, b_uap))
            null_hex = " ".join(f"{b:02X}" for b in build_br_hdr3(b_lt, 0, 1, 0, 1, b_uap))

            # Exact 5-frame sequence matching verified single-Piconet stage5_real_bredr.bttrp:
            # 1) Slave Page Resp ID (rfchannel=18)
            events.append((
                t_poll - 1_875_000,
                0,
                f'accesscode="{eff_s_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=18 clock=0',
            ))
            # 2) Master FHS establishing Piconet (rfchannel=37, clock=66)
            events.append((
                t_poll - 1_250_000,
                1,
                f'accesscode="{eff_s_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=37 clock=66 rawdata="{fhs_hex}"',
            ))
            # 3) Slave FHS ACK ID (rfchannel=22)
            events.append((
                t_poll - 625_000,
                2,
                f'accesscode="{eff_s_ac}" rawencoding=fec_decoded rssi=-45 rfchannel=22 clock=0',
            ))
            # 4) Master POLL on new Piconet
            events.append((
                t_poll,
                3,
                f'accesscode="{master_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={rf0} clock={clk_poll} rawdata="{poll_hex}"',
            ))
            # 5) Slave NULL ACK confirming Piconet Active!
            events.append((
                t_poll + 625_000,
                4,
                f'accesscode="{master_ac}" rawencoding=fec_decoded rssi=-40 rfchannel={rf0} clock={clk_null} rawdata="{null_hex}"',
            ))

    last_lmp_req_ts: Dict[Tuple[int, int, int], int] = {}
    pending_enc_mode_req: Dict[Tuple[int, int], Tuple[int, int, int, int, int, int, int]] = {}
    for idx_r, p in enumerate(filtered):
        ts = int(p["ts_ns"] - t0_ns) + real_time_offset_ns
        lap = p["lap"] & 0xFFFFFF
        if rs_any_exclude_windows and any(lo <= ts <= hi for (lo, hi) in rs_any_exclude_windows):
            continue
        if rs_exclude_windows and lap != rs_lap:
            if any(lo <= ts <= hi for (lo, hi) in rs_exclude_windows):
                continue
        # 3-byte LE Access Code LAP (verified against Ellisys HfpSco.bttrp!)
        ac_hex = f"{lap & 0xFF:02X} {(lap >> 8) & 0xFF:02X} {(lap >> 16) & 0xFF:02X}"
        rssi = max(-127, min(20, int(p["rssi_dbm"])))
        rf_ch = max(0, min(78, int(p["rf_ch"])))
        clk28 = (int(p["clock_28"]) + base_clk_offset_by_lap.get(lap, 0)) & 0x0FFFFFFF

        # Reconstruct missed 2-byte Master/Slave LMP encryption handshake frames
        if (
            infer_missing_lmp_enc_reqs
            and p["hec_ok"]
            and p["pkt_type_id"] == 0x3
            and p["crc_ok"]
            and len(p["payload_bytes"]) >= 2
            and (p["payload_bytes"][0] & 0x3) == 3
        ):
            lt_addr = p["hdr18"] & 0x7
            lmp = p["payload_bytes"][1:]
            lmp_op = lmp[0] >> 1
            if lmp_op in (15, 16):
                last_lmp_req_ts[(lap, lt_addr, lmp_op)] = ts
                if lmp_op == 15 and len(lmp) >= 2 and lmp[1] == 1:
                    seqn_req = (p["hdr18"] >> 9) & 1
                    pending_enc_mode_req[(lap, lt_addr)] = (
                        ts, clk28, lmp[0] & 1, seqn_req, p["uap"], rf_ch, rssi
                    )
            if lmp_op in (16, 17):
                entry = pending_enc_mode_req.get((lap, lt_addr))
                if entry is not None and 0 < (ts - entry[0]) <= 100_000_000:
                    ts_r, clk_r, tid_r, seqn_r, uap_r, rch_r, rssi_r = entry
                    pending_enc_mode_req.pop((lap, lt_addr), None)
                    ts_acc = min(ts - 625_000, ts_r + 1_875_000) if (ts - ts_r) >= 1_250_000 else (ts_r + 625_000)
                    dclk = (clk28 - clk_r) & 0x0FFFFFFF
                    clk_acc = (clk_r + (6 if dclk >= 8 else 2)) & 0x0FFFFFFF
                    acc_lmp = bytes([(3 << 1) | tid_r, 15])
                    pdu_acc = bytes([0x03 | (1 << 2) | (len(acc_lmp) << 3)]) + acc_lmp
                    crc2_acc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(pdu_acc), uap_r))
                    hdr3_acc = build_br_hdr3(lt_addr, 3, 1, 1, seqn_r ^ 1, uap_r)
                    acc_hex = " ".join(f"{b:02X}" for b in (hdr3_acc + pdu_acc + crc2_acc))
                    events.append((
                        ts_acc,
                        9,
                        f'accesscode="{ac_hex}" rawencoding=fec_decoded rssi={rssi_r} rfchannel={rch_r} clock={clk_acc} rawdata="{acc_hex}"',
                    ))
            elif lmp_op == 3 and len(lmp) >= 2 and lmp[1] in (15, 16):
                acc_op = lmp[1]
                if acc_op == 15:
                    pending_enc_mode_req.pop((lap, lt_addr), None)
                prev_ts = last_lmp_req_ts.get((lap, lt_addr, acc_op))
                if prev_ts is None or (ts - prev_ts) > 300_000_000:
                    tid = lmp[0] & 1
                    req_lmp = bytes([(acc_op << 1) | tid, 0x01 if acc_op == 15 else 0x10])
                    pay_hdr = bytes([0x03 | (1 << 2) | (len(req_lmp) << 3)])
                    pdu = pay_hdr + req_lmp
                    crc2 = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(pdu), p["uap"]))
                    clk_req = (clk28 - (2 if (clk28 & 2) else 4)) & 0x0FFFFFFF
                    seqn_acc = (p["hdr18"] >> 9) & 1
                    hdr3_req = build_br_hdr3(lt_addr, 3, 1, 1, seqn_acc ^ 1, p["uap"])
                    req_hex = " ".join(f"{b:02X}" for b in (hdr3_req + pdu + crc2))
                    ts_req = max(0, ts - 625_000)
                    events.append((
                        ts_req,
                        9,
                        f'accesscode="{ac_hex}" rawencoding=fec_decoded rssi={rssi} rfchannel={rf_ch} clock={clk_req} rawdata="{req_hex}"',
                    ))
                    last_lmp_req_ts[(lap, lt_addr, acc_op)] = ts_req

        # Tag EDR rate when EDR mode decoded or undecoded multi-slot EDR ACL/eSCO packet
        is_edr = (p["rate_code"] >= 1) or (
            not strict_raw and p["pkt_type_id"] in (0x6, 0x7, 0x8, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF)
            and not p["crc_ok"]
            and not p.get("encrypted_payload_valid", False)
        )
        rate_part = " rate=edr" if is_edr else ""

        if (not p["hec_ok"]) or p.get("is_id_pkt", False):
            # Header-less ID / raw Access Code packet (omit rawdata)
            id_clk = 0 if p.get("is_id_pkt", False) else clk28
            rest = f'accesscode="{ac_hex}" rawencoding=fec_decoded rssi={rssi} rfchannel={rf_ch} clock={id_clk}'
        else:
            # 3-byte LE 18-bit BR Header + CRC-verified (or handshake-gated keep_encrypted) payload+CRC16
            allow_enc_pay = keep_encrypted
            if enable_enc_gate and lap == rs_lap:
                s_idx = bisect_right(seg_starts_ts, ts) - 1
                dec_ts = seg_dec_start_ts.get(s_idx)
                allow_enc_pay = (dec_ts is not None) and (ts >= dec_ts)
            hdr3 = struct.pack("<I", p["hdr18"] & 0x3FFFF)[:3]
            if p["pkt_type_id"] in (0x0, 0x1):
                raw_all = hdr3
            elif p["payload_bytes"] and (
                strict_raw or p["crc_ok"] or (allow_enc_pay and p.get("encrypted_payload_valid", False))
            ):
                raw_all = hdr3 + p["payload_bytes"] + p["crc16_bytes"]
            else:
                raw_all = hdr3
            raw_hex = " ".join(f"{b:02X}" for b in raw_all)
            rest = (
                f'accesscode="{ac_hex}" rawencoding=fec_decoded '
                f'rssi={rssi} rfchannel={rf_ch}{rate_part} clock={clk28} rawdata="{raw_hex}"'
            )
        events.append((ts, 10 + idx_r, rest))

    events.sort(key=lambda e: (e[0], e[1]))
    min_ts = events[0][0]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="ascii", newline="\r\n") as f:
        f.write("FileFormat:Bluetooth version=1.0\n\n")
        f.write("ItemFormat:BrEdr version=1.0\n")
        # Keep the previously chosen primary address last. Ellisys 5.0.9657 keeps
        # every Declare line, and each known device needs its own UAP for HEC.
        primary = None
        if rs_emitted_any and rs_lap in declared:
            primary = (
                (master_nap_by_lap or {}).get(rs_lap, 0),
                declared[rs_lap],
                rs_lap,
            )
        elif boot_plan:
            if use_role_switch:
                b_lap0 = boot_plan[0][0]
                primary = (
                    (master_nap_by_lap or {}).get(b_lap0, 0),
                    declared[b_lap0],
                    b_lap0,
                )
            else:
                primary = (slave_nap, slave_uap, slave_lap)
        elif declared:
            if (not bootstrap_piconet) and real_fhs_paged_laps:
                paged_lap = real_fhs_paged_laps[0]
                paged_uap = declared.get(
                    paged_lap,
                    slave_uap if (slave_addr is not None and (slave_addr[2] & 0xFFFFFF) == paged_lap) else 0,
                )
                paged_nap = (master_nap_by_lap or {}).get(
                    paged_lap,
                    slave_nap if (slave_addr is not None and (slave_addr[2] & 0xFFFFFF) == paged_lap) else 0,
                )
                primary = (paged_nap, paged_uap, paged_lap)
            else:
                pref_laps = [lp for lp in declared if master_nap_by_lap and lp in master_nap_by_lap]
                first_lap = pref_laps[0] if pref_laps else next(iter(declared.keys()))
                if (not bootstrap_piconet) and (first_lap in has_real_fhs) and (slave_addr is not None):
                    primary = (slave_nap, slave_uap, slave_lap)
                else:
                    primary = (
                        (master_nap_by_lap or {}).get(first_lap, 0),
                        declared[first_lap],
                        first_lap,
                    )
        known = {}
        if pair_addrs:
            for nap_i, uap_i, lap_i in pair_addrs:
                known[lap_i & 0xFFFFFF] = (nap_i & 0xFFFF, uap_i & 0xFF, lap_i & 0xFFFFFF)
        if slave_addr is not None and (slave_addr[0] & 0xFFFF):
            known[slave_addr[2] & 0xFFFFFF] = (
                slave_addr[0] & 0xFFFF, slave_addr[1] & 0xFF, slave_addr[2] & 0xFFFFFF,
            )
        if master_nap_by_lap:
            for lap_i, nap_i in master_nap_by_lap.items():
                lap_i &= 0xFFFFFF
                if nap_i and lap_i in declared:
                    known[lap_i] = (nap_i & 0xFFFF, declared[lap_i] & 0xFF, lap_i)
        declare_addrs = []
        if primary is not None:
            primary = (primary[0] & 0xFFFF, primary[1] & 0xFF, primary[2] & 0xFFFFFF)
            known.setdefault(primary[2], primary)
        for lap_i in sorted(known):
            if primary is None or lap_i != primary[2]:
                declare_addrs.append(known[lap_i])
        if primary is not None:
            declare_addrs.append(known.get(primary[2], primary))
        for nap_i, uap_i, lap_i in declare_addrs:
            f.write(ellisys_declare_bdaddr(nap_i, uap_i, lap_i) + "\n")

        last_ts = -1
        for (ts, _ord, rest) in events:
            ts_out = ts - min_ts
            if ts_out <= last_ts:
                ts_out = last_ts + 1000
            last_ts = ts_out
            f.write(f"Item time={ts_out} {rest}\n")

    return len(events) if strict_raw else len(filtered)


_SCO_PCAP_TYPES = {"HV1", "HV2", "HV3", "DV"}
_ESCO_PCAP_TYPES = {"EV3", "EV4", "EV5", "2-EV3", "3-EV3", "2-EV5", "3-EV5"}


def _pcap_transport_code(p: dict) -> int:
    """Map decoded Classic BT packet metadata to LINKTYPE_BLUETOOTH_BREDR_BB transport (0=Any, 1=SCO, 2=eSCO, 3=ACL)."""
    if p.get("is_id_pkt", False) or not p.get("payload_bytes"):
        return 0
    ptype = str(p.get("pkt_type", ""))
    if ptype == "FHS":
        return 0
    if ptype in _SCO_PCAP_TYPES:
        return 1
    if ptype in _ESCO_PCAP_TYPES:
        return 2
    return 3


def infer_capture_start_epoch_ns(bin_path: Optional[Path] = None, duration_ns: int = 0) -> int:
    """
    Infer capture start wall-clock timestamp (Unix epoch nanoseconds) for Wireshark PCAP:
    1) Prefer timestamped capture directory name `YYYYMMDD_HHMMSS...` if present;
    2) Otherwise use `.bin` file mtime minus capture duration;
    3) Fallback to current wall-clock time minus duration.
    """
    if bin_path is not None:
        p = Path(bin_path)
        m = re.match(r"^(\d{8}_\d{6})(?:[-_]|$)", p.parent.name)
        if m:
            try:
                return int(time.mktime(time.strptime(m.group(1), "%Y%m%d_%H%M%S")) * 1_000_000_000)
            except Exception:
                pass
        try:
            if p.exists():
                return max(0, int(p.stat().st_mtime * 1_000_000_000) - max(0, int(duration_ns)))
        except Exception:
            pass
    return max(0, time.time_ns() - max(0, int(duration_ns)))


def write_wireshark_bredr_pcap(
    br_pkts: List[dict],
    out_path: Path,
    start_epoch_ns: Optional[int] = None,
) -> int:
    """
    Export decoded Classic Bluetooth BR/EDR packets to Wireshark standard
    `LINKTYPE_BLUETOOTH_BREDR_BB` (DLT = 255, exact 22-byte pseudo-header)
    with nanosecond-resolution absolute Unix wall-clock timestamps.
    """
    sorted_pkts = sorted(br_pkts, key=lambda p: p["ts_ns"])
    if not sorted_pkts:
        return 0
    t0_ns = sorted_pkts[0]["ts_ns"]
    dur_ns = max(0, int(sorted_pkts[-1]["ts_ns"] - t0_ns))
    base_epoch_ns = (
        int(start_epoch_ns)
        if start_epoch_ns is not None
        else max(0, time.time_ns() - dur_ns)
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC_NS, 2, 4, 0, 0, 65535, DLT_BLUETOOTH_BREDR_BB))
        for p in sorted_pkts:
            abs_ns = base_epoch_ns + max(0, int(p["ts_ns"] - t0_ns))
            ts_sec = (abs_ns // 1_000_000_000) & 0xFFFFFFFF
            ts_nsec = int(abs_ns % 1_000_000_000)
            rf_ch = max(0, min(78, int(p["rf_ch"])))
            sig_pwr = max(-128, min(127, int(p["rssi_dbm"])))
            noise_pwr = max(-128, min(127, int(p["noise_dbm"])))
            ac_off = max(0, min(255, int(p["ac_err"])))
            # payload_transport_rate: [7:4]=rate (0=BR,1=pi/4-DQPSK,2=8DPSK), [3:0]=transport (0=Any,1=SCO,2=eSCO,3=ACL)
            trans = _pcap_transport_code(p)
            ptr = ((p["rate_code"] & 0x0F) << 4) | (trans & 0x0F)
            corr_hdr = max(0, min(255, int(p["corr_hdr_bits"])))
            corr_pay = max(-32768, min(32767, int(p["corr_pay_bits"])))
            lap_u32 = p["lap"] & 0xFFFFFF
            ref_lap3 = struct.pack("<I", lap_u32)[:3]
            ref_uap = p["uap"] & 0xFF
            hdr18 = p["hdr18"] & 0x3FFFF

            flags = (
                BREDR_FLAG_DEWHITENED
                | BREDR_FLAG_SIG_POWER_VALID
                | BREDR_FLAG_NOISE_POWER_VALID
                | BREDR_FLAG_REF_LAP_VALID
                | BREDR_FLAG_REF_UAP_VALID
            )
            if not p.get("is_id_pkt", False):
                flags |= BREDR_FLAG_HEC_CHECKED
                if p["hec_ok"]:
                    flags |= BREDR_FLAG_BR_HEADER_VALID | BREDR_FLAG_HEC_VALID
            if p["payload_bytes"]:
                flags |= BREDR_FLAG_PAYLOAD_INCLUDED
                if p["crc_ok"] or not p.get("encrypted_payload_valid", False):
                    flags |= BREDR_FLAG_CRC_CHECKED
                if p["crc_ok"]:
                    flags |= BREDR_FLAG_CRC_VALID

            # Exact 22-byte LINKTYPE_BLUETOOTH_BREDR_BB pseudo-header
            phdr = struct.pack(
                "<BbbBBBhI3sBIH",
                rf_ch, sig_pwr, noise_pwr, ac_off, ptr,
                corr_hdr, corr_pay, lap_u32, ref_lap3, ref_uap, hdr18, flags,
            )
            frame = phdr + p["payload_bytes"]
            f.write(struct.pack("<IIII", ts_sec, ts_nsec, len(frame), len(frame)))
            f.write(frame)
    return len(sorted_pkts)


def find_embedded_frame_boundary(
    buf: Union[bytes, bytearray],
    pos: int,
    limit_end: int,
    cur_magic: int,
    cur_ts_ns: int,
    cur_seq: int,
) -> Optional[int]:
    """
    Detect an early 8-byte-aligned PFBR/PFBS frame header embedded inside [pos+32, limit_end).
    Recovers cleanly when ADI axi_dmac (SYNC_TRANSFER_START=1) truncates a straddling packet at
    a DMA ring segment boundary so subsequent packets are never swallowed.
    """
    n = len(buf)
    scan_end = min(n, limit_end)
    start = pos + 32
    if start + 32 > scan_end:
        return None

    earliest: Optional[int] = None
    for pat in (b"RBFP", b"SBFP"):
        idx = buf.find(pat, start, scan_end)
        while idx != -1:
            if ((idx - pos) & 7) == 0 and idx + 32 <= n:
                _, vf2, rf2, ch2 = struct.unpack_from("<IHBB", buf, idx)
                ts2 = struct.unpack_from("<Q", buf, idx + 8)[0]
                plen2 = struct.unpack_from("<H", buf, idx + 22)[0]
                seq2 = struct.unpack_from("<I", buf, idx + 28)[0]
                hdr_ok = (
                    (5 <= plen2 <= 16384 or (pat == b"RBFP" and (vf2 >> 8) == 0x54 and plen2 == 0))
                    and ts2 <= 10_000_000_000_000_000
                    and abs(int(ts2) - int(cur_ts_ns)) < 60_000_000_000
                )
                if hdr_ok:
                    if pat == b"RBFP":
                        if (vf2 >> 12) == 5 and rf2 <= 78:
                            if cur_magic != PFBR_MAGIC or ((seq2 - cur_seq) & 0xFFFFFFFF) <= 64:
                                if earliest is None or idx < earliest:
                                    earliest = idx
                                break
                    else:
                        if (vf2 >> 12) in (1, 2, 3, 5) and rf2 <= 39 and ch2 <= 39:
                            if earliest is None or idx < earliest:
                                earliest = idx
                            break
            idx = buf.find(pat, idx + 4, scan_end)
    return earliest


def _track_lap_clock_drift(br_frames: List[dict], lap: int, luap: int, c0: int, t0: int) -> None:
    """
    Track slow Master crystal drift vs ANTSDR timestamp forward and backward from `t0`
    so long multi-minute captures never slip by +-1 slot (`+-2` clock ticks).
    """
    from bisect import bisect_left, bisect_right

    lap_frs = [fr for fr in br_frames if (fr["lap"] & 0xFFFFFF) == lap]
    if len(lap_frs) < 2:
        return
    ts_list = [int(fr["ts_ns"]) for fr in lap_frs]
    anchor_idx = bisect_left(ts_list, int(t0))

    def _walk(indices, init_rate_ns_s: float) -> float:
        drift_ns = 0.0
        rate_ns_s = float(init_rate_ns_s)
        last_ts = int(t0)
        n_good = 0
        first_good_ts = int(t0)
        first_good_drift = 0.0
        for idx in indices:
            fr = lap_frs[idx]
            ts_ns = int(fr["ts_ns"])
            raw_pay = fr.get("pay_bytes", b"")
            dt_s = (ts_ns - last_ts) / 1e9
            pred_drift = drift_ns + rate_ns_s * dt_s
            t0_eff = t0 + pred_drift
            matched = False
            if len(raw_pay) >= 8:
                hdr54 = bytes_to_bits_lsb(raw_pay[:8])[4:58]
                hdr18_w, _ = fec13_decode(hdr54)
                sd = int(round((ts_ns - t0_eff) / 625000.0))
                d_slots = (0, 1, -1, 2, -2) if abs(dt_s) >= 5.0 else (0, 1, -1)
                for d_slot in d_slots:
                    clk_cand = (c0 + sd + d_slot) & 0x3F
                    cand_hdr = bt_whiten(hdr18_w, clk_cand)
                    if np.array_equal(bt_hec_crc8(cand_hdr[:10], luap), cand_hdr[10:18]):
                        slot_idx = sd + d_slot
                        meas_drift = (ts_ns - t0) - slot_idx * 625000.0
                        if n_good == 0:
                            if d_slot != 0:
                                continue
                            drift_ns = meas_drift
                            first_good_ts = ts_ns
                            first_good_drift = meas_drift
                        elif d_slot != 0:
                            if abs(dt_s) < 5.0 or abs(meas_drift - pred_drift) > 2_500_000.0:
                                continue
                            drift_ns = meas_drift
                        else:
                            drift_ns = pred_drift + 0.08 * (meas_drift - pred_drift)
                        n_good += 1
                        last_ts = ts_ns
                        if n_good >= 8 and abs(ts_ns - first_good_ts) >= 5_000_000_000:
                            est_rate = (drift_ns - first_good_drift) / ((ts_ns - first_good_ts) / 1e9)
                            rate_ns_s = max(-60000.0, min(60000.0, est_rate))
                        fr["_t0_eff_ns"] = int(round(t0 + drift_ns))
                        matched = True
                        break
            if not matched:
                fr["_t0_eff_ns"] = int(round(t0_eff))
        return rate_ns_s if n_good >= 8 else init_rate_ns_s

    fwd_rate = _walk(range(anchor_idx, len(lap_frs)), 0.0)
    _walk(range(anchor_idx - 1, -1, -1), fwd_rate)


def _assign_clock_segments(frames: List[dict], lap: int, anchors: dict, fallback: Optional[tuple],
                           known_uap: Optional[int]) -> None:
    """Apply each exact clock from its timestamp onward, preserving drift within segments."""
    from bisect import bisect_left

    times = [int(fr["ts_ns"]) for fr in frames]
    starts = {bisect_left(times, t): (u, c, t) for t, (u, c) in sorted(anchors.items())}
    # A live lock may arrive mid-capture. Estimate drift in both directions
    # before deciding whether separated bursts actually have different clocks.
    segments = dict(starts)
    if starts:
        segments[0] = segments.pop(min(starts))
    elif fallback:
        segments[0] = fallback
    indices = sorted(segments)
    for start, end in zip(indices, indices[1:] + [len(frames)]):
        anchor = segments[start]
        batch = frames[start:end]
        _track_lap_clock_drift(batch, lap, *anchor)
        for fr in batch:
            fr["_clock_anchor"] = anchor
            fr["clk27_exact"] = bool(starts)

    gaps = [i for i in range(1, len(times)) if times[i] - times[i - 1] >= 1_000_000_000]
    if not gaps:
        return
    for start, end in zip([0] + gaps, gaps + [len(frames)]):
        if end - start < 3 or any(i in starts for i in range(start, end)):
            continue
        batch = frames[start:end]
        prev = batch[0].get("_clock_anchor")
        uap = prev[0] if prev else known_uap
        local = auto_recover_uap_and_clk(batch, {lap: uap} if uap is not None else {}, verbose=False).get(lap)
        if not local:
            continue
        u, c, t = local
        if prev:
            ref = frames[bisect_left(times, t, start, end)]
            t0 = ref.get("_t0_eff_ns", prev[2])
            delta = (c - prev[1] - round((t - t0) / 625000)) & 63
            if delta in (0, 1, 63):
                continue
        _track_lap_clock_drift(batch, lap, u, c, t)
        for fr in batch:
            fr["_clock_anchor"] = local
            fr["clk27_exact"] = False


def parse_dualmode_stream(
    raw_bytes: bytes,
    uap_by_lap: Optional[Dict[int, int]] = None,
    esco_len_by_lt: Optional[Dict[int, int]] = None,
    clk27_by_lap: Optional[Dict[int, Tuple[int, int, int]]] = None,
    solve_clk27: bool = False,
    filter_laps: Optional[set] = None,
    start_sec: Optional[float] = None,
    end_sec: Optional[float] = None,
    clock_history: Optional[Dict[int, List[Tuple[int, int, int]]]] = None,
    verbose: bool = True,
) -> Tuple[List[dict], bytes]:
    """Split a mixed DMA byte stream into Classic 'PFBR' frames + BLE 'PFBS' sub-buffer."""
    if uap_by_lap is None:
        uap_by_lap = {BT_GIAC_LAP: 0x00, BT_LIAC_LAP: 0x00}
    br_frames: List[dict] = []
    ble_buf = bytearray()
    n = len(raw_bytes)
    pos = 0
    while pos + 32 <= n:
        magic = struct.unpack_from("<I", raw_bytes, pos)[0]
        if magic not in (PFBS_MAGIC, PFBR_MAGIC):
            pos += 8
            continue
        _, ver_flags, rf_ch, ch_tag = struct.unpack_from("<IHBB", raw_bytes, pos)
        ts_ns = struct.unpack_from("<Q", raw_bytes, pos + 8)[0]
        rssi_raw, noise_raw, cfo_raw, pay_len = struct.unpack_from("<HHhH", raw_bytes, pos + 16)
        id_val, seq_num = struct.unpack_from("<II", raw_bytes, pos + 24)
        aligned_pay = ((pay_len + 7) // 8) * 8
        is_br_id_hdr = (magic == PFBR_MAGIC) and (((ver_flags >> 8) & 0x0F) == 4) and (pay_len == 0)
        # Strict header sanity check rejects corrupt noise before inspecting payload/boundaries
        if (
            ((not is_br_id_hdr) and pay_len < 5)
            or pay_len > 16384
            or (ts_ns > 10_000_000_000_000_000)  # > ~115 days continuous uptime -> corrupt
            or (magic == PFBR_MAGIC and (rf_ch > 78 or (ver_flags >> 12) != 5))
            or (magic == PFBS_MAGIC and rf_ch > 39)
        ):
            pos += 8
            continue
        cut = (
            find_embedded_frame_boundary(
                raw_bytes, pos, min(n, pos + 32 + aligned_pay), magic, ts_ns, seq_num
            )
            if (not is_br_id_hdr)
            else None
        )
        if cut is None and pos + 32 + aligned_pay > n:
            cut = n
        if cut is not None:
            actual_pay = min(pay_len, cut - (pos + 32))
            if magic == PFBR_MAGIC and actual_pay >= 8:
                if filter_laps is None or (id_val & 0xFFFFFF) in filter_laps:
                    br_frames.append({
                        "bin_offset": pos,
                        "capture_truncated": actual_pay < pay_len,
                        "ver_flags": ver_flags,
                        "rf_ch": rf_ch,
                        "ts_ns": ts_ns,
                        "rssi_raw": rssi_raw,
                        "noise_raw": noise_raw,
                        "cfo_raw": cfo_raw,
                        "lap": id_val & 0xFFFFFF,
                        "seq": seq_num,
                        "pay_bytes": raw_bytes[pos + 32 : pos + 32 + actual_pay],
                    })
            pos = cut
            continue
        if pos + 32 + aligned_pay > n:
            pos += 8
            continue
        if magic == PFBS_MAGIC:
            ble_buf.extend(raw_bytes[pos : pos + 32 + aligned_pay])
        elif filter_laps is None or (id_val & 0xFFFFFF) in filter_laps:
            br_frames.append({
                "bin_offset": pos,
                "ver_flags": ver_flags,
                "rf_ch": rf_ch,
                "ts_ns": ts_ns,
                "rssi_raw": rssi_raw,
                "noise_raw": noise_raw,
                "cfo_raw": cfo_raw,
                "lap": id_val & 0xFFFFFF,
                "seq": seq_num,
                "pay_bytes": raw_bytes[pos + 32 : pos + 32 + pay_len],
            })
        pos += 32 + aligned_pay

    br_frames.sort(key=lambda x: x["ts_ns"])
    if br_frames and (start_sec is not None or end_sec is not None):
        t_base_ns = br_frames[0]["ts_ns"]
        br_frames = [
            x for x in br_frames
            if (start_sec is None or (x["ts_ns"] - t_base_ns) >= start_sec * 1e9)
            and (end_sec is None or (x["ts_ns"] - t_base_ns) <= end_sec * 1e9)
        ]

    anchors: Dict[int, Dict[int, Tuple[int, int]]] = {}
    for klap, history in (clock_history or {}).items():
        lap = klap & 0xFFFFFF
        for kuap, kclk27, kt0 in history:
            anchors.setdefault(lap, {})[int(kt0)] = (kuap & 0xFF, kclk27 & 0x07FFFFFF)
            uap_by_lap[lap] = kuap & 0xFF
    for klap, (kuap, kclk27, kt0) in (clk27_by_lap or {}).items():
        lap = klap & 0xFFFFFF
        anchors.setdefault(lap, {}).setdefault(int(kt0), (kuap & 0xFF, kclk27 & 0x07FFFFFF))
        uap_by_lap[lap] = kuap & 0xFF
    sources = {(lap, ts): "LOG" for lap, entries in anchors.items() for ts in entries}
    clk_lock = auto_recover_uap_and_clk(br_frames, uap_by_lap, verbose=verbose)

    # Harvest exact 27-bit Master CLK[27:1] from any real CRC-verified FHS frame in the capture
    # Preselect seeds by the four type bits instead of dewhitening 64 times per frame.
    seeds = [[] for _ in range(16)]
    for ck in range(64):
        mask = bt_whiten(np.zeros(7, dtype=np.int32), ck)
        seeds[2 ^ sum(int(mask[i+3]) << i for i in range(4))].append(ck)
    from bt_classic_hop_tracker import bt_hop_connection as _bt_hop_conn_fhs

    def _align_fhs_anchor(t_fhs: int, m_lap: int, m_uap: int, m_clk27_1: int):
        """Verify an FHS CLK[27:1] anchor against immediately following frames of `m_lap`.

        During Paging, retransmitted or pre-latched FHS frames can carry a CLK[27:2] that
        lags the air timestamp by +-1..2 slots (or half a slot). Score candidate slot
        offsets by actual HEC pass rate + Basic-79 hop channel hits so a delayed FHS never
        corrupts the whitening seed of the subsequent connection.
        """
        follow = []
        for x in br_frames:
            tx = int(x["ts_ns"])
            if tx <= t_fhs:
                continue
            if tx > t_fhs + 2_000_000_000:
                break
            if (x["lap"] & 0xFFFFFF) == m_lap and len(x.get("pay_bytes", b"")) >= 8:
                hdr54_x = bytes_to_bits_lsb(x["pay_bytes"][:8])[4:58]
                hdr18_x, _ = fec13_decode(hdr54_x)
                follow.append((tx, int(x["rf_ch"]), hdr18_x))
                if len(follow) >= 32:
                    break
        if not follow:
            return t_fhs, m_clk27_1, 0, 0, 0

        ul = ((m_uap & 0xFF) << 24) | (m_lap & 0xFFFFFF)
        best_key = None
        best_res = (t_fhs, m_clk27_1, 0, 0, len(follow))
        for d_slot in (0, 2, -2, 1, -1, 4, -4):
            c_base = (m_clk27_1 + d_slot) & 0x07FFFFFF
            hec_hits = 0
            hop_hits = 0
            first_hit = None
            for tx, rf_x, hdr18_x in follow:
                sd = int(round((tx - t_fhs) / 625000.0))
                c_x = (c_base + sd) & 0x07FFFFFF
                hw_x = bt_whiten(hdr18_x, c_x & 0x3F)
                if np.array_equal(bt_hec_crc8(hw_x[:10], m_uap), hw_x[10:18]):
                    hec_hits += 1
                    if _bt_hop_conn_fhs(ul, c_x, afh_en=False) == rf_x:
                        hop_hits += 1
                    if first_hit is None:
                        first_hit = (tx, c_x)
            key = (hec_hits, hop_hits, 1 if d_slot == 0 else 0, -abs(d_slot))
            if best_key is None or key > best_key:
                best_key = key
                if d_slot == 0 or first_hit is None:
                    best_res = (t_fhs, c_base, d_slot, hec_hits, len(follow))
                else:
                    # Snap to first HEC-verified frame when offset != 0 to also remove half-slot jitter
                    best_res = (first_hit[0], first_hit[1], d_slot, hec_hits, len(follow))
        return best_res

    for fr in br_frames:
        raw_p = fr.get("pay_bytes", b"")
        if len(raw_p) < 30:
            continue
        fl = fr["lap"] & 0xFFFFFF
        uap_c = uap_by_lap.get(
            fl,
            clk_lock[fl][0] if fl in clk_lock else (0x00 if fl in (BT_GIAC_LAP, BT_LIAC_LAP) else None),
        )
        if uap_c is None:
            continue
        hdr54 = bytes_to_bits_lsb(raw_p[:8])[4:58]
        hdr18_w, corr_h = fec13_decode(hdr54)
        if corr_h > 3:
            continue
        fhs_hit = False
        for ck in seeds[sum(int(hdr18_w[i+3]) << i for i in range(4))]:
            hw = bt_whiten(hdr18_w, ck)
            if np.array_equal(bt_hec_crc8(hw[:10], uap_c), hw[10:18]):
                fhs_hit = True
                break
        if not fhs_hit:
            continue
        fdec = decode_pfbr_frame(fr, {**uap_by_lap, fl: uap_c}, clk_lock_by_lap=None)
        if fdec.get("crc_ok") and fdec.get("pkt_type_id") == 0x2 and len(fdec.get("payload_bytes", b"")) == 18:
            finfo = decode_fhs_payload(bytes_to_bits_lsb(fdec["payload_bytes"]))
            m_lap = finfo["lap"] & 0xFFFFFF
            m_uap = finfo["uap"] & 0xFF
            m_clk27_1 = (finfo["clk27_2"] << 1) & 0x07FFFFFF
            if m_lap not in (BT_GIAC_LAP, BT_LIAC_LAP) and uap_by_lap.get(m_lap, m_uap) == m_uap:
                t_anc, c_anc, d_used, hec_ok_n, follow_n = _align_fhs_anchor(
                    int(fr["ts_ns"]), m_lap, m_uap, m_clk27_1
                )
                if follow_n >= 5 and hec_ok_n < max(2, follow_n // 4) and m_lap in anchors:
                    print(
                        f"[FHS-Anchor][SKIP] LAP=0x{m_lap:06X} UAP=0x{m_uap:02X} "
                        f"CLK[27:1]=0x{m_clk27_1:07X} failed follow-up HEC ({hec_ok_n}/{follow_n})"
                    )
                    continue
                anchors.setdefault(m_lap, {}).setdefault(t_anc, (m_uap, c_anc))
                sources.setdefault((m_lap, t_anc), "FHS_ALIGNED" if d_used else "FHS")
                uap_by_lap[m_lap] = m_uap
                align_note = f", aligned {d_used:+d} slots ({hec_ok_n}/{follow_n} HEC)" if d_used != 0 else ""
                if verbose or d_used != 0:
                    print(
                        f"[FHS-Anchor] LAP=0x{m_lap:06X} UAP=0x{m_uap:02X} -> "
                        f"Exact CLK[27:1]=0x{c_anc:07X} (from real FHS @ Ch{fr['rf_ch']:02d}{align_note})"
                    )

    if solve_clk27:
        from bt_classic_hop_tracker import BT_SLOT_NS, solve_clk27_vectorized

        t_stream0 = int(br_frames[0]["ts_ns"]) if br_frames else 0
        for klap, (luap, c0, t0) in list(clk_lock.items()):
            if klap in (BT_GIAC_LAP, BT_LIAC_LAP) or klap in anchors:
                continue
            all_lap_frs = [x for x in br_frames if x["lap"] == klap]
            if len(all_lap_frs) < 12:
                continue

            # Candidate window starts: index 0, post->=1.0s reconnect gaps, and up to 6 strided slices
            cand_starts = [0]
            for gi in range(1, len(all_lap_frs)):
                if int(all_lap_frs[gi]["ts_ns"]) - int(all_lap_frs[gi - 1]["ts_ns"]) >= 1_000_000_000:
                    cand_starts.append(gi)
            if len(all_lap_frs) > 250:
                stride = max(1, (len(all_lap_frs) - 250) // 5)
                for si in range(stride, len(all_lap_frs) - 30, stride):
                    cand_starts.append(si)

            uniq_starts: List[int] = []
            for st in cand_starts:
                if all(abs(st - u) >= 100 for u in uniq_starts):
                    uniq_starts.append(st)

            win_cands = []
            for st in uniq_starts:
                win_frs = all_lap_frs[st : st + 250]
                if len(win_frs) < 12:
                    continue
                n_ch = len({int(x["rf_ch"]) for x in win_frs})
                win_cands.append((st, n_ch, len(win_frs), win_frs))
            if not win_cands:
                continue
            # Prefer start window if it already covers >= 15 distinct channels, else sort by channel diversity
            if win_cands[0][0] == 0 and win_cands[0][1] >= 15:
                ordered_wins = [win_cands[0]] + sorted(win_cands[1:], key=lambda x: (x[1], x[2]), reverse=True)
            else:
                ordered_wins = sorted(win_cands, key=lambda x: (x[1], x[2]), reverse=True)

            for st, n_ch, _wlen, win_frs in ordered_wins:
                t_win = int(win_frs[0]["ts_ns"])
                c_win = (c0 + int(round((t_win - t0) / float(BT_SLOT_NS)))) & 0x3F
                tmp_dec = [
                    decode_pfbr_frame({**x, "pay_bytes": x["pay_bytes"][:8]}, uap_by_lap, clk_lock_by_lap={klap: (luap, c_win, t_win)})
                    for x in win_frs
                ]
                obs = [
                    (int(round((d["ts_ns"] - t_win) / float(BT_SLOT_NS))), int(d["rf_ch"]))
                    for d in tmp_dec
                    if d.get("hec_ok")
                ]
                if len(obs) < 10:
                    continue
                cands = [c_win, c_win ^ 0x20]
                clk27, hits, total, conf, margin = solve_clk27_vectorized(luap, klap, obs, cands, afh_en=False)
                method_s = "BASIC79"
                if not (conf >= 0.75 and margin >= 2):
                    passive_afh = 0
                    for _, ch in obs:
                        passive_afh |= 1 << ch
                    n_afh = bin(passive_afh).count("1")
                    if 20 <= n_afh < 79:
                        aclk27, ahits, atotal, aconf, amargin = solve_clk27_vectorized(
                            luap, klap, obs, cands, afh_en=True, afh_map=passive_afh
                        )
                        if aconf >= 0.75 and amargin >= 2:
                            clk27, hits, total, conf, margin = aclk27, ahits, atotal, aconf, amargin
                            method_s = f"AFH({n_afh}ch)"
                if conf >= 0.75 and margin >= 2:
                    anchors[klap] = {t_win: (luap, clk27)}
                    sources[klap, t_win] = "HOP"
                    win_t_s = (t_win - t_stream0) / 1e9
                    if verbose:
                        print(
                            f"[CLK27-Solve] LAP=0x{klap:06X} UAP=0x{luap:02X} -> "
                            f"CLK[27:1]=0x{clk27:07X} ({method_s}, {hits}/{total} hits, "
                            f"conf={100*conf:.1f}%, win_t=+{win_t_s:.1f}s)"
                        )
                    break

    by_lap: Dict[int, List[dict]] = {}
    for fr in br_frames:
        by_lap.setdefault(fr["lap"], []).append(fr)
    for klap, frames in by_lap.items():
        if klap not in (BT_GIAC_LAP, BT_LIAC_LAP):
            _assign_clock_segments(frames, klap, anchors.get(klap, {}), clk_lock.get(klap), uap_by_lap.get(klap))
        segment = 0
        for j, fr in enumerate(frames):
            anchor = fr.get("_clock_anchor")
            if (not j or anchor != frames[j-1].get("_clock_anchor")
                    or fr["ts_ns"] - frames[j-1]["ts_ns"] >= 1_000_000_000):
                segment += 1
            fr["clock_segment"] = f"{klap:06X}:{segment}"
            fr["clock_source"] = sources.get((klap, anchor[2]), "LOCAL") if anchor else "NONE"

    decoded_br = []
    n_fr = len(br_frames)
    for i, fr in enumerate(br_frames):
        if verbose and n_fr >= 4000 and i % 4000 == 0:
            print(f"[Decode] {i}/{n_fr} Classic frames", flush=True)
        packet = decode_pfbr_frame(
            fr, uap_by_lap,
            clk_lock_by_lap={fr["lap"]: fr["_clock_anchor"]} if "_clock_anchor" in fr else None,
            esco_len_by_lt=esco_len_by_lt,
        )
        packet.update(bin_offset=fr["bin_offset"], capture_truncated=fr.get("capture_truncated", False),
                      clock_segment=fr["clock_segment"], clock_source=fr["clock_source"])
        decoded_br.append(packet)
    if verbose and n_fr >= 4000:
        print(f"[Decode] {n_fr}/{n_fr} Classic frames", flush=True)
    return decoded_br, bytes(ble_buf)


# ==============================================================================
# Stage 5 Dual-Mode Vivado xsim Stimulus Generator (BLE + Classic BR FHS + EDR!)
# ==============================================================================
def _synth_gfsk(bits: np.ndarray, dev_hz: float, cfo_hz: float, amp: float) -> np.ndarray:
    sps = 2
    nrz = np.repeat(2.0 * bits.astype(np.float64) - 1.0, sps)
    t_g = np.arange(-4, 5, dtype=np.float64) / sps
    alpha = math.sqrt(math.log(2.0) / 2.0) / 0.5
    g = np.exp(-((np.pi * t_g / alpha) ** 2))
    g /= np.sum(g)
    shaped = np.convolve(nrz, g, mode="same")
    # phase step per sample = 2*pi * dev_hz / FS_CH * shaped
    phase = np.cumsum((2.0 * math.pi * dev_hz / FS_CH) * shaped)
    return amp * np.exp(1j * (phase + 2.0 * math.pi * cfo_hz * np.arange(len(phase)) / FS_CH))


def _synth_classic_br_packet(
    lap: int, uap: int, clk6_1: int, lt_addr: int, pkt_type: int,
    payload_enc_bits: np.ndarray, cfo_hz: float, amp: float,
    use_fec23: bool = False,
) -> np.ndarray:
    sw = lap_to_sync_word(lap)
    pre_bits = np.array([1, 0, 1, 0] if (sw & 1) else [0, 1, 0, 1], dtype=np.int32)
    sw_bits = np.array([(sw >> i) & 1 for i in range(64)], dtype=np.int32)
    trl_bits = np.array([0, 1, 0, 1] if ((sw >> 63) & 1) else [1, 0, 1, 0], dtype=np.int32)

    hdr10 = np.array(
        [(lt_addr >> i) & 1 for i in range(3)]
        + [(pkt_type >> i) & 1 for i in range(4)]
        + [1, 1, 0],  # FLOW=1, ARQN=1, SEQN=0
        dtype=np.int32,
    )
    hec8 = bt_hec_crc8(hdr10, uap)
    hdr18 = np.concatenate([hdr10, hec8])
    full_w = bt_whiten(np.concatenate([hdr18, payload_enc_bits]), clk6_1)
    hdr54 = fec13_encode(full_w[:18])
    pay_tx = fec23_encode(full_w[18:]) if use_fec23 else full_w[18:]
    all_bits = np.concatenate([pre_bits, sw_bits, trl_bits, hdr54, pay_tx])
    return _synth_gfsk(all_bits, dev_hz=160e3, cfo_hz=cfo_hz, amp=amp)


def _synth_classic_edr_packet(
    lap: int,
    uap: int,
    clk6_1: int,
    pkt_type: int,
    acl_payload: bytes,
    cfo_hz: float,
    amp: float,
    is_8dpsk: bool = False,
) -> np.ndarray:
    """
    Synthesize a real Bluetooth EDR ACL packet:
      - 2-DH1 (0x4) / 2-DH3 (0xA) / 2-DH5 (0xE): pi/4-DQPSK (2 Mbps)
      - 3-DH1 (0x8) / 3-DH3 (0xB) / 3-DH5 (0xF): 8DPSK (3 Mbps)
    """
    sw = lap_to_sync_word(lap)
    pre_bits = np.array([1, 0, 1, 0] if (sw & 1) else [0, 1, 0, 1], dtype=np.int32)
    sw_bits = np.array([(sw >> i) & 1 for i in range(64)], dtype=np.int32)
    trl_bits = np.array([0, 1, 0, 1] if ((sw >> 63) & 1) else [1, 0, 1, 0], dtype=np.int32)

    hdr10 = np.array(
        [1, 0, 0] + [(pkt_type >> i) & 1 for i in range(4)] + [1, 1, 0],
        dtype=np.int32,
    )
    hec8 = bt_hec_crc8(hdr10, uap)
    hdr18 = np.concatenate([hdr10, hec8])

    # EDR ACL 2-byte payload header + payload + CRC-16
    pay_hdr = struct.pack("<H", 0x0002 | (1 << 2) | (len(acl_payload) << 3))
    pdu_bits = bytes_to_bits_lsb(pay_hdr + acl_payload)
    crc16 = bt_crc16(pdu_bits, uap)
    edr_bits = np.concatenate([pdu_bits, crc16])
    bps = 3 if is_8dpsk else 2
    rem = len(edr_bits) % bps
    if rem:
        edr_bits = np.concatenate([edr_bits, np.zeros(bps - rem, dtype=np.int32)])

    full_w = bt_whiten(np.concatenate([hdr18, edr_bits]), clk6_1)
    hdr54 = fec13_encode(full_w[:18])
    edr_w = full_w[18:]

    # 1. BR GFSK part (AC + Trailer + 54-bit Header = 126 us -> 252 samples)
    br_iq = _synth_gfsk(np.concatenate([pre_bits, sw_bits, trl_bits, hdr54]), 160e3, cfo_hz, amp)
    # 2. 5 us Guard Time (10 samples @ 2 MSPS) + 11-symbol EDR Sync + DQPSK/8DPSK symbols
    guard_iq = np.full(10, br_iq[-1], dtype=np.complex128)
    const_map = DPSK8_MAP if is_8dpsk else PI4_DQPSK_MAP
    dphis = list(EDR_SYNC_DPHI)
    for k in range(0, len(edr_w), bps):
        sym_tuple = tuple(int(edr_w[k + j]) for j in range(bps))
        dphis.append(const_map[sym_tuple])
    # 2-symbol EDR trailer
    dphis.extend([0.0, 0.0])
    sym_phases = np.concatenate([[0.0], np.cumsum(dphis)])
    edr_phases_2sps = np.repeat(sym_phases, 2)
    t_edr = np.arange(len(edr_phases_2sps))
    edr_iq = amp * np.exp(1j * (edr_phases_2sps + 2.0 * math.pi * cfo_hz * t_edr / FS_CH))
    return np.concatenate([br_iq, guard_iq, edr_iq])


def _synth_classic_edr_2dh1(
    lap: int, uap: int, clk6_1: int, acl_payload: bytes, cfo_hz: float, amp: float
) -> np.ndarray:
    return _synth_classic_edr_packet(lap, uap, clk6_1, 0x4, acl_payload, cfo_hz, amp, is_8dpsk=False)


def generate_stage5_sim_stimulus(out_hex: Path, mode: str = "br", n_frames: int = 6200):
    """
    Generate 32-ch TDM Dual-Mode stimulus (`LO = 2417 MHz`) covering BLE + BR + FULL EDR 3-DH3 & 3-DH5:
      - pfb_ch = 17 (2402 MHz, BLE Adv Ch37): BLE ADV_IND 'STAGE5-DUAL'
      - pfb_ch = 22 (2407 MHz, Classic RF Ch 5): Classic BR GIAC FHS (BD_ADDR=11:22:33:AA:BB:CC)
      - pfb_ch =  5 (2422 MHz, Classic RF Ch 20): Classic EDR 2-DH1 (pi/4-DQPSK, 24 B)
      - pfb_ch =  8 (2425 MHz, Classic RF Ch 23): Classic EDR 3-DH3 (8DPSK 3 Mbps, 500 B -> ~3000 B phase!)
      - pfb_ch = 10 (2427 MHz, Classic RF Ch 25): Classic EDR 3-DH5 (8DPSK 3 Mbps, 1000 B -> ~5650 B phase!)
    """
    rng = np.random.default_rng(5050)
    iq = 70.0 * (rng.standard_normal((n_frames, 32)) + 1j * rng.standard_normal((n_frames, 32)))

    # 1. BLE Ch37 ADV_IND on pfb_ch = 17
    mac = bytes([0x55, 0x44, 0x33, 0x22, 0x11, 0xC5])
    ad = bytes([0x02, 0x01, 0x06, 12, 0x09]) + b"STAGE5-DUAL"
    pdu_ble = bytes([0x40, len(mac) + len(ad)]) + mac + ad
    crc_ble = ble_crc24(pdu_ble, BLE_CRC_INIT)
    w_ble = ble_dewhiten(bytes_to_bits_lsb(pdu_ble + crc_ble), 37)
    ble_bits = np.concatenate([
        bytes_to_bits_lsb(bytes([0xAA])),
        bytes_to_bits_lsb(BLE_ADV_AA.to_bytes(4, "little")),
        w_ble,
    ])
    sig_ble = _synth_gfsk(ble_bits, 250e3, +22e3, 9500.0)
    iq[80 : 80 + len(sig_ble), 17] += sig_ble

    # 2. Classic BR GIAC FHS packet on pfb_ch = 22 (RF Ch 5 = 2407 MHz)
    fhs_bits = np.zeros(144, dtype=np.int32)
    def put_u(lo: int, hi: int, val: int):
        for idx in range(lo, hi):
            fhs_bits[idx] = (val >> (idx - lo)) & 1
    put_u(0, 34, lap_to_sync_word(0xAABBCC) & ((1 << 34) - 1))
    put_u(34, 58, 0xAABBCC)   # LAP
    put_u(58, 59, 1)          # EIR = 1
    put_u(60, 62, 1)          # SR = 1
    put_u(62, 64, 2)          # SP = 2
    put_u(64, 72, 0x33)       # UAP
    put_u(72, 88, 0x1122)     # NAP -> BD_ADDR = 11:22:33:AA:BB:CC
    put_u(88, 112, 0x240404)  # CoD = Audio Wearable Headset!
    put_u(112, 115, 1)        # LT_ADDR = 1
    put_u(115, 141, 0x123456) # CLK[27:2]
    fhs_crc = bt_crc16(fhs_bits, uap=0x00)
    fhs_full = np.concatenate([fhs_bits, fhs_crc])
    sig_fhs = _synth_classic_br_packet(
        BT_GIAC_LAP, uap=0x00, clk6_1=0x15, lt_addr=0, pkt_type=0x2,
        payload_enc_bits=fhs_full, cfo_hz=-18e3, amp=10000.0, use_fec23=True,
    )
    iq[120 : 120 + len(sig_fhs), 22] += sig_fhs

    # 2b. UNCONFIGURED UNKNOWN DEVICE (LAP=0xDEADB1, UAP=0x5A) on pfb_ch = 14 (RF Ch 29 = 2431 MHz)
    #     NOT programmed into Slots 0..3 -> tests Hardware BCH(64,30) All-MAC Promiscuous Detector!
    dm1_body = b"ALLMAC_OK!"
    dm1_hdr = bytes([(len(dm1_body) << 3) | 0x06])  # LLID=2, FLOW=1, LEN=10
    dm1_pdu_bits = bytes_to_bits_lsb(dm1_hdr + dm1_body)
    dm1_crc = bt_crc16(dm1_pdu_bits, uap=0x5A)
    dm1_full = np.concatenate([dm1_pdu_bits, dm1_crc])
    sig_unk = _synth_classic_br_packet(
        0xDEADB1, uap=0x5A, clk6_1=0x0D, lt_addr=1, pkt_type=0x3,
        payload_enc_bits=dm1_full, cfo_hz=+9e3, amp=10000.0, use_fec23=True,
    )
    iq[150 : 150 + len(sig_unk), 14] += sig_unk

    # 3. Classic EDR 2-DH1 (pi/4-DQPSK, 2 Mbps) on pfb_ch = 5 (RF Ch 20)
    sig_2dh1 = _synth_classic_edr_packet(
        lap=0xAABBCC, uap=0x33, clk6_1=0x2A, pkt_type=0x4,
        acl_payload=b"ANTSDR_E310_EDR_2DH1_OK!", cfo_hz=+12e3, amp=10000.0, is_8dpsk=False,
    )
    iq[180 : 180 + len(sig_2dh1), 5] += sig_2dh1

    # 4. Classic EDR 3-DH3 (8DPSK, 3 Mbps, 500 B A2DP payload!) on pfb_ch = 8 (RF Ch 23)
    pay_3dh3 = b"3DH3_8DPSK_FULL_COHERENT_OK!" + bytes((i * 37 + 11) & 0xFF for i in range(500 - 28))
    sig_3dh3 = _synth_classic_edr_packet(
        lap=0xAABBCC, uap=0x33, clk6_1=0x2C, pkt_type=0xB,
        acl_payload=pay_3dh3, cfo_hz=+15e3, amp=10000.0, is_8dpsk=True,
    )
    iq[220 : 220 + len(sig_3dh3), 8] += sig_3dh3

    # 5. Classic EDR 3-DH5 (8DPSK, 3 Mbps, 1000 B max-slot payload!) on pfb_ch = 10 (RF Ch 25)
    #    Total length ~ 5650 samples -> fits inside 3800 frames? Need n_frames >= 6200!
    pay_3dh5 = b"3DH5_8DPSK_1000B_MAXSLOT_OK!" + bytes((i * 53 + 7) & 0xFF for i in range(1000 - 28))
    sig_3dh5 = _synth_classic_edr_packet(
        lap=0xAABBCC, uap=0x33, clk6_1=0x30, pkt_type=0xF,
        acl_payload=pay_3dh5, cfo_hz=-14e3, amp=10000.0, is_8dpsk=True,
    )
    if 260 + len(sig_3dh5) + 120 > n_frames:
        n_frames = 260 + len(sig_3dh5) + 120
        iq_big = 70.0 * (rng.standard_normal((n_frames, 32)) + 1j * rng.standard_normal((n_frames, 32)))
        iq_big[: iq.shape[0], :] = iq
        iq = iq_big
    iq[260 : 260 + len(sig_3dh5), 10] += sig_3dh5

    out_hex.parent.mkdir(parents=True, exist_ok=True)
    with open(out_hex, "w", encoding="ascii", newline="\n") as f:
        for fr in range(n_frames):
            for ch in range(32):
                vi = int(np.clip(round(iq[fr, ch].real), -32768, 32767))
                vq = int(np.clip(round(iq[fr, ch].imag), -32768, 32767))
                word = ((vi & 0xFFFF) << 16) | (vq & 0xFFFF)
                f.write(f"{word:08x}\n")
    print(
        f"[Stage5-SimGen] Generated Dual-Mode BLE+BR+EDR(2-DH1+3-DH3-500B+3-DH5-1000B) "
        f"stimulus ({n_frames} frames) -> {out_hex}"
    )


def load_sim_hex_as_bytes(hex_path: Path) -> bytes:
    out = bytearray()
    with open(hex_path, "r", encoding="ascii") as f:
        for line in f:
            s = line.strip()
            if len(s) == 16:
                out.extend(struct.pack("<Q", int(s, 16)))
    return bytes(out)


def _iq_to_pfbr_frame(
    iq: np.ndarray,
    lap: int,
    rf_ch: int,
    ts_ns: int,
    seq: int,
    edr_mode: bool,
    cfo_hz: float,
    promisc: bool = True,
) -> bytes:
    """Pack synthesized baseband IQ (@ 2 MSPS) into exact hardware `"PFBR"` frame."""
    # Pre(4) + SW(64) = 68 symbols = 136 samples; append 32 samples (16 us) of trailing tail
    # matching hardware `tdm_bredr_sync_framer.v` 32-sample silence detector before closing frame.
    sw_end = 136
    iq_pad = np.concatenate([iq, np.full(32, iq[-1], dtype=np.complex128)])
    # Quantize instantaneous frequency delta-phase for first 64 GFSK bits (4b trailer + 54b hdr + 6b pay)
    dphi2 = np.angle(iq_pad[2:] * np.conj(iq_pad[:-2]))
    cfo2 = 2.0 * 2.0 * math.pi * cfo_hz / FS_CH
    # _synth_gfsk holds NRZ over [2*k, 2*k+1]
    gfsk_bits_all = ((dphi2[sw_end - 1 :: 2] - cfo2) > 0).astype(np.int32)
    hdr_pay8 = bits_to_bytes_lsb(gfsk_bits_all[:64])

    if edr_mode:
        phi = np.angle(iq_pad[sw_end + 127 :])
        phi_i8 = np.clip(np.round(phi / math.pi * 128.0), -128, 127).astype(np.int8)
        pay_bytes = hdr_pay8 + phi_i8.tobytes()
    else:
        pay_bytes = bits_to_bytes_lsb(gfsk_bits_all[: (len(gfsk_bits_all) // 8) * 8])

    ver_flags = (5 << 12) | ((3 if edr_mode else 1) << 8) | ((1 if promisc else 0) << 7) | 3
    cfo_raw = int(round(cfo_hz * 65536.0 / FS_CH))
    hdr = struct.pack(
        "<IHBBQQHHHHII",
        PFBR_MAGIC, ver_flags, rf_ch, 0, ts_ns,
        0,  # placeholder handled below? No, header is exact 32B: <IHBB Q HHhH II
    ) if False else struct.pack(
        "<IHBBQHHhHII",
        PFBR_MAGIC, ver_flags, rf_ch, 0, ts_ns, 3500, 100, cfo_raw, len(pay_bytes), lap & 0xFFFFFF, seq
    )
    pad = (-len(pay_bytes)) % 8
    return hdr + pay_bytes + (b"\x00" * pad)


def _synth_classic_edr_esco_packet(
    lap: int,
    uap: int,
    clk6_1: int,
    lt_addr: int,
    pkt_type: int,
    esco_payload: bytes,
    cfo_hz: float,
    amp: float,
    is_8dpsk: bool = False,
    corrupt_crc: bool = False,
) -> np.ndarray:
    """Synthesize Bluetooth Classic EDR eSCO packet (2-EV3/3-EV3/2-EV5/3-EV5, NO 2B ACL hdr)."""
    sw = lap_to_sync_word(lap)
    pre_bits = np.array([1, 0, 1, 0] if (sw & 1) else [0, 1, 0, 1], dtype=np.int32)
    sw_bits = np.array([(sw >> i) & 1 for i in range(64)], dtype=np.int32)
    trl_bits = np.array([0, 1, 0, 1] if ((sw >> 63) & 1) else [1, 0, 1, 0], dtype=np.int32)

    hdr10 = np.array(
        [(lt_addr >> i) & 1 for i in range(3)] + [(pkt_type >> i) & 1 for i in range(4)] + [1, 1, 0],
        dtype=np.int32,
    )
    hec8 = bt_hec_crc8(hdr10, uap)
    hdr18 = np.concatenate([hdr10, hec8])

    pdu_bits = bytes_to_bits_lsb(esco_payload)
    crc16 = bt_crc16(pdu_bits, uap)
    if corrupt_crc:
        crc16 = crc16 ^ 1
    edr_bits = np.concatenate([pdu_bits, crc16])
    bps = 3 if is_8dpsk else 2
    rem = len(edr_bits) % bps
    if rem:
        edr_bits = np.concatenate([edr_bits, np.zeros(bps - rem, dtype=np.int32)])

    full_w = bt_whiten(np.concatenate([hdr18, edr_bits]), clk6_1)
    hdr54 = fec13_encode(full_w[:18])
    edr_w = full_w[18:]

    br_iq = _synth_gfsk(np.concatenate([pre_bits, sw_bits, trl_bits, hdr54]), 160e3, cfo_hz, amp)
    guard_iq = np.full(10, br_iq[-1], dtype=np.complex128)
    const_map = DPSK8_MAP if is_8dpsk else PI4_DQPSK_MAP
    dphis = list(EDR_SYNC_DPHI)
    for k in range(0, len(edr_w), bps):
        sym_tuple = tuple(int(edr_w[k + j]) for j in range(bps))
        dphis.append(const_map[sym_tuple])
    dphis.extend([0.0, 0.0])
    sym_phases = np.concatenate([[0.0], np.cumsum(dphis)])
    edr_phases_2sps = np.repeat(sym_phases, 2)
    t_edr = np.arange(len(edr_phases_2sps))
    edr_iq = amp * np.exp(1j * (edr_phases_2sps + 2.0 * math.pi * cfo_hz * t_edr / FS_CH))
    return np.concatenate([br_iq, guard_iq, edr_iq])


def run_stage5e_self_test() -> int:
    """Comprehensive Stage 5E regression: DM1-in-EDR, DM3, DH5, 2-EV3, 3-EV3, encrypted ACL/eSCO, 48b MAC & CLK27."""
    master_nap, master_uap, master_lap = parse_bd_addr("4C:82:0C:37:5F:CA")
    slave_addr = parse_bd_addr("30:4A:C4:60:60:05")
    base_clk27_1 = 0x123456
    base_clk6_1 = base_clk27_1 & 0x3F
    t0_ns = 500_000_000
    cfo_hz = +8500.0
    amp = 10000.0
    rng = np.random.default_rng(5051)

    frames = bytearray()

    def slot_ts(sd: int) -> int:
        return t0_ns + sd * 625_000

    # 1) Plaintext DM1 (LMP) captured inside EDR-8bPhase mode!
    dm1_body = b"LMP_TEST_OK!"
    dm1_pdu = bytes([(len(dm1_body) << 3) | 0x07]) + dm1_body  # LLID=3 (LMP), FLOW=1
    dm1_bits = bytes_to_bits_lsb(dm1_pdu)
    dm1_full = np.concatenate([dm1_bits, bt_crc16(dm1_bits, master_uap)])
    iq1 = _synth_classic_br_packet(master_lap, master_uap, (base_clk6_1 + 0) & 0x3F, 1, 0x3, dm1_full, cfo_hz, amp, use_fec23=True)
    frames.extend(_iq_to_pfbr_frame(iq1, master_lap, 5, slot_ts(0), 1, edr_mode=True, cfo_hz=cfo_hz))

    # 2) Plaintext DM3 (FEC 2/3, 2B hdr, 48 B)
    dm3_body = b"DM3_BR_MULTI_SLOT_OK_" + bytes(range(27))
    dm3_pdu = struct.pack("<H", 0x0002 | (1 << 2) | (len(dm3_body) << 3)) + dm3_body
    dm3_bits = bytes_to_bits_lsb(dm3_pdu)
    dm3_full = np.concatenate([dm3_bits, bt_crc16(dm3_bits, master_uap)])
    iq2 = _synth_classic_br_packet(master_lap, master_uap, (base_clk6_1 + 4) & 0x3F, 1, 0xA, dm3_full, cfo_hz, amp, use_fec23=True)
    frames.extend(_iq_to_pfbr_frame(iq2, master_lap, 9, slot_ts(4), 2, edr_mode=False, cfo_hz=cfo_hz))

    # 3) Plaintext DH5 (uncoded, 2B hdr, 250 B)
    dh5_body = b"DH5_339B_BR_MAX_" + bytes((i * 19 + 3) & 0xFF for i in range(250 - 16))
    dh5_pdu = struct.pack("<H", 0x0002 | (1 << 2) | (len(dh5_body) << 3)) + dh5_body
    dh5_bits = bytes_to_bits_lsb(dh5_pdu)
    dh5_full = np.concatenate([dh5_bits, bt_crc16(dh5_bits, master_uap)])
    iq3 = _synth_classic_br_packet(master_lap, master_uap, (base_clk6_1 + 10) & 0x3F, 1, 0xF, dh5_full, cfo_hz, amp)
    frames.extend(_iq_to_pfbr_frame(iq3, master_lap, 14, slot_ts(10), 3, edr_mode=False, cfo_hz=cfo_hz))

    # 4) Plaintext 2-EV3 (60 B mSBC audio frame on LT=5)
    msbc_60 = bytes([0x01, 0x08, 0xAD, 0x00]) + bytes((i * 11 + 5) & 0xFF for i in range(56))
    iq4 = _synth_classic_edr_esco_packet(
        master_lap, master_uap, (base_clk6_1 + 18) & 0x3F, 5, 0x6, msbc_60, cfo_hz, amp, is_8dpsk=False
    )
    frames.extend(_iq_to_pfbr_frame(iq4, master_lap, 18, slot_ts(18), 4, edr_mode=True, cfo_hz=cfo_hz))

    # 5) Plaintext 3-EV3 (90 B on LT=5)
    ev3_90 = b"3EV3_HFP_VOICE_90B_" + bytes((i * 7 + 1) & 0xFF for i in range(90 - 19))
    iq5 = _synth_classic_edr_esco_packet(
        master_lap, master_uap, (base_clk6_1 + 24) & 0x3F, 5, 0x7, ev3_90, cfo_hz, amp, is_8dpsk=True
    )
    frames.extend(_iq_to_pfbr_frame(iq5, master_lap, 21, slot_ts(24), 5, edr_mode=True, cfo_hz=cfo_hz))

    # 6) Encrypted 2-DH3 (120 B ciphertext body + random 2B CRC, valid plaintext LLID=2/LEN=120 2B header)
    enc_120 = rng.integers(0, 256, size=120, dtype=np.uint8).tobytes()
    sw = lap_to_sync_word(master_lap)
    pre_b = np.array([1, 0, 1, 0] if (sw & 1) else [0, 1, 0, 1], dtype=np.int32)
    sw_b = np.array([(sw >> i) & 1 for i in range(64)], dtype=np.int32)
    trl_b = np.array([0, 1, 0, 1] if ((sw >> 63) & 1) else [1, 0, 1, 0], dtype=np.int32)
    h10 = np.array([1, 0, 0] + [(0xA >> i) & 1 for i in range(4)] + [1, 1, 0], dtype=np.int32)
    h18 = np.concatenate([h10, bt_hec_crc8(h10, master_uap)])
    pdu_bits6 = bytes_to_bits_lsb(struct.pack("<H", 0x0002 | (1 << 2) | (120 << 3)) + enc_120)
    bad_crc6 = bt_crc16(pdu_bits6, master_uap) ^ 1
    edr_bits6 = np.concatenate([pdu_bits6, bad_crc6])
    fw6 = bt_whiten(np.concatenate([h18, edr_bits6]), (base_clk6_1 + 30) & 0x3F)
    br6 = _synth_gfsk(np.concatenate([pre_b, sw_b, trl_b, fec13_encode(fw6[:18])]), 160e3, cfo_hz, amp)
    gd6 = np.full(10, br6[-1], dtype=np.complex128)
    dp6 = list(EDR_SYNC_DPHI) + [PI4_DQPSK_MAP[(int(fw6[18 + k]), int(fw6[18 + k + 1]))] for k in range(0, len(edr_bits6), 2)] + [0.0, 0.0]
    ph6 = np.repeat(np.concatenate([[0.0], np.cumsum(dp6)]), 2)
    iq6 = np.concatenate([br6, gd6, amp * np.exp(1j * (ph6 + 2.0 * math.pi * cfo_hz * np.arange(len(ph6)) / FS_CH))])
    frames.extend(_iq_to_pfbr_frame(iq6, master_lap, 24, slot_ts(30), 6, edr_mode=True, cfo_hz=cfo_hz))

    # 7) Encrypted 2-EV3 (60 B ciphertext + bad CRC on LT=5)
    enc_ev60 = rng.integers(0, 256, size=60, dtype=np.uint8).tobytes()
    iq7 = _synth_classic_edr_esco_packet(
        master_lap, master_uap, (base_clk6_1 + 36) & 0x3F, 5, 0x6, enc_ev60, cfo_hz, amp, is_8dpsk=False, corrupt_crc=True
    )
    frames.extend(_iq_to_pfbr_frame(iq7, master_lap, 27, slot_ts(36), 7, edr_mode=True, cfo_hz=cfo_hz))

    br_pkts, _ = parse_dualmode_stream(
        bytes(frames),
        uap_by_lap={BT_GIAC_LAP: 0x00, BT_LIAC_LAP: 0x00, master_lap: master_uap},
        esco_len_by_lt={5: 60},
        clk27_by_lap={master_lap: (master_uap, base_clk27_1, t0_ns)},
    )
    assert len(br_pkts) == 7, f"Expected 7 frames, got {len(br_pkts)}"
    assert br_pkts[0]["crc_ok"] and br_pkts[0]["pkt_type"] == "DM1" and br_pkts[0]["payload_bytes"][1:] == dm1_body, br_pkts[0]
    assert br_pkts[1]["crc_ok"] and br_pkts[1]["pkt_type"] == "DM3" and br_pkts[1]["payload_bytes"][2:] == dm3_body, br_pkts[1]
    assert br_pkts[2]["crc_ok"] and br_pkts[2]["pkt_type"] == "DH5" and br_pkts[2]["payload_bytes"][2:] == dh5_body, br_pkts[2]
    assert br_pkts[3]["crc_ok"] and br_pkts[3]["pkt_type"] == "2-EV3" and br_pkts[3]["payload_bytes"] == msbc_60, br_pkts[3]
    assert br_pkts[4]["crc_ok"] and br_pkts[4]["pkt_type"] == "3-EV3" and br_pkts[4]["payload_bytes"] == ev3_90, br_pkts[4]
    assert (not br_pkts[5]["crc_ok"]) and br_pkts[5]["encrypted_payload_valid"] and br_pkts[5]["payload_bytes"][2 : 2 + 120] == enc_120, br_pkts[5]
    assert (not br_pkts[6]["crc_ok"]) and br_pkts[6]["encrypted_payload_valid"] and br_pkts[6]["payload_bytes"] == enc_ev60, br_pkts[6]
    assert br_pkts[0]["clk27_exact"] and br_pkts[0]["clock_28"] == ((base_clk27_1 << 1) & 0x0FFFFFFF)

    out_plain = SIM_DATA_DIR / "stage5e_selftest_plain_bredr.bttrp"
    out_enc = SIM_DATA_DIR / "stage5e_selftest_enc_bredr.bttrp"
    write_ellisys_bredr_bttrp(
        br_pkts, out_plain, keep_encrypted=False,
        master_nap_by_lap={master_lap: master_nap}, slave_addr=slave_addr,
    )
    write_ellisys_bredr_bttrp(
        br_pkts, out_enc, keep_encrypted=True,
        master_nap_by_lap={master_lap: master_nap}, slave_addr=slave_addr,
    )
    lines_plain = out_plain.read_text(encoding="ascii").splitlines()
    lines_enc = out_enc.read_text(encoding="ascii").splitlines()
    assert ellisys_declare_bdaddr(master_nap, master_uap, master_lap) in lines_plain, lines_plain[:6]
    assert ellisys_declare_bdaddr(*slave_addr) in lines_plain, lines_plain[:6]
    q = chr(34)
    fhs_lines = [
        (idx, l) for idx, l in enumerate(lines_enc)
        if ("rawdata=" + q) in l and len(l.split("rawdata=" + q)[1].split(q)[0].split()) == 23
        and (bytes.fromhex(l.split("rawdata=" + q)[1].split(q)[0])[0] >> 3 & 0xF) == 2
    ]
    assert len(fhs_lines) == 2, f"Expected 2 FHS lines, got {len(fhs_lines)}"
    fhs_raw0 = bytes.fromhex(fhs_lines[0][1].split("rawdata=" + q)[1].split(q)[0])
    fhs_raw1 = bytes.fromhex(fhs_lines[1][1].split("rawdata=" + q)[1].split(q)[0])
    fhs_dec0 = decode_fhs_payload(bytes_to_bits_lsb(fhs_raw0[3:21]))
    fhs_dec1 = decode_fhs_payload(bytes_to_bits_lsb(fhs_raw1[3:21]))
    assert (fhs_raw0[0] & 7) == 0 and fhs_dec0["bd_addr"] == "30:4A:C4:60:60:05", (fhs_raw0[:3].hex(), fhs_dec0)
    assert (fhs_raw1[0] & 7) == 1 and "clock=1048" in fhs_lines[1][1] and fhs_dec1["bd_addr"] == "4C:82:0C:37:5F:CA", (fhs_raw1[:3].hex(), fhs_dec1)
    rs_rf = [t for t in fhs_lines[1][1].split() if t.startswith("rfchannel=")][0]
    rs_ack_line = lines_enc[fhs_lines[1][0] + 1]
    assert (rs_rf in rs_ack_line) and ("clock=0" in rs_ack_line) and ("rawdata=" not in rs_ack_line), rs_ack_line

    so_pattern = "4F 69 00 00 CA 5F 37 0C 82 4C"
    so_lines = [l for l in lines_enc if so_pattern in l]
    assert len(so_lines) == 1, f"Expected 1 LMP_slot_offset line, got {len(so_lines)}"
    so_raw = bytes.fromhex(so_lines[0].split("rawdata=" + q)[1].split(q)[0])
    assert len(so_raw) == 15 and bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(so_raw[3:-2]), slave_addr[1])) == so_raw[-2:], so_raw.hex()
    assert sum(1 for l in lines_enc if "2F 27 0C 02 00 00" in l) == 1, "Missing LMP_switch_req!"
    assert sum(1 for l in lines_enc if "17 07 13" in l) == 1, "Missing LMP_accepted(19)!"
    real_plain = [l for l in lines_plain if f'clock={(base_clk27_1 << 1)}' in l]
    assert len(real_plain) == 1, "Exact CLK[27:0] not preserved!"
    real_p_enc6 = [l.split("rawdata=" + q)[1].split(q)[0].split() for l in lines_enc if f'clock={((base_clk27_1 + 30) << 1)}' in l][0]
    real_p_pln6 = [l.split("rawdata=" + q)[1].split(q)[0].split() for l in lines_plain if f'clock={((base_clk27_1 + 30) << 1)}' in l][0]
    assert len(real_p_enc6) >= 127 and len(real_p_pln6) == 3, (len(real_p_enc6), len(real_p_pln6))
    real_p_enc7 = [l.split("rawdata=" + q)[1].split(q)[0].split() for l in lines_enc if f'clock={((base_clk27_1 + 36) << 1)}' in l][0]
    real_p_pln7 = [l.split("rawdata=" + q)[1].split(q)[0].split() for l in lines_plain if f'clock={((base_clk27_1 + 36) << 1)}' in l][0]
    assert len(real_p_enc7) == 65 and len(real_p_pln7) == 3, (len(real_p_enc7), len(real_p_pln7))

    # Regression 1: E0-encrypted 2-DH5 whose ciphertext 2B header mimics valid rfu=0, llid=2, pay_len=12
    # must NOT be truncated to 19B; Regression 2: moderate sync (0.72 <= score < 0.85) must NOT drop.
    c6_dh5 = (base_clk6_1 + 40) & 0x3F
    fake_cipher_hdr = struct.pack("<H", 0x0002 | (12 << 3))
    enc_200 = fake_cipher_hdr + rng.integers(0, 256, size=202, dtype=np.uint8).tobytes()
    bits_dh5 = bytes_to_bits_lsb(enc_200)
    w_dh5 = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), bits_dh5]), c6_dh5)[18:]
    dp_dh5 = list(EDR_SYNC_DPHI) + [PI4_DQPSK_MAP[(int(w_dh5[k]), int(w_dh5[k + 1]))] for k in range(0, len(w_dh5), 2)] + [0.0, 0.0]
    ph_dh5 = np.repeat(np.concatenate([[0.0], np.cumsum(dp_dh5)]), 2)
    ph_dh5_i8 = np.clip(np.round(np.angle(np.exp(1j * ph_dh5)) / math.pi * 128.0), -128, 127).astype(np.int8).tobytes()
    edr_full = demod_edr_phase_stream(ph_dh5_i8, c6_dh5, master_uap, is_8dpsk=False, max_len=679)
    assert edr_full is not None and edr_full[4] is True and (len(edr_full[0]) + len(edr_full[1])) >= 204, edr_full
    # Inject phase noise on sync+payload so sync_score sits in [0.73, 0.84]
    rng_n = np.random.default_rng(123)
    ph_mod = ph_dh5 + rng_n.normal(0.0, 0.85, size=len(ph_dh5))
    ph_mod_i8 = np.clip(np.round(np.angle(np.exp(1j * ph_mod)) / math.pi * 128.0), -128, 127).astype(np.int8).tobytes()
    edr_mod = demod_edr_phase_stream(ph_mod_i8, c6_dh5, master_uap, is_8dpsk=False, max_len=679)
    assert edr_mod is not None and 0.72 <= edr_mod[3] < 0.85 and edr_mod[4] is True and (len(edr_mod[0]) + len(edr_mod[1])) >= 204, edr_mod

    # Regression 3: E0-encrypted DM1 with ciphertext llid=0, plen=29 (> 17) must retain full burst
    enc_dm1_bits = bytes_to_bits_lsb(bytes([(29 << 3) | 0x00]) + rng.integers(0, 256, size=14, dtype=np.uint8).tobytes())
    dm1_raw_w = fec23_encode(bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), enc_dm1_bits]), c6_dh5)[18:])
    dm1_rec = {
        "crc_ok": False, "encrypted_payload_valid": False, "pkt_type": "DM1",
        "rate_code": 0, "corr_pay_bits": 0, "payload_bytes": b"", "crc16_bytes": b"", "details": "",
    }
    assert _decode_br_payload_bits(dm1_rec, 0x3, 1, dm1_raw_w, c6_dh5, master_uap, {}, "DM1_ENC_TEST")
    assert dm1_rec["encrypted_payload_valid"] is True and len(dm1_rec["payload_bytes"]) >= 12, dm1_rec

    # Regression 4: Same-slot (lap, clock_28) adjacent-channel duplicate deduplication keeps strongest RSSI
    dup_strong = dict(br_pkts[0], rf_ch=17, rssi_dbm=-27)
    dup_weak = dict(br_pkts[0], ts_ns=br_pkts[0]["ts_ns"] + 5000, rf_ch=20, rssi_dbm=-43, crc_ok=False, encrypted_payload_valid=False, payload_bytes=b"")
    out_dup = SIM_DATA_DIR / "stage5e_selftest_dedup_bredr.bttrp"
    n_dedup = write_ellisys_bredr_bttrp(
        [dup_weak, dup_strong] + br_pkts[1:], out_dup,
        keep_encrypted=True, master_nap_by_lap={master_lap: master_nap}, slave_addr=slave_addr,
    )
    assert n_dedup == len(br_pkts), f"Expected {len(br_pkts)} deduped packets, got {n_dedup}"
    dup_lines = out_dup.read_text(encoding="ascii").splitlines()
    clk0_lines = [l for l in dup_lines if f"clock={(base_clk27_1 << 1)} " in l]
    assert len(clk0_lines) == 1 and "rfchannel=17" in clk0_lines[0], clk0_lines

    # Regression 5: Real-FPGA-clipped (s0 omitted, starting at s1 -> EDR_SYNC_TAIL9_DPHI) plaintext 2-DH1 CRC pass
    dh1_body = b"EDR_2DH1_SYNC9_EXACT!"
    dh1_pdu = struct.pack("<H", 0x0002 | (1 << 2) | (len(dh1_body) << 3)) + dh1_body
    dh1_bits = bytes_to_bits_lsb(dh1_pdu)
    dh1_full = np.concatenate([dh1_bits, bt_crc16(dh1_bits, master_uap)])
    dh1_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), dh1_full]), c6_dh5)[18:]
    dp_clip = list(EDR_SYNC_TAIL9_DPHI) + [PI4_DQPSK_MAP[(int(dh1_w[k]), int(dh1_w[k + 1]))] for k in range(0, len(dh1_w), 2)] + [0.0, 0.0]
    ph_clip = np.repeat(np.concatenate([[0.0], np.cumsum(dp_clip)]), 2)
    ph_clip_i8 = np.clip(np.round(np.angle(np.exp(1j * ph_clip)) / math.pi * 128.0), -128, 127).astype(np.int8).tobytes()
    clip_res = demod_edr_phase_stream(ph_clip_i8, c6_dh5, master_uap, is_8dpsk=False, max_len=54)
    assert clip_res is not None and clip_res[2] is True and clip_res[3] >= 0.99 and clip_res[0][2:] == dh1_body, clip_res

    # Verify _looks_like_gfsk_phase & guard against bogus GFSK DH3 misclassification on un-synced 8DPSK
    rng_g = np.random.default_rng(7)
    gfsk_ph = np.round(np.angle(np.exp(1j * np.cumsum(np.repeat(rng_g.choice([-1.0, 1.0], 80) * 0.5, 2)))) * 128.0 / math.pi).astype(np.int8).tobytes()
    dpsk_ph = np.round(np.angle(np.exp(1j * np.repeat(np.cumsum(rng_g.choice(np.arange(8) * (math.pi / 4.0), 80)), 2))) * 128.0 / math.pi).astype(np.int8).tobytes()
    assert _looks_like_gfsk_phase(gfsk_ph) is True, "_looks_like_gfsk_phase failed on synthetic GFSK!"
    assert _looks_like_gfsk_phase(dpsk_ph) is False, "_looks_like_gfsk_phase falsely matched synthetic 8DPSK!"
    c6_u = (base_clk6_1 + 42) & 0x3F
    h10_u = np.array([1, 0, 0] + [(0xB >> i) & 1 for i in range(4)] + [1, 1, 0], dtype=np.int32)
    h18_u = np.concatenate([h10_u, bt_hec_crc8(h10_u, master_uap)])
    fw_u = bt_whiten(h18_u, c6_u)
    hdr_u_bits = np.concatenate([trl_b, fec13_encode(fw_u), np.zeros(6, dtype=np.int32)])
    unsync_fr = {
        "ver_flags": 0x5302,
        "rf_ch": 12,
        "ts_ns": slot_ts(42),
        "rssi_raw": 15000,
        "noise_raw": 100,
        "cfo_raw": 0,
        "lap": master_lap,
        "seq": 8,
        "pay_bytes": bits_to_bytes_lsb(hdr_u_bits) + dpsk_ph,
    }
    unsync_dec = decode_pfbr_frame(unsync_fr, {master_lap: master_uap})
    assert unsync_dec["pkt_type"] == "3-DH3" and unsync_dec["rate_code"] == 2, unsync_dec

    # Regression 6: BR-Bits guard — pkt_type_id=0xF (DH5) with CRC fail must NOT set encrypted_payload_valid
    bogus_dh5_bits = bytes_to_bits_lsb(struct.pack("<H", (12 << 3) | 0x02) + rng.integers(0, 256, size=14, dtype=np.uint8).tobytes())
    bogus_dh5_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), bogus_dh5_bits]), c6_dh5)[18:]
    dh5_rec = {
        "crc_ok": False, "encrypted_payload_valid": False, "pkt_type": "DH5",
        "rate_code": 0, "corr_pay_bits": 0, "payload_bytes": b"", "crc16_bytes": b"", "details": "",
    }
    assert _decode_br_payload_bits(dh5_rec, 0xF, 1, bogus_dh5_w, c6_dh5, master_uap, {}, "DH5_GUARD_TEST")
    assert dh5_rec["crc_ok"] is False and dh5_rec["encrypted_payload_valid"] is False, dh5_rec

    # Regression 7: Embedded DMA segment boundary recovery (truncated PFBR must NOT swallow following frames)
    trunc_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5302, 60, 0xFF) + struct.pack(
        "<QHHhHII", slot_ts(0), 12000, 100, 0, 4000, master_lap, 100
    )
    trunc_chunk = trunc_hdr + b"\x00" * 64  # Only 64B written before 256KB DMA segment cut!
    ok1_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5202, 67, 0xFF) + struct.pack(
        "<QHHhHII", slot_ts(2), 12000, 100, 0, 8, master_lap, 101
    )
    ok2_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5202, 69, 0xFF) + struct.pack(
        "<QHHhHII", slot_ts(4), 12000, 100, 0, 8, master_lap, 102
    )
    seg_stream = trunc_chunk + ok1_hdr + b"\xAA" * 8 + ok2_hdr + b"\xBB" * 8
    rec_br, _ = parse_dualmode_stream(seg_stream, uap_by_lap={master_lap: master_uap})
    rec_seqs = [p["seq"] for p in rec_br]
    assert 101 in rec_seqs and 102 in rec_seqs, f"DMA boundary swallowed following frames: {rec_seqs}"

    # Regression 8: 600s +20 ppm crystal drift + 3-connection Multi-Reconnect Role-Switch Re-Bootstrap
    drift_ppm = 20.0
    t0_mid_ns = int(300_000_000_000 * (1.0 + drift_ppm * 1e-6))
    mid_slot = 480000
    c27_mid = (base_clk27_1 + mid_slot) & 0x07FFFFFF
    rng_mr = np.random.default_rng(77)

    def _mk_pfbr_pkt(seq_i: int, slot_i: int, lmp_op: Optional[int] = None, enc_dm1: bool = False) -> bytes:
        c28_i = (base_clk27_1 + slot_i) << 1
        c6_i = (c28_i >> 1) & 0x3F
        ts_i = int(round(slot_i * 625000.0 * (1.0 + drift_ppm * 1e-6)))
        if enc_dm1:
            h10 = np.array([1, 0, 0, 1, 1, 0, 0, 1, 1, 0], dtype=np.int32)  # DM1
            body = bytes(rng_mr.integers(0, 256, size=14, dtype=np.uint8))
            pdu = bytes([0x03 | (len(body) << 3)]) + body
            pbits = bytes_to_bits_lsb(pdu)
            # Corrupt CRC-16 to simulate E0 ciphertext
            bad_crc = bt_crc16(pbits, master_uap) ^ 1
            pay_b = np.concatenate([pbits, bad_crc])
        elif lmp_op is None:
            h10 = np.array([1, 0, 0, 1, 0, 0, 0, 1, 1, 0], dtype=np.int32)  # POLL
            pay_b = np.zeros(0, dtype=np.int32)
        else:
            h10 = np.array([1, 0, 0, 1, 1, 0, 0, 1, 1, 0], dtype=np.int32)  # DM1
            body = bytes([lmp_op << 1]) + bytes(rng_mr.integers(0, 256, size=16, dtype=np.uint8))
            pdu = bytes([0x03 | (len(body) << 3)]) + body
            pbits = bytes_to_bits_lsb(pdu)
            pay_b = np.concatenate([pbits, bt_crc16(pbits, master_uap)])
        h18 = np.concatenate([h10, bt_hec_crc8(h10, master_uap)])
        tot_w = bt_whiten(np.concatenate([h18, pay_b]), c6_i)
        if len(pay_b) > 0:
            full_b = np.concatenate([trl_b, fec13_encode(tot_w[:18]), fec23_encode(tot_w[18:])])
        else:
            full_b = np.concatenate([trl_b, fec13_encode(tot_w[:18]), np.zeros(6, dtype=np.int32)])
        pad_b = (8 - (len(full_b) % 8)) % 8
        if pad_b:
            full_b = np.concatenate([full_b, np.zeros(pad_b, dtype=np.int32)])
        all_b = bits_to_bytes_lsb(full_b)
        aligned_b = all_b + b"\x00" * ((8 - len(all_b) % 8) % 8)
        return (
            struct.pack("<IHBBQHHhHII", PFBR_MAGIC, 0x5200, (slot_i * 7) % 79, 0xFF, ts_i, 12000, 100, 0, len(all_b), master_lap, seq_i)
            + aligned_b
        )

    mr_chunks = []
    seq_mr = 1
    for conn_idx, base_s in enumerate((0, 320000, 640000)):  # t=0s, t=200s, t=400s
        mr_chunks.append(_mk_pfbr_pkt(seq_mr, base_s, lmp_op=11)); seq_mr += 1
        mr_chunks.append(_mk_pfbr_pkt(seq_mr, base_s + 2, lmp_op=12)); seq_mr += 1
        if conn_idx != 1:
            mr_chunks.append(_mk_pfbr_pkt(seq_mr, base_s + 4, lmp_op=17)); seq_mr += 1
        mr_chunks.append(_mk_pfbr_pkt(seq_mr, base_s + 100, enc_dm1=True)); seq_mr += 1
        for k_s in range(1000, 315000, 8000):  # span up to 196.9s -> >=3.1s silence gap before next conn
            mr_chunks.append(_mk_pfbr_pkt(seq_mr, base_s + k_s, lmp_op=None)); seq_mr += 1
        if conn_idx == 1:
            mr_chunks.append(_mk_pfbr_pkt(seq_mr, mid_slot, lmp_op=None)); seq_mr += 1

    mr_dec, _ = parse_dualmode_stream(
        b"".join(mr_chunks),
        uap_by_lap={master_lap: master_uap},
        clk27_by_lap={master_lap: (master_uap, c27_mid, t0_mid_ns)},
    )
    assert len(mr_dec) == seq_mr - 1, f"Expected {seq_mr - 1} decoded packets, got {len(mr_dec)}"
    assert all(p["hec_ok"] for p in mr_dec), "Crystal drift caused HEC mismatch across 600s capture!"
    out_mr = SIM_DATA_DIR / "stage5e_selftest_multireconn_bredr.bttrp"
    n_mr = write_ellisys_bredr_bttrp(
        mr_dec, out_mr, keep_encrypted=True, master_nap_by_lap={master_lap: master_nap}, slave_addr=slave_addr,
    )
    assert n_mr == len(mr_dec), f"Expected all {len(mr_dec)} real packets in .bttrp, got {n_mr}"
    mr_lines = out_mr.read_text(encoding="ascii").splitlines()
    boot_fhs_lines = [l for l in mr_lines if "rfchannel=37 clock=66" in l]
    assert len(boot_fhs_lines) == 3, f"Expected 3 Role-Switch Bootstraps, got {len(boot_fhs_lines)}"
    # Verify Conn #1 & #3 preserve ciphertext while Conn #2 (missing op=17) emits 3B hdr3 only!
    enc_clks = [((base_clk27_1 + bs + 100) << 1) & 0x0FFFFFFF for bs in (0, 320000, 640000)]
    for ci, eclk in enumerate(enc_clks):
        hits_c = [l for l in mr_lines if f"clock={eclk} " in l]
        assert len(hits_c) == 1, f"Missing encrypted DM1 test packet for conn {ci}: {hits_c}"
        rd_bytes = len(hits_c[0].split('rawdata="')[1].split('"')[0].split())
        if ci in (0, 2):
            assert rd_bytes > 3, f"Expected ciphertext preserved for conn {ci}, got {rd_bytes}B"
        else:
            assert rd_bytes == 3, f"Expected ciphertext stripped to 3B hdr3 for un-decryptable conn 1, got {rd_bytes}B"
    mr_times = [int(l.split("time=")[1].split()[0]) for l in mr_lines if l.startswith("Item ")]
    assert mr_times == sorted(mr_times), "Multi-reconnect .bttrp timestamps are not monotonic!"

    print(
        "[Stage5E-SelfTest] PASS! Verified DM1-in-EDR, DM3, DH5, 2-EV3(60B), 3-EV3(90B), "
        "Encrypted 2-DH3(127B)/2-EV3(65B) passthrough, GFSK/EDR guard, 48-bit BD_ADDRs, exact 28-bit CLK[27:0], "
        "and 600s crystal-drift Multi-Reconnect Role-Switch Bootstrap!"
    )

    # Regression 9: Stage 9 68us ID Burst (phy=4, pay_len=0) + Smart Hybrid Bootstrap + Raw-OTA Zero-Synthetic Export
    id_hdr = struct.pack(
        "<IHBB", PFBR_MAGIC, 0x5402, 43, 0xFF
    ) + struct.pack("<QHHhHII", 1_000_000_000, 12000, 80, 0, 0, 0x848C7E, 100)
    id_pkts_s9, _ = parse_dualmode_stream(id_hdr, uap_by_lap={0x848C7E: 0xF6})
    assert len(id_pkts_s9) == 1 and id_pkts_s9[0]["is_id_pkt"] and id_pkts_s9[0]["pkt_type"] == "ID", (
        f"Stage 9 ID packet parse failed: {id_pkts_s9}"
    )
    # Build real CRC-valid FHS frame covering connection start (0 ms) -> smart_bootstrap skips synthetic Role-Switch!
    s9_clk0 = 0x0400000
    fhs_raw23 = build_fhs_rawdata(
        0x848C7E, 0xF6, 0xDB, 1, (s9_clk0 >> 2) & 0x03FFFFFF, master_nap=0xE00A
    )
    real_fhs_pkt = {
        "seq": 101,
        "slot": 3,
        "promisc": False,
        "rf_ch": 12,
        "freq_mhz": 2414,
        "ts_ns": 1_005_000_000,
        "lap": 0xADE9FC,
        "uap": 0xDB,
        "ac_err": 0,
        "rssi_dbm": -25,
        "noise_dbm": -80,
        "cfo_khz": 0.0,
        "hec_ok": True,
        "crc_ok": True,
        "is_id_pkt": False,
        "encrypted_payload_valid": False,
        "apple_hdr": False,
        "clk27_exact": True,
        "clk6_1": (s9_clk0 >> 1) & 0x3F,
        "clock_28": s9_clk0,
        "pkt_type": "FHS",
        "pkt_type_id": 0x2,
        "hdr18": struct.unpack("<I", fhs_raw23[:3] + b"\x00")[0] & 0x3FFFF,
        "corr_hdr_bits": 0,
        "corr_pay_bits": 0,
        "rate_code": 0,
        "payload_bytes": fhs_raw23[3:21],
        "crc16_bytes": fhs_raw23[21:23],
        "details": "Real FHS",
    }
    p_poll_real = {
        "seq": 102,
        "slot": 2,
        "promisc": False,
        "rf_ch": 20,
        "freq_mhz": 2422,
        "ts_ns": 1_010_000_000,
        "lap": 0x848C7E,
        "uap": 0xF6,
        "ac_err": 0,
        "rssi_dbm": -22,
        "noise_dbm": -80,
        "cfo_khz": 0.0,
        "hec_ok": True,
        "crc_ok": True,
        "is_id_pkt": False,
        "encrypted_payload_valid": False,
        "apple_hdr": False,
        "clk27_exact": True,
        "clk6_1": ((s9_clk0 >> 1) + 4) & 0x3F,
        "clock_28": (s9_clk0 + 8) & 0x0FFFFFFF,
        "pkt_type": "POLL",
        "pkt_type_id": 0x1,
        "hdr18": struct.unpack("<I", build_br_hdr3(1, 1, 1, 0, 0, 0xF6) + b"\x00")[0] & 0x3FFFF,
        "corr_hdr_bits": 0,
        "corr_pay_bits": 0,
        "rate_code": 0,
        "payload_bytes": b"",
        "crc16_bytes": b"",
        "details": "POLL",
    }
    hyb_out = SIM_DATA_DIR / "_test_stage9_hybrid_bredr.bttrp"
    raw_ota_out = SIM_DATA_DIR / "_test_stage9_raw_ota_bredr.bttrp"
    test_s9_pkts = [id_pkts_s9[0], real_fhs_pkt, p_poll_real]
    write_ellisys_bredr_bttrp(
        test_s9_pkts,
        hyb_out,
        bootstrap_piconet=True,
        smart_bootstrap=True,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
    )
    write_ellisys_bredr_bttrp(
        test_s9_pkts,
        raw_ota_out,
        bootstrap_piconet=False,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
    )
    hyb_lines = hyb_out.read_text(encoding="ascii").splitlines()
    raw_lines = raw_ota_out.read_text(encoding="ascii").splitlines()
    hyb_items = [l for l in hyb_lines if l.startswith("Item ")]
    raw_items = [l for l in raw_lines if l.startswith("Item ")]
    assert len(raw_items) == 3, f"Expected 3 real OTA items in raw_ota bttrp, got {len(raw_items)}"
    assert "rawdata=" not in raw_items[0] and "rfchannel=43" in raw_items[0], f"Bad ID item: {raw_items[0]}"
    assert ellisys_declare_bdaddr(0xE00A, 0xF6, 0x848C7E) in hyb_lines, f"Missing Role-Switch Declare bdaddr in hyb: {hyb_lines[:5]}"
    assert len(hyb_items) == 18 and any("rfchannel=37 clock=66" in x for x in hyb_items), (
        f"Expected 15-frame t=0 Role-Switch MAC-completion + 3 real items in hyb, got {len(hyb_items)}"
    )

    # Verify off-clock Paging FHS recovery even when Peer LAP is clock-locked (e.g. TWS LT=7 active on 0xADE9FC)
    fhs_real_pager_pay = build_fhs_rawdata(0x848C7E, 0xF6, 0xDB, 0, 0x1A434B2, master_nap=0xE00A)
    w_fhs_all = bt_whiten(
        np.concatenate([
            bytes_to_bits_lsb(fhs_real_pager_pay[:3])[:18],
            bytes_to_bits_lsb(fhs_real_pager_pay[3:23]),
        ]),
        0x2E,
    )
    tx_fhs_bits = np.concatenate([
        np.array([0, 1, 0, 1], dtype=np.int32),
        fec13_encode(w_fhs_all[:18]),
        fec23_encode(w_fhs_all[18:]),
        np.zeros(6, dtype=np.int32),
    ])
    fhs_off_raw2 = bits_to_bytes_lsb(tx_fhs_bits)
    fhs_off_fr = {
        "ver_flags": 0x5203, "rf_ch": 62, "ts_ns": 1_005_000_000, "rssi_raw": 12000,
        "noise_raw": 80, "cfo_raw": 0, "lap": 0xADE9FC, "seq": 103, "pay_bytes": fhs_off_raw2,
    }
    dec_off = decode_pfbr_frame(
        fhs_off_fr, {0xADE9FC: 0xDB}, clk_lock_by_lap={0xADE9FC: (0xDB, 0x05, 1_005_000_000)}
    )
    assert dec_off["crc_ok"] and dec_off["pkt_type_id"] == 0x2, f"Off-clock Paging FHS recovery failed: {dec_off}"

    # 1) Verify off-clock FHS promotion even when locked-clock seed triggers an 8-bit HEC collision (seed=0x11 -> DM1 crc_ok=False)
    dec_collide = decode_pfbr_frame(
        fhs_off_fr, {0xADE9FC: 0xDB}, clk_lock_by_lap={0xADE9FC: (0xDB, 0x11, 1_005_000_000)}
    )
    assert dec_collide["crc_ok"] and dec_collide["pkt_type_id"] == 0x2, (
        f"Off-clock FHS lost to HEC collision at locked clock seed: {dec_collide}"
    )

    # 2) Verify raw_ota Declare bdaddr matches actual paged accesscode LAP and omits synthetic LMP injections
    lmp_acc_pdu = bytes([0x03 | (1 << 2) | (2 << 3), (3 << 1) | 0, 15])  # LMP_accepted(15)
    lmp_acc_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(lmp_acc_pdu), 0xF6))
    p_lmp_acc = dict(p_poll_real)
    p_lmp_acc["seq"] = 103
    p_lmp_acc["ts_ns"] = 1_020_000_000
    p_lmp_acc["clock_28"] = (s9_clk0 + 40) & 0x0FFFFFFF
    p_lmp_acc["pkt_type"] = "DM1"
    p_lmp_acc["pkt_type_id"] = 0x3
    p_lmp_acc["hdr18"] = struct.unpack("<I", build_br_hdr3(1, 3, 1, 1, 1, 0xF6) + b"\x00")[0] & 0x3FFFF
    p_lmp_acc["payload_bytes"] = lmp_acc_pdu
    p_lmp_acc["crc16_bytes"] = lmp_acc_crc
    raw_ota_nosynth = SIM_DATA_DIR / "_test_stage9_raw_ota_nosynth.bttrp"
    n_nosynth = write_ellisys_bredr_bttrp(
        [id_pkts_s9[0], real_fhs_pkt, p_poll_real, p_lmp_acc],
        raw_ota_nosynth,
        bootstrap_piconet=False,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
        infer_missing_lmp_enc_reqs=False,
    )
    ns_lines = raw_ota_nosynth.read_text(encoding="ascii").splitlines()
    assert n_nosynth == 4 and len([l for l in ns_lines if l.startswith("Item ")]) == 4, (
        f"Expected exactly 4 real OTA items (no synthetic LMP), got {len(ns_lines)}"
    )
    assert ellisys_declare_bdaddr(0x648F, 0xDB, 0xADE9FC) in ns_lines, f"Wrong raw_ota Declare bdaddr: {ns_lines[:5]}"

    # 3) Verify Re-Bootstrap succeeds even with Peer Paging IDs 1ms before reconnect & no foreign frames interleave inside RS
    lmp_enc_pdu = bytes([0x03 | (1 << 2) | (2 << 3), (15 << 1) | 0, 1])  # LMP_encryption_mode_req(1)
    lmp_enc_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(lmp_enc_pdu), 0xF6))
    p_pre = dict(p_poll_real)
    p_pre["ts_ns"] = 1_000_000_000
    p_pre["clock_28"] = s9_clk0
    p_reconn_poll = dict(p_poll_real)
    p_reconn_poll["seq"] = 104
    p_reconn_poll["ts_ns"] = 2_500_000_000  # 1.5s gap
    p_reconn_poll["clock_28"] = (s9_clk0 + 4800) & 0x0FFFFFFF
    p_reconn_lmp = dict(p_lmp_acc)
    p_reconn_lmp["seq"] = 105
    p_reconn_lmp["ts_ns"] = 2_505_000_000
    p_reconn_lmp["clock_28"] = (s9_clk0 + 4816) & 0x0FFFFFFF
    p_reconn_lmp["payload_bytes"] = lmp_enc_pdu
    p_reconn_lmp["crc16_bytes"] = lmp_enc_crc
    p_reconn_id = dict(id_pkts_s9[0])
    p_reconn_id["lap"] = 0xADE9FC
    p_reconn_id["uap"] = 0xDB
    p_reconn_id["ts_ns"] = 2_495_000_000  # inside RS window (-5ms before p_reconn_poll)!
    reconn_out = SIM_DATA_DIR / "_test_stage9_reconn_id_guard.bttrp"
    write_ellisys_bredr_bttrp(
        [p_pre, p_reconn_id, p_reconn_poll, p_reconn_lmp],
        reconn_out,
        bootstrap_piconet=True,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
    )
    rc_lines = reconn_out.read_text(encoding="ascii").splitlines()
    rc_fhs = [idx_l for idx_l, l in enumerate(rc_lines) if "rfchannel=37 clock=66" in l]
    assert len(rc_fhs) == 2, f"Expected 2 Role-Switch Bootstraps despite Peer Page ID, got {len(rc_fhs)}"
    rs_blk = rc_lines[rc_fhs[1] - 1 : rc_fhs[1] + 14]
    assert len(rs_blk) == 15 and all("rawdata=" in x or "clock=0" in x for x in rs_blk), "Bad RS block"
    assert sum(1 for x in rs_blk if 'accesscode="FC E9 AD"' in x and "clock=0" in x and "rawdata=" not in x) == 1, (
        f"Foreign Page ID interleaved inside 15-frame Re-Bootstrap window: {rs_blk}"
    )

    # 4) Verify parse_dualmode_stream() automatically harvests exact CLK[27:1] from real FHS (even with solve_clk27=False)
    poll_hdr3 = build_br_hdr3(1, 1, 1, 0, 0, 0xF6)
    poll_w = bt_whiten(bytes_to_bits_lsb(poll_hdr3)[:18], ((0x1A434B2 << 1) + 4) & 0x3F)
    poll_tx = np.concatenate([np.array([1, 0, 1, 0], dtype=np.int32), fec13_encode(poll_w), np.zeros(6, dtype=np.int32)])
    poll_pay = bits_to_bytes_lsb(poll_tx)
    fhs_pad = fhs_off_raw2 + b"\x00" * ((8 - len(fhs_off_raw2) % 8) % 8)
    poll_pad = poll_pay + b"\x00" * ((8 - len(poll_pay) % 8) % 8)
    anc_stream = (
        struct.pack("<IHBBQHHhHII", PFBR_MAGIC, 0x5203, 31, 0xFF, 2_000_000_000, 12000, 80, 0, len(fhs_off_raw2), 0xADE9FC, 200)
        + fhs_pad
        + struct.pack("<IHBBQHHhHII", PFBR_MAGIC, 0x5202, 0, 0xFF, 2_002_500_000, 12000, 80, 0, len(poll_pay), 0x848C7E, 201)
        + poll_pad
    )
    anc_dec, _ = parse_dualmode_stream(anc_stream, uap_by_lap={0xADE9FC: 0xDB, 0x848C7E: 0xF6}, solve_clk27=False)
    assert len(anc_dec) == 2 and anc_dec[0]["pkt_type"] == "FHS" and anc_dec[1]["pkt_type"] == "POLL", f"Bad FHS-Anchor decode: {anc_dec}"
    assert anc_dec[1]["clock_28"] == ((0x1A434B2 << 2) + 8) & 0x0FFFFFFF and anc_dec[1]["clk27_exact"], (
        f"Expected FHS-anchored POLL clock={(0x1A434B2 << 2) + 8}, got {anc_dec[1]}"
    )

    # 5) Verify ota_mac_complete=True adds minimal 13-frame Role-Switch before real POLL without synthetic LMP or t=0 bootstrap
    ota_mc_out = SIM_DATA_DIR / "_test_stage9_ota_mac_complete.bttrp"
    n_mc = write_ellisys_bredr_bttrp(
        [id_pkts_s9[0], real_fhs_pkt, p_poll_real, p_lmp_acc],
        ota_mc_out,
        bootstrap_piconet=False,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
        infer_missing_lmp_enc_reqs=False,
        ota_mac_complete=True,
    )
    mc_lines = ota_mc_out.read_text(encoding="ascii").splitlines()
    mc_items = [l for l in mc_lines if l.startswith("Item ")]
    assert n_mc == 4, f"Expected input count=4, got {n_mc}"
    assert ellisys_declare_bdaddr(0xE00A, 0xF6, 0x848C7E) in mc_lines, f"Missing Central Declare bdaddr: {mc_lines[:5]}"
    assert len(mc_items) == 15, f"Expected 13-frame RS + POLL + LMP_accepted (15 items), got {len(mc_items)}"
    assert f"clock={(s9_clk0 + 8) & 0x0FFFFFFF} " in mc_items[13] and f"clock={(s9_clk0 + 40) & 0x0FFFFFFF} " in mc_items[14], (
        f"POLL/LMP clocks altered in ota_mac_complete: {mc_items[13:]}"
    )

    # A page train on the peripheral LAP blocks the preamble of the next central
    # packet. The completion has to move to the empty gap at the start of that train.
    early_poll = dict(p_poll_real)
    early_poll["ts_ns"] = 100_000_000
    early_poll["clock_28"] = s9_clk0
    page_ids = []
    for k, ts_id in enumerate((1_300_000_000, 1_306_000_000, 1_310_000_000, 1_313_000_000)):
        page_ids.append({
            **p_poll_real,
            "ts_ns": ts_id,
            "lap": 0xADE9FC,
            "uap": 0xDB,
            "is_id_pkt": True,
            "hec_ok": False,
            "crc_ok": False,
            "pkt_type": "ID",
            "pkt_type_id": 0,
            "clock_28": 0,
            "hdr18": 0,
            "payload_bytes": b"",
            "crc16_bytes": b"",
            "rf_ch": 5 + k,
        })
    late_poll = dict(p_poll_real)
    late_poll["ts_ns"] = 1_315_000_000
    late_poll["clock_28"] = (s9_clk0 + 4000) & 0x0FFFFFFC
    page_fhs_raw = build_fhs_rawdata(
        0x848C7E, 0xF6, 0xDB, 1, (s9_clk0 >> 2) & 0x03FFFFFF, master_nap=0xE00A
    )
    page_fhs = {
        **real_fhs_pkt,
        "ts_ns": 1_314_000_000,
        "lap": 0xADE9FC,
        "uap": 0xDB,
        "hdr18": struct.unpack("<I", page_fhs_raw[:3] + b"\x00")[0] & 0x3FFFF,
        "payload_bytes": page_fhs_raw[3:21],
        "crc16_bytes": page_fhs_raw[21:23],
    }
    page_out = SIM_DATA_DIR / "_test_stage9_page_mac_complete.bttrp"
    write_ellisys_bredr_bttrp(
        [early_poll, *page_ids, page_fhs, late_poll],
        page_out,
        bootstrap_piconet=False,
        master_nap_by_lap={0x848C7E: 0xE00A, 0xADE9FC: 0x648F},
        slave_addr=(0x648F, 0xDB, 0xADE9FC),
        infer_missing_lmp_enc_reqs=False,
        ota_mac_complete=True,
        raw_ota=True,
    )
    page_items = [l for l in page_out.read_text(encoding="ascii").splitlines() if l.startswith("Item ")]
    bound = []
    for ln in page_items:
        t_item = int(ln.split("time=")[1].split()[0])
        if 'accesscode="7E 8C 84"' not in ln or 'rawdata="' not in ln:
            continue
        raw = bytes.fromhex(ln.split('rawdata="')[1].split('"')[0])
        if len(raw) < 21 or ((raw[0] >> 3) & 0xF) != 2:
            continue
        info = decode_fhs_payload(bytes_to_bits_lsb(raw[3:21]))
        if (info["nap"], info["uap"], info["lap"] & 0xFFFFFF) == (0x648F, 0xDB, 0xADE9FC):
            bound.append(t_item)
    poll_times = [
        int(ln.split("time=")[1].split()[0])
        for ln in page_items
        if 'accesscode="7E 8C 84"' in ln and 'rawdata="89' in ln
    ]
    assert poll_times, "Central POLL missing from page MAC-complete export"
    late_poll_t = max(poll_times)
    assert any(late_poll_t - 12_000_000 <= t_b < late_poll_t for t_b in bound), (
        f"Peripheral FHS not placed right before late POLL: bound={bound} late_poll_t={late_poll_t}"
    )
    bare_fhs_after_bound = [
        ln for ln in page_items
        if 'accesscode="FC E9 AD"' in ln and 'rawdata="10 ' in ln
    ]
    assert not bare_fhs_after_bound, (
        f"Bare NAP-less real FHS should be superseded by Role-Switch: {bare_fhs_after_bound}"
    )

    # 6) O(1) GF(2) Single-Bit CRC-16 Syndrome Error Correction (FHS + LMP) & Anti-False-Positive Guard
    fhs_160 = np.concatenate([
        bytes_to_bits_lsb(fhs_real_pager_pay[3:21]),
        bytes_to_bits_lsb(fhs_real_pager_pay[21:23]),
    ])
    bad_fhs = fhs_160.copy()
    bad_fhs[55] ^= 1
    assert not np.array_equal(bt_crc16(bad_fhs[:144], 0xDB), bad_fhs[144:160])
    fix_fhs = bt_crc16_correct_1bit(bad_fhs[:144], bad_fhs[144:160], 0xDB)
    assert fix_fhs is not None and np.array_equal(fix_fhs[0], fhs_160[:144]) and fix_fhs[2] == 55, (
        f"Failed 1-bit FHS PDU syndrome fix: {fix_fhs}"
    )
    bad_fhs_crc = fhs_160.copy()
    bad_fhs_crc[151] ^= 1
    fix_fhs_c = bt_crc16_correct_1bit(bad_fhs_crc[:144], bad_fhs_crc[144:160], 0xDB)
    assert fix_fhs_c is not None and np.array_equal(fix_fhs_c[1], fhs_160[144:160]) and fix_fhs_c[2] == 151, (
        f"Failed 1-bit FHS CRC syndrome fix: {fix_fhs_c}"
    )
    # 1-bit flipped LMP_au_rand DM1 recovered end-to-end inside decode_pfbr_frame; random non-LMP DM1 rejected
    au_pdu = bytes([0x03 | (1 << 2) | (17 << 3), (11 << 1) | 0]) + bytes(range(16))
    au_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(au_pdu), 0xF6))
    au_152 = np.concatenate([bytes_to_bits_lsb(au_pdu), bytes_to_bits_lsb(au_crc)])
    au_w_bad = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), au_152]), 0x0A)[18:]
    au_w_bad_mut = au_w_bad.copy()
    au_w_bad_mut[37] ^= 1
    au_hdr_w = bt_whiten(bytes_to_bits_lsb(build_br_hdr3(1, 0x3, 1, 1, 0, 0xF6))[:18], 0x0A)
    au_tx = np.concatenate([np.array([1, 0, 1, 0], dtype=np.int32), fec13_encode(au_hdr_w), fec23_encode(au_w_bad_mut), np.zeros(8, dtype=np.int32)])
    dec_au_fix = decode_pfbr_frame(
        {"ver_flags": 0x5202, "rf_ch": 12, "ts_ns": 1_000_000_000, "rssi_raw": 12000, "noise_raw": 80, "cfo_raw": 0, "lap": 0x848C7E, "seq": 300, "pay_bytes": bits_to_bytes_lsb(au_tx)},
        {0x848C7E: 0xF6},
        clk_lock_by_lap={0x848C7E: (0xF6, 0x0A, 1_000_000_000)},
    )
    assert dec_au_fix["crc_ok"] and dec_au_fix["payload_bytes"] == au_pdu, f"LMP 1-bit CRC fix failed: {dec_au_fix}"
    # False-positive guard: flip 2 bits on random ciphertext -> must NOT claim crc_ok
    rnd_dm1_bits = np.array([(i * 37 + 11) & 1 for i in range(18 * 8 + 16)], dtype=np.int32)
    rnd_dm1_bits[:8] = bytes_to_bits_lsb(bytes([0x03 | (1 << 2) | (17 << 3)]))
    rnd_hdr_w = bt_whiten(bytes_to_bits_lsb(build_br_hdr3(1, 0x3, 1, 1, 0, 0xF6))[:18], 0x0A)
    rnd_tx = np.concatenate([np.array([1, 0, 1, 0], dtype=np.int32), fec13_encode(rnd_hdr_w), fec23_encode(rnd_dm1_bits), np.zeros(8, dtype=np.int32)])
    dec_rnd = decode_pfbr_frame(
        {"ver_flags": 0x5202, "rf_ch": 12, "ts_ns": 1_000_000_000, "rssi_raw": 12000, "noise_raw": 80, "cfo_raw": 0, "lap": 0x848C7E, "seq": 301, "pay_bytes": bits_to_bytes_lsb(rnd_tx)},
        {0x848C7E: 0xF6},
        clk_lock_by_lap={0x848C7E: (0xF6, 0x0A, 1_000_000_000)},
    )
    assert not dec_rnd["crc_ok"], f"False-positive 1-bit fix on random encrypted DM1! {dec_rnd}"

    # 7) EDR Sub-Sample Fractional Timing (0.35-sample offset + 40 ppm clock drift over 500B 2-DH5, RC alpha=0.40)
    rng_edr = np.random.default_rng(77)
    edr_500_pay = bytes(rng_edr.integers(0, 256, size=500, dtype=np.uint8))
    edr_500_hdr2 = struct.pack("<H", 0x02 | (1 << 2) | (len(edr_500_pay) << 3))
    edr_500_pdu = edr_500_hdr2 + edr_500_pay
    edr_500_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(edr_500_pdu), 0xF6))
    edr_500_bits = np.concatenate([bytes_to_bits_lsb(edr_500_pdu), bytes_to_bits_lsb(edr_500_crc)])
    edr_500_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), edr_500_bits]), 0x18)[18:]
    edr_dphis = [0.1, -0.1, 0.2, -0.2] + list(EDR_SYNC_DPHI)
    for bi in range(0, len(edr_500_w), 2):
        b0 = int(edr_500_w[bi])
        b1 = int(edr_500_w[bi + 1]) if bi + 1 < len(edr_500_w) else 0
        edr_dphis.append(PI4_DQPSK_MAP[(b0, b1)])
    edr_dphis.extend([0.0, 0.0])
    # Bluetooth EDR RC (alpha=0.40) pulse-shaped baseband at 2 sps with CFO + 0.35-sample fractional shift + 40 ppm drift
    sym_phases = np.cumsum(np.array([0.3] + edr_dphis, dtype=np.float64))
    syms_c = np.exp(1j * sym_phases)
    osr = 16
    iq_up = np.zeros(len(syms_c) * osr, dtype=np.complex128)
    iq_up[::osr] = syms_c
    t_rc = np.arange(-4 * osr, 4 * osr + 1, dtype=np.float64) / float(osr)
    h_rc = np.sinc(t_rc) * np.cos(math.pi * 0.4 * t_rc) / (1.0 - (0.8 * t_rc) ** 2 + 1e-12)
    iq_filt = np.convolve(iq_up, h_rc, mode="same")
    t_rx = (np.arange(len(syms_c) * 2, dtype=np.float64) * (1.0 + 40e-6) + 0.35) * (osr / 2.0)
    iq_rx = np.interp(t_rx, np.arange(len(iq_filt)), iq_filt.real) + 1j * np.interp(t_rx, np.arange(len(iq_filt)), iq_filt.imag)
    iq_rx *= np.exp(1j * 0.025 * np.arange(len(t_rx)))
    rx_phi_wrapped = np.angle(iq_rx)
    rx_phi_u8 = np.clip(np.round(rx_phi_wrapped * (128.0 / math.pi)), -127, 127).astype(np.int8).tobytes()
    edr_500_res = demod_edr_phase_stream(rx_phi_u8, clk6_1=0x18, uap=0xF6, is_8dpsk=False, max_len=679)
    assert edr_500_res is not None and edr_500_res[2] and edr_500_res[0] == edr_500_pdu, (
        f"EDR sub-sample + 40ppm drift 500B 2-DH5 failed: {None if edr_500_res is None else edr_500_res[2]}"
    )

    # 8) Wireshark DLT=255 Transport Codes (ACL=3, eSCO=2, Any=0) & Encrypted CRC_CHECKED Flag Guard
    pcap_spec_out = SIM_DATA_DIR / "_test_stage9_dlt255_spec.pcap"
    n_pw = write_wireshark_bredr_pcap(
        [
            p_poll_real,
            p_lmp_acc,
            {
                **p_lmp_acc,
                "ts_ns": 1_030_000_000,
                "pkt_type": "2-EV3",
                "pkt_type_id": 0x6,
                "rate_code": 1,
                "crc_ok": False,
                "encrypted_payload_valid": True,
                "payload_bytes": b"\xAA" * 60,
            },
        ],
        pcap_spec_out,
    )
    assert n_pw == 3
    praw = pcap_spec_out.read_bytes()
    recs = []
    poff = 24
    while poff + 16 <= len(praw):
        incl = struct.unpack_from("<I", praw, poff + 8)[0]
        rec = praw[poff + 16 : poff + 16 + incl]
        _rf, _sp, _np, _aco, ptr, _ch, _cp, _lp, _rl, _ru, _h18, fl = struct.unpack_from("<BbbBBBhI3sBIH", rec, 0)
        recs.append((ptr, fl))
        poff += 16 + incl
    assert (recs[0][0] & 0x0F) == 0 and (recs[1][0] & 0x0F) == 3 and recs[2][0] == ((1 << 4) | 2), (
        f"Bad DLT=255 ptr transport/rate fields: {recs}"
    )
    assert (recs[2][1] & BREDR_FLAG_PAYLOAD_INCLUDED) and not (recs[2][1] & BREDR_FLAG_CRC_CHECKED), (
        f"Encrypted payload should set PAYLOAD_INCLUDED without CRC_CHECKED: 0x{recs[2][1]:04X}"
    )

    print("[Stage5E-SelfTest-Reg9] Stage 9 ID Burst + Smart Hybrid + OTA MAC-Complete + Syndrome + EDR-EL + DLT255 PASS")

    # 9) SNF10 Complex 16-bit IQ (phy=5): 8DPSK 3-DH5 (900B) with RC-0.40 + 0.35-samp offset + 40ppm drift + 20dB AWGN + DM1 GFSK
    rng_iq = np.random.default_rng(1010)
    iq_900_pay = bytes(rng_iq.integers(0, 256, size=900, dtype=np.uint8))
    iq_900_hdr = struct.pack("<H", 0x02 | (1 << 2) | (len(iq_900_pay) << 3))
    iq_900_pdu = iq_900_hdr + iq_900_pay
    iq_900_crc = bits_to_bytes_lsb(bt_crc16(bytes_to_bits_lsb(iq_900_pdu), 0xF6))
    iq_900_bits = np.concatenate([bytes_to_bits_lsb(iq_900_pdu), bytes_to_bits_lsb(iq_900_crc)])
    iq_900_w = bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), iq_900_bits]), 0x22)[18:]
    iq_dphis = [0.05, -0.05, 0.1, -0.1] + list(EDR_SYNC_DPHI)
    for bi in range(0, len(iq_900_w), 3):
        t0 = int(iq_900_w[bi])
        t1 = int(iq_900_w[bi + 1]) if bi + 1 < len(iq_900_w) else 0
        t2 = int(iq_900_w[bi + 2]) if bi + 2 < len(iq_900_w) else 0
        iq_dphis.append(DPSK8_MAP[(t0, t1, t2)])
    iq_dphis.extend([0.0, 0.0])
    iq_phases = np.cumsum(np.array([0.4] + iq_dphis, dtype=np.float64))
    iq_syms = np.exp(1j * iq_phases)
    osr_iq = 16
    iq_up = np.zeros(len(iq_syms) * osr_iq, dtype=np.complex128)
    iq_up[::osr_iq] = iq_syms
    t_rc_iq = np.arange(-4 * osr_iq, 4 * osr_iq + 1, dtype=np.float64) / float(osr_iq)
    h_rc_iq = np.sinc(t_rc_iq) * np.cos(math.pi * 0.4 * t_rc_iq) / (1.0 - (0.8 * t_rc_iq) ** 2 + 1e-12)
    h_rc_iq /= float(np.max(h_rc_iq))
    iq_filt = np.convolve(iq_up, h_rc_iq, mode="same")
    t_rx_iq = (np.arange(len(iq_syms) * 2, dtype=np.float64) * (1.0 + 40e-6) + 0.35) * (osr_iq / 2.0)
    z_rx_iq = (np.interp(t_rx_iq, np.arange(len(iq_filt)), iq_filt.real) + 1j * np.interp(t_rx_iq, np.arange(len(iq_filt)), iq_filt.imag)) * np.exp(1j * 0.025 * np.arange(len(t_rx_iq)))
    z_rx_iq += (rng_iq.normal(0.0, 0.05, len(z_rx_iq)) + 1j * rng_iq.normal(0.0, 0.05, len(z_rx_iq)))
    iq_i8 = np.clip(np.round(z_rx_iq.real * 64.0), -127, 127).astype(np.int8)
    iq_q8 = np.clip(np.round(z_rx_iq.imag * 64.0), -127, 127).astype(np.int8)
    iq_pay_bytes = np.column_stack([iq_i8, iq_q8]).astype(np.int8).tobytes()
    hdr_3dh5_w = bt_whiten(bytes_to_bits_lsb(build_br_hdr3(1, 0xF, 1, 1, 0, 0xF6))[:18], 0x22)
    hdr8_3dh5 = bits_to_bytes_lsb(np.concatenate([np.array([1, 0, 1, 0], dtype=np.int32), fec13_encode(hdr_3dh5_w), np.zeros(6, dtype=np.int32)]))
    dec_3dh5_iq = decode_pfbr_frame(
        {"ver_flags": 0x5502, "rf_ch": 12, "ts_ns": 2_000_000_000, "rssi_raw": 12000, "noise_raw": 80, "cfo_raw": 0, "lap": 0x848C7E, "seq": 400, "pay_bytes": hdr8_3dh5 + iq_pay_bytes},
        {0x848C7E: 0xF6},
        clk_lock_by_lap={0x848C7E: (0xF6, 0x22, 2_000_000_000)},
    )
    assert dec_3dh5_iq["crc_ok"] and dec_3dh5_iq["pkt_type"] == "3-DH5" and dec_3dh5_iq["payload_bytes"] == iq_900_pdu, (
        f"SNF10 phy=5 Complex IQ 3-DH5 900B decode failed: {dec_3dh5_iq}"
    )

    # Also verify GFSK DM1 inside phy=5 Complex IQ frame (bits 58..63 live in hdr8[63:58], bit 64+ in 2-sps IQ)
    au_clean_bits = np.concatenate([bytes_to_bits_lsb(au_pdu), bytes_to_bits_lsb(au_crc)])
    au_fec_bits = fec23_encode(bt_whiten(np.concatenate([np.zeros(18, dtype=np.int32), au_clean_bits]), 0x0A)[18:])
    dm1_hdr8 = bits_to_bytes_lsb(np.concatenate([np.array([1, 0, 1, 0], dtype=np.int32), fec13_encode(au_hdr_w), au_fec_bits[:6]]))
    dm1_dphi_2sps = np.repeat((2.0 * au_fec_bits[6:].astype(np.float64) - 1.0) * (math.pi * 0.16), 2)
    dm1_iq_u = np.cumsum(np.concatenate([[0.0], dm1_dphi_2sps]))
    z_dm1 = np.exp(1j * dm1_iq_u)
    dm1_iq_b = np.column_stack([
        np.clip(np.round(z_dm1.real * 64.0), -127, 127).astype(np.int8),
        np.clip(np.round(z_dm1.imag * 64.0), -127, 127).astype(np.int8),
    ]).tobytes()
    dec_dm1_iq = decode_pfbr_frame(
        {"ver_flags": 0x5502, "rf_ch": 12, "ts_ns": 2_001_250_000, "rssi_raw": 12000, "noise_raw": 80, "cfo_raw": 0, "lap": 0x848C7E, "seq": 401, "pay_bytes": dm1_hdr8 + dm1_iq_b},
        {0x848C7E: 0xF6},
        clk_lock_by_lap={0x848C7E: (0xF6, 0x0A, 2_001_250_000)},
    )
    assert dec_dm1_iq["crc_ok"] and dec_dm1_iq["payload_bytes"] == au_pdu, (
        f"SNF10 phy=5 DM1 GFSK decode failed: {dec_dm1_iq}"
    )
    print("[Stage10-SelfTest] SNF10 phy=5 Complex IQ 3-DH5(900B 8DPSK) + DM1 GFSK PASS")
    return 0


def parse_cli_args_helpers(
    master_addrs: List[str], slave_addr_str: Optional[str], esco_len_specs: List[str]
) -> Tuple[Dict[int, int], Dict[int, int], Dict[int, int], Optional[Tuple[int, int, int]]]:
    """Parse --master-addr, --slave-addr, --esco-len shared across decoder & UDP receiver."""
    uap_extra: Dict[int, int] = {}
    master_nap_by_lap: Dict[int, int] = {}
    for spec in master_addrs:
        m_nap, m_uap, m_lap = parse_bd_addr(spec)
        uap_extra[m_lap] = m_uap
        master_nap_by_lap[m_lap] = m_nap
    s_addr = parse_bd_addr(slave_addr_str) if slave_addr_str else None
    esco_len_by_lt: Dict[int, int] = {}
    for spec in esco_len_specs:
        if ":" in spec:
            lts, lens = spec.split(":", 1)
            esco_len_by_lt[int(lts, 0) & 7] = int(lens, 0)
        else:
            esco_len_by_lt[-1] = int(spec, 0)
    return uap_extra, master_nap_by_lap, esco_len_by_lt, s_addr


def read_clock_log(path: Path):
    """Read only the timestamped HOP TRACK commands from a matching receiver log."""
    history = {}
    with path.open(encoding="utf-8-sig", errors="replace") as log:
        for number, line in enumerate(log, 1):
            _, marker, args = line.partition("command: HOP TRACK ")
            if not marker:
                continue
            try:
                lap, uap, clk, ts = args.split()[:4]
                lap, uap, clk, ts = int(lap, 16), int(uap, 16), int(clk, 16), int(ts)
                if not (0 <= lap < 1 << 24 and 0 <= uap < 256 and 0 <= clk < 1 << 27 and ts >= 0):
                    raise ValueError
            except ValueError:
                raise ValueError(f"Invalid HOP TRACK record at {path}:{number}") from None
            history.setdefault(lap, []).append((uap, clk, ts))
    if not history:
        raise ValueError(f"No HOP TRACK records in {path}")
    return history


def format_time_range_dir(
    start_tm: time.struct_time,
    end_tm: Optional[time.struct_time] = None,
) -> str:
    """Format local time-range folder name down to seconds (e.g. `20261224_170044-170215`)."""
    s_date = time.strftime("%Y%m%d", start_tm)
    s_hms = time.strftime("%H%M%S", start_tm)
    if end_tm is None:
        return f"{s_date}_{s_hms}"
    e_date = time.strftime("%Y%m%d", end_tm)
    e_hms = time.strftime("%H%M%S", end_tm)
    if e_date == s_date:
        return f"{s_date}_{s_hms}-{e_hms}"
    return f"{s_date}_{s_hms}-{e_date}_{e_hms}"


def apply_timestamp_dir(
    out_base: Path,
    start_tm: Optional[time.struct_time] = None,
    end_tm: Optional[time.struct_time] = None,
) -> Path:
    """Place outputs inside a local timestamp/time-range subfolder unless already inside one."""
    if re.fullmatch(r"\d{8}_\d{6}(-\d{6}|-\d{8}_\d{6})?", out_base.parent.name):
        return out_base
    s_tm = start_tm if start_tm is not None else time.localtime()
    return out_base.parent / format_time_range_dir(s_tm, end_tm) / out_base.name


def main():
    parser = argparse.ArgumentParser(
        description="Stage 5 Dual-Mode BLE + Classic BR/EDR Decoder -> Wireshark DLT=255 & Ellisys"
    )
    parser.add_argument("--gen-sim", action="store_true", help="Generate Dual-Mode Vivado xsim stimulus")
    parser.add_argument("--self-test-5e", action="store_true", help="Run Stage 5E eSCO/BR/Ciphertext/48b-MAC self-test")
    parser.add_argument("--sim-hex", type=str, default=None, help="Parse Vivado xsim 64-bit DMA hex output")
    parser.add_argument("--bin", type=str, default=None, help="Parse raw DDR3 DMA dump containing PFBS/PFBR frames")
    parser.add_argument("--clock-log", type=Path, help="Receiver log from this capture with HOP TRACK timestamps")
    parser.add_argument("--diagnostics", action="store_true",
                        help="Also export strict and verified BR/EDR views plus a per-record L2CAP CSV")
    parser.add_argument("--lap-uap", action="append", default=[], help="Known LAP:UAP pair, e.g. 0xAABBCC:0x33")
    parser.add_argument("--master-addr", action="append", default=[], help="Full 48-bit Central BD_ADDR, e.g. 4C:82:0C:37:5F:CA")
    parser.add_argument("--slave-addr", type=str, default=None, help="Full 48-bit Peripheral BD_ADDR, e.g. 30:4A:C4:60:60:05")
    parser.add_argument("--esco-len", action="append", default=[], help="Expected eSCO payload bytes (e.g. 5:60 or 60)")
    parser.add_argument("--keep-encrypted", action="store_true", help="Preserve demodulated encrypted payloads in .bttrp")
    parser.add_argument("--solve-clk27", action="store_true", help="Offline solve exact 28-bit CLK[27:0] from hopping")
    parser.add_argument("--filter-lap", action="append", default=[], help="Only export specified LAP(s), e.g. 0x11701F")
    parser.add_argument("--start-sec", type=float, default=None, help="Only keep BR/EDR packets at or after this relative time (seconds)")
    parser.add_argument("--end-sec", type=float, default=None, help="Only keep BR/EDR packets at or before this relative time (seconds)")
    parser.add_argument("--out-prefix", type=str, default="sim_data/stage5_dualmode", help="Output file prefix")
    parser.add_argument("--no-timestamp", action="store_true", help="Do not place outputs into a YYYYMMDD_HHMMSS timestamp subfolder")
    parser.add_argument(
        "--log-level",
        type=str,
        default="key",
        choices=["key", "detail", "all"],
        help="Console output level: key (default: milestones & summary), detail (progress + first 25 pkts), all (every pkt)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Alias for --log-level all")
    args = parser.parse_args()
    start_tm = time.localtime()
    log_level = "all" if args.verbose else args.log_level
    show_detail = log_level in ("detail", "all")

    if args.self_test_5e:
        import sys as _sys
        _sys.exit(run_stage5e_self_test())

    if args.gen_sim:
        generate_stage5_sim_stimulus(SIM_DATA_DIR / "stage5_pfb_stim.hex")
        return

    uap_extra, master_nap_by_lap, esco_len_by_lt, slave_addr = parse_cli_args_helpers(
        args.master_addr, args.slave_addr, args.esco_len
    )
    uap_map = {BT_GIAC_LAP: 0x00, BT_LIAC_LAP: 0x00}
    uap_map.update(uap_extra)
    for spec in args.lap_uap:
        ls, us = spec.split(":")
        uap_map[int(ls, 0) & 0xFFFFFF] = int(us, 0) & 0xFF

    if args.sim_hex:
        raw = load_sim_hex_as_bytes(Path(args.sim_hex))
    elif args.bin:
        raw = Path(args.bin).read_bytes()
    else:
        parser.print_help()
        return

    keep_laps = {int(x, 0) & 0xFFFFFF for x in args.filter_lap} if args.filter_lap else None
    try:
        history = read_clock_log(args.clock_log) if args.clock_log else None
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    br_pkts, ble_raw = parse_dualmode_stream(
        raw,
        uap_by_lap=uap_map,
        esco_len_by_lt=esco_len_by_lt or None,
        solve_clk27=args.solve_clk27,
        filter_laps=keep_laps,
        start_sec=args.start_sec,
        end_sec=args.end_sec,
        clock_history=history,
        verbose=show_detail,
    )

    if keep_laps is not None:
        br_pkts = [p for p in br_pkts if (p["lap"] & 0xFFFFFF) in keep_laps]

    out_base = Path(args.out_prefix)
    if not out_base.is_absolute():
        out_base = SCRIPT_DIR / out_base
    if not args.no_timestamp:
        out_base = apply_timestamp_dir(out_base, start_tm, time.localtime())
    out_base.parent.mkdir(parents=True, exist_ok=True)

    print("\n================ Stage 5 Classic Bluetooth BR/EDR 解码汇总 ================")
    checks = br_check_stats(br_pkts)
    n_hdr = sum(1 for p in br_pkts if p.get("apple_hdr", False))
    from collections import Counter
    t_hist = Counter(p["pkt_type"] for p in br_pkts if p["hec_ok"])
    lap_hist = Counter((p["lap"], p["uap"], p.get("promisc", False)) for p in br_pkts)
    hdr_note = f" | Apple_HDR_4MHz: {n_hdr}" if n_hdr > 0 else ""
    print(f"Classic BR/EDR 硬件捕获包数: {len(br_pkts)} | ID: {checks['id']} | "
          f"HEC 通过: {checks['hec_pass']}/{checks['headers']} | "
          f"CRC-16 通过: {checks['crc_pass']}/{checks['crc_checked']}{hdr_note}")
    if n_hdr > 0:
        print("  [提示] 检测到 Apple 私有 4 MHz HDR4/HDR8 前导 (AirPods/Beats)，其载荷超出标准蓝牙 1 MHz 信道带宽，仅保留 Packet Header。")
    if lap_hist:
        devs = [f"LAP=0x{l:06X}(UAP=0x{u:02X}{',ALL-MAC盲抓' if pr else ''}):{cnt}" for (l, u, pr), cnt in lap_hist.most_common(12)]
        print(f"发现的 Classic 设备列表 ({len(lap_hist)} 台): " + " | ".join(devs))
    if t_hist:
        print(f"HEC 通过包类型分布: {dict(t_hist.most_common())}")
    if show_detail:
        max_show = len(br_pkts) if log_level == "all" else 25
        for idx, p in enumerate(br_pkts):
            if idx >= max_show:
                print(f"  ... (已省略其余 {len(br_pkts)-max_show} 包，全部 {len(br_pkts)} 包已完整导出至 Wireshark .pcap!)")
                break
            st = "ID" if p["is_id_pkt"] else ("HEC_PASS" if p["hec_ok"] else "RAW_AC")
            if br_check_stats([p])["crc_pass"]:
                st = "CRC_PASS"
            print(
                f"seq={p['seq']:04d} slot={p['slot']} RFCh{p['rf_ch']:02d} ({p['freq_mhz']}MHz) | "
                f"t={p['ts_ns']/1e3:9.1f}us | {st:8s} | {p['pkt_type']:10s} | "
                f"LAP=0x{p['lap']:06X} (err={p['ac_err']}) | RSSI={p['rssi_dbm']}dBm | {p['details']}"
            )

    if args.diagnostics:
        from bt_l2cap_validator import write_diagnostics
        stats = write_diagnostics(
            br_pkts, out_base, write_ellisys_bredr_bttrp,
            master_nap_by_lap=master_nap_by_lap or None,
            slave_addr=slave_addr,
        )
        print(f"[BR/EDR diagnostics] {out_base}_diagnostics.csv | {stats}")

    if br_pkts:
        br_pcap = out_base.parent / f"{out_base.name}_bredr.pcap"
        br_dur_ns = max(0, max(p["ts_ns"] for p in br_pkts) - min(p["ts_ns"] for p in br_pkts))
        cap_start_epoch_ns = infer_capture_start_epoch_ns(Path(args.bin) if args.bin else None, duration_ns=br_dur_ns)
        n_w = write_wireshark_bredr_pcap(br_pkts, br_pcap, start_epoch_ns=cap_start_epoch_ns)
        print(f"\n[Wireshark BR/EDR] 已导出 {n_w} 个 Classic 包 (DLT=255) -> {br_pcap}")
        br_bttrp = out_base.parent / f"{out_base.name}_bredr.bttrp"
        n_eb = write_ellisys_bredr_bttrp(
            br_pkts,
            br_bttrp,
            include_hec_fail=False,
            keep_encrypted=args.keep_encrypted,
            master_nap_by_lap=master_nap_by_lap or None,
            slave_addr=slave_addr,
        )
        print(f"[Ellisys BR/EDR]   已导出 {n_eb} 个 Classic 空口包 (Smart Hybrid v1.0) -> {br_bttrp}")
        br_raw_bttrp = out_base.parent / f"{out_base.name}_raw_ota_bredr.bttrp"
        n_eb_raw = write_ellisys_bredr_bttrp(
            br_pkts,
            br_raw_bttrp,
            include_hec_fail=False,
            bootstrap_piconet=False,
            keep_encrypted=args.keep_encrypted,
            master_nap_by_lap=master_nap_by_lap or None,
            slave_addr=slave_addr,
            infer_missing_lmp_enc_reqs=False,
            ota_mac_complete=False,
            raw_ota=True,
        )
        print(f"[Ellisys Raw-OTA]  已导出 {n_eb_raw} 个纯空口实收包 (0 合成帧, 仅含 MAC 声明) -> {br_raw_bttrp}")

    if ble_raw and keep_laps is None:
        all_air, _, meta_list, conns = analyze_stage3_stream(ble_raw)
        print_ble_summary(all_air, meta_list, conns, show_all=True)
        n_bt = write_ellisys_bttrp(all_air, out_base.parent / f"{out_base.name}_ble.bttrp", include_crc_fail=False)
        ble_dur_ns = (max(p.timestamp_ns for p in all_air) - min(p.timestamp_ns for p in all_air)) if all_air else 0
        ble_start_epoch_ns = infer_capture_start_epoch_ns(Path(args.bin) if args.bin else None, duration_ns=ble_dur_ns)
        n_pc = write_wireshark_pcap(all_air, out_base.parent / f"{out_base.name}_ble.pcap", include_crc_fail=True, start_epoch_ns=ble_start_epoch_ns)
        print(f"[Ellisys BLE] 已导出 {n_bt} 个 BLE 包 -> {out_base.parent / f'{out_base.name}_ble.bttrp'}")
        print(f"[Wireshark BLE] 已导出 {n_pc} 个 BLE 包 (DLT=256) -> {out_base.parent / f'{out_base.name}_ble.pcap'}")


if __name__ == "__main__":
    main()
