#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ANTSDR-E310 Stage 3 PC Host: Full BLE Connection Session Decoder & Ellisys Exporter.

Parses PL hardware `"PFBS"` frames captured with Stage 3 closed-loop `CONNECT_IND`
tracking (`pfb_sniffer_s3.c`), automatically discovers all connections (`AA` +
`CRCInit` + `Channel Map` + `Hop`), verifies Data Channel CRC-24, decodes LL Control /
L2CAP / ATT / GATT / SMP PDUs, and exports:
  1) Full capture: `<prefix>.bttrp` (Ellisys) + `<prefix>.pcap` (Wireshark DLT=256)
  2) Clean tracked-connection-only trace (when connections are present):
     `<prefix>_conn_only.bttrp` + `<prefix>_conn_only.pcap`
"""

import argparse
import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from analyze_ble_ila import (
    BLE_ADV_AA,
    BLE_CRC_INIT,
    FS_CH,
    PDU_TYPE_NAMES,
    ble_crc24,
    parse_ad_structures,
)
from bttrp_pcap_exporter import (
    BleAirPacket,
    ble_logical_to_rf_channel,
    write_ellisys_bttrp,
    write_wireshark_pcap,
)

SCRIPT_DIR = Path(__file__).resolve().parent
SIM_DATA_DIR = SCRIPT_DIR / "sim_data"
PFBS_MAGIC = 0x50464253  # "PFBS"

LL_CTRL_OPCODES = {
    0x00: "LL_CONNECTION_UPDATE_IND",
    0x01: "LL_CHANNEL_MAP_IND",
    0x02: "LL_TERMINATE_IND",
    0x03: "LL_ENC_REQ",
    0x04: "LL_ENC_RSP",
    0x05: "LL_START_ENC_REQ",
    0x06: "LL_START_ENC_RSP",
    0x07: "LL_UNKNOWN_RSP",
    0x08: "LL_FEATURE_REQ",
    0x09: "LL_FEATURE_RSP",
    0x0A: "LL_PAUSE_ENC_REQ",
    0x0B: "LL_PAUSE_ENC_RSP",
    0x0C: "LL_VERSION_IND",
    0x0D: "LL_REJECT_IND",
    0x0E: "LL_PERIPHERAL_FEATURE_REQ",
    0x0F: "LL_CONNECTION_PARAM_REQ",
    0x10: "LL_CONNECTION_PARAM_RSP",
    0x11: "LL_REJECT_EXT_IND",
    0x12: "LL_PING_REQ",
    0x13: "LL_PING_RSP",
    0x14: "LL_LENGTH_REQ",
    0x15: "LL_LENGTH_RSP",
    0x16: "LL_PHY_REQ",
    0x17: "LL_PHY_RSP",
    0x18: "LL_PHY_UPDATE_IND",
}

ATT_OPCODES = {
    0x01: "ATT_ERROR_RSP",
    0x02: "ATT_EXCHANGE_MTU_REQ",
    0x03: "ATT_EXCHANGE_MTU_RSP",
    0x04: "ATT_FIND_INFO_REQ",
    0x05: "ATT_FIND_INFO_RSP",
    0x06: "ATT_FIND_BY_TYPE_VALUE_REQ",
    0x07: "ATT_FIND_BY_TYPE_VALUE_RSP",
    0x08: "ATT_READ_BY_TYPE_REQ",
    0x09: "ATT_READ_BY_TYPE_RSP",
    0x0A: "ATT_READ_REQ",
    0x0B: "ATT_READ_RSP",
    0x10: "ATT_READ_BY_GROUP_TYPE_REQ",
    0x11: "ATT_READ_BY_GROUP_TYPE_RSP",
    0x12: "ATT_WRITE_REQ",
    0x13: "ATT_WRITE_RSP",
    0x1B: "ATT_HANDLE_VALUE_NTF",
    0x1D: "ATT_HANDLE_VALUE_IND",
    0x1E: "ATT_HANDLE_VALUE_CFM",
    0x52: "ATT_WRITE_CMD",
}

SMP_OPCODES = {
    0x01: "SMP_PAIRING_REQ",
    0x02: "SMP_PAIRING_RSP",
    0x03: "SMP_PAIRING_CONFIRM",
    0x04: "SMP_PAIRING_RANDOM",
    0x05: "SMP_PAIRING_FAILED",
    0x06: "SMP_ENCRYPTION_INFO",
    0x07: "SMP_CENTRAL_ID",
    0x08: "SMP_IDENTITY_INFO",
    0x09: "SMP_IDENTITY_ADDR_INFO",
    0x0A: "SMP_SIGNING_INFO",
    0x0B: "SMP_SECURITY_REQ",
    0x0C: "SMP_PUBLIC_KEY",
    0x0D: "SMP_DHKEY_CHECK",
}

BLE_VERSIONS = {
    6: "4.0", 7: "4.1", 8: "4.2", 9: "5.0", 10: "5.1", 11: "5.2", 12: "5.3", 13: "5.4",
}


def fmt_mac_le(b: bytes, is_rand: Optional[bool] = None) -> str:
    s = ":".join(f"{x:02X}" for x in reversed(b))
    if is_rand is not None:
        s += " (Random)" if is_rand else " (Public)"
    return s


@dataclass
class TrackedConnection:
    aa: int
    crc_init: int
    init_a: str = "Unknown"
    adv_a: str = "Unknown"
    init_a_raw: bytes = b""
    adv_a_raw: bytes = b""
    interval_ms: float = 0.0
    win_off_ms: float = 0.0
    win_size_ms: float = 0.0
    latency: int = 0
    timeout_ms: int = 0
    hop: int = 0
    chsel: int = 0
    phy_summary: str = "1M"
    phy_1m_pkts: int = 0
    phy_2m_pkts: int = 0
    chm_hex: str = ""
    first_ts_ns: int = 0
    encrypted: bool = False
    terminated: bool = False
    data_pkts: int = 0
    crc_ok_pkts: int = 0
    crc_corrected_pkts: int = 0
    ch_hist: Counter = field(default_factory=Counter)


_BLE_CRC24_POLY = 0x00065B
_BLE_CRC24_SYN_TABLE: Dict[int, int] = {}


def _get_ble_crc24_syn_table(max_bits: int = 2048) -> Dict[int, int]:
    """Lazily build syndrome -> bit-distance-from-end table for BLE 24-bit CRC (x^24+x^10+x^9+x^6+x^4+x^3+x+1)."""
    if not _BLE_CRC24_SYN_TABLE:
        state = 0
        for d in range(max_bits):
            if d == 0:
                state = _BLE_CRC24_POLY
            else:
                msb = (state >> 23) & 1
                state = (state << 1) & 0xFFFFFF
                if msb:
                    state ^= _BLE_CRC24_POLY
            _BLE_CRC24_SYN_TABLE[state] = d
    return _BLE_CRC24_SYN_TABLE


def _ble_crc_bytes_to_state(crc_bytes: bytes) -> int:
    """Convert 3 over-the-air CRC bytes (bit 23..0 transmitted in byte LSB-first order) into 24-bit state."""
    st = 0
    for i in range(24):
        bit = (crc_bytes[i >> 3] >> (i & 7)) & 1
        st = (st << 1) | bit
    return st


def ble_crc24_correct_1bit(
    pdu_bytes: bytes, rx_crc: bytes, crc_init: int = BLE_CRC_INIT
) -> Optional[Tuple[bytes, bytes, int]]:
    """
    O(1) GF(2) single-bit syndrome error correction for unencrypted BLE packets (<= 255B).
    Returns (fixed_pdu_bytes, fixed_rx_crc, flipped_bit_idx) or None.
    """
    n_pdu = len(pdu_bytes)
    n_bits = n_pdu * 8
    if n_pdu < 2 or n_bits > 2048 or len(rx_crc) != 3:
        return None
    calc_crc = ble_crc24(pdu_bytes, crc_init=crc_init)
    syn = _ble_crc_bytes_to_state(calc_crc) ^ _ble_crc_bytes_to_state(rx_crc)
    if syn == 0:
        return None
    if (syn & (syn - 1)) == 0:
        pos_from_msb = 23 - (syn.bit_length() - 1)
        bc = bytearray(rx_crc)
        bc[pos_from_msb >> 3] ^= 1 << (pos_from_msb & 7)
        fixed_crc = bytes(bc)
        if calc_crc == fixed_crc:
            return pdu_bytes, fixed_crc, n_bits + pos_from_msb
        return None
    syn_tab = _get_ble_crc24_syn_table(2048)
    dist = syn_tab.get(syn)
    if dist is not None and dist < n_bits:
        bit_idx = n_bits - 1 - dist
        bp = bytearray(pdu_bytes)
        bp[bit_idx >> 3] ^= 1 << (bit_idx & 7)
        fixed_pdu = bytes(bp)
        # Length integrity guard prevents false positives on random garbage
        if (fixed_pdu[1] & 0xFF) == (n_pdu - 2) and ble_crc24(fixed_pdu, crc_init=crc_init) == rx_crc:
            return fixed_pdu, rx_crc, bit_idx
    return None


def deduplicate_adjacent_ble_frames(frames: List[dict], win_ns: int = 100_000) -> List[dict]:
    """
    Deduplicate wideband polyphase adjacent-channel BLE leakage within <= win_ns (100 us):
    keeps the stronger RSSI copy when identical (AA, PDU) arrives on |rf_ch_a - rf_ch_b| <= 1.
    """
    out: List[dict] = []
    for fr in frames:
        merged = False
        ts_cur = int(fr["ts_ns"])
        aa_cur = fr["aa_val"]
        pdu_cur = fr["pdu_bytes"]
        ch_cur = int(fr["rf_ch"])
        for i in range(len(out) - 1, -1, -1):
            prev = out[i]
            if ts_cur - int(prev["ts_ns"]) > win_ns:
                break
            if (
                prev["aa_val"] == aa_cur
                and abs(int(prev["rf_ch"]) - ch_cur) <= 1
                and prev["pdu_bytes"] == pdu_cur
            ):
                if (int(fr.get("rssi_raw", 0)), int(fr.get("seq", 0))) > (
                    int(prev.get("rssi_raw", 0)),
                    int(prev.get("seq", 0)),
                ):
                    out[i] = fr
                merged = True
                break
        if not merged:
            out.append(fr)
    return out


def unpack_pfbs_raw(raw_bytes: bytes) -> List[dict]:
    """Extract all raw PFBS records from a binary buffer and sort strictly by timestamp_ns."""
    frames: List[dict] = []
    n = len(raw_bytes)
    pos = 0
    while pos + 32 <= n:
        magic = struct.unpack_from("<I", raw_bytes, pos)[0]
        if magic != PFBS_MAGIC:
            pos += 8
            continue
        _, ver_flags, rf_ch, ble_ch = struct.unpack_from("<IHBB", raw_bytes, pos)
        ts_ns = struct.unpack_from("<Q", raw_bytes, pos + 8)[0]
        rssi_raw, noise_raw, cfo_raw, pay_len = struct.unpack_from("<HHhH", raw_bytes, pos + 16)
        aa_val, seq_num = struct.unpack_from("<II", raw_bytes, pos + 24)
        aligned_pay_len = ((pay_len + 7) // 8) * 8
        if pay_len < 5 or pay_len > 256 or (pos + 32 + aligned_pay_len > n):
            pos += 8
            continue
        pay_bytes = raw_bytes[pos + 32 : pos + 32 + pay_len]
        pos += 32 + aligned_pay_len
        frames.append({
            "ver_flags": ver_flags,
            "phy_code": (ver_flags >> 8) & 0x0F,
            "aa_slot": ver_flags & 0x0F,
            "rf_ch": rf_ch,
            "ble_ch": ble_ch,
            "ts_ns": ts_ns,
            "rssi_raw": rssi_raw,
            "noise_raw": noise_raw,
            "cfo_raw": cfo_raw,
            "aa_val": aa_val,
            "seq": seq_num,
            "pdu_bytes": pay_bytes[:-3],
            "rx_crc": pay_bytes[-3:],
        })
    frames.sort(key=lambda x: x["ts_ns"])
    return frames


def _fmt_phy_mask(val: int) -> str:
    if val == 0:
        return "no_change"
    parts = []
    if val & 0x01:
        parts.append("1M")
    if val & 0x02:
        parts.append("2M")
    if val & 0x04:
        parts.append("Coded")
    return "+".join(parts) if parts else f"0x{val:02X}"


def decode_data_pdu(pdu_bytes: bytes, conn: Optional[TrackedConnection]) -> Tuple[str, str]:
    """Decode BLE Data Channel PDU (Empty / LL Control / L2CAP ATT / SMP)."""
    llid = pdu_bytes[0] & 0x03
    nesn = (pdu_bytes[0] >> 2) & 1
    sn   = (pdu_bytes[0] >> 3) & 1
    md   = (pdu_bytes[0] >> 4) & 1
    body = pdu_bytes[2:]
    hdr_flags = f"SN={sn} NESN={nesn}" + (" MD" if md else "")

    if llid == 1 and len(body) == 0:
        return "LL_EMPTY", hdr_flags

    if conn and conn.encrypted:
        return f"LL_ENC_LLID{llid}", f"{hdr_flags} CipherLen={len(body)}B (decrypt in Ellisys with LTK)"

    if llid == 3 and len(body) >= 1:
        op = body[0]
        name = LL_CTRL_OPCODES.get(op, f"LL_CTRL_0x{op:02X}")
        extra = ""
        if op == 0x00 and len(body) >= 12:  # LL_CONNECTION_UPDATE_IND
            win_sz = body[1]
            win_off, intv, lat, to, inst = struct.unpack_from("<HHHHH", body, 2)
            if conn:
                conn.interval_ms = intv * 1.25
                conn.latency = lat
                conn.timeout_ms = to * 10
            extra = (
                f" WinSz={win_sz*1.25:.2f}ms WinOff={win_off*1.25:.2f}ms "
                f"Intv={intv*1.25:.2f}ms Lat={lat} TO={to*10}ms Instant={inst}"
            )
        elif op == 0x0C and len(body) >= 6:  # LL_VERSION_IND
            ver = body[1]
            comp = struct.unpack_from("<H", body, 2)[0]
            sub = struct.unpack_from("<H", body, 4)[0]
            extra = f" BLE={BLE_VERSIONS.get(ver, ver)} CompID=0x{comp:04X} Sub=0x{sub:04X}"
        elif op == 0x01 and len(body) >= 8:  # LL_CHANNEL_MAP_IND
            chm = body[1:6]
            inst = struct.unpack_from("<H", body, 6)[0]
            chm_u = int.from_bytes(chm, "little") & ((1 << 37) - 1)
            n_ch = bin(chm_u).count("1")
            if conn:
                conn.chm_hex = bytes(reversed(chm)).hex().upper()
            extra = f" ChM={bytes(reversed(chm)).hex().upper()} ({n_ch}ch) Instant={inst}"
        elif op == 0x02 and len(body) >= 2:  # LL_TERMINATE_IND
            extra = f" Reason=0x{body[1]:02X}"
            if conn:
                conn.terminated = True
        elif op in (0x03, 0x04, 0x05):
            if conn:
                conn.encrypted = True
            extra = " [ENCRYPTION HANDSHAKE]"
        elif op in (0x08, 0x09, 0x0E) and len(body) >= 9:  # LL_FEATURE_*
            feat = struct.unpack_from("<Q", body, 1)[0]
            tags = []
            if feat & (1 << 8):
                tags.append("2M_PHY")
            if feat & (1 << 14):
                tags.append("CSA#2")
            extra = f" Features=0x{feat:016X}" + (f" [{' '.join(tags)}]" if tags else "")
        elif op in (0x14, 0x15) and len(body) >= 9:  # LL_LENGTH_REQ / LL_LENGTH_RSP
            max_rx_o, max_rx_t, max_tx_o, max_tx_t = struct.unpack_from("<HHHH", body, 1)
            extra = f" MaxRx={max_rx_o}B/{max_rx_t}us MaxTx={max_tx_o}B/{max_tx_t}us"
        elif op in (0x16, 0x17) and len(body) >= 3:  # LL_PHY_REQ / LL_PHY_RSP
            extra = f" TX={_fmt_phy_mask(body[1])} RX={_fmt_phy_mask(body[2])}"
        elif op == 0x18 and len(body) >= 5:  # LL_PHY_UPDATE_IND
            cp, pc = body[1], body[2]
            inst = struct.unpack_from("<H", body, 3)[0]
            extra = f" C->P={_fmt_phy_mask(cp)} P->C={_fmt_phy_mask(pc)} Instant={inst}"
            if (cp & 0x02) or (pc & 0x02):
                if conn and "2M" not in conn.phy_summary:
                    conn.phy_summary = "1M+2M" if conn.phy_1m_pkts > 0 else "2M"
                extra += " [SWITCHED TO LE 2M PHY]"
        return name, f"{hdr_flags}{extra}"

    if llid == 2 and len(body) >= 4:
        l2_len, cid = struct.unpack_from("<HH", body, 0)
        l2_pay = body[4:]
        if cid == 0x0004 and len(l2_pay) >= 1:  # ATT
            att_op = l2_pay[0]
            att_name = ATT_OPCODES.get(att_op, f"ATT_0x{att_op:02X}")
            detail = f"{hdr_flags} L2Len={l2_len}"
            if att_op in (0x0A, 0x12, 0x1B, 0x1D, 0x52) and len(l2_pay) >= 3:
                handle = struct.unpack_from("<H", l2_pay, 1)[0]
                val = l2_pay[3:]
                detail += f" Handle=0x{handle:04X}"
                if val:
                    detail += f" Val={val.hex()[:24]}"
            elif att_op in (0x02, 0x03) and len(l2_pay) >= 3:
                mtu = struct.unpack_from("<H", l2_pay, 1)[0]
                detail += f" MTU={mtu}"
            return att_name, detail
        if cid == 0x0006 and len(l2_pay) >= 1:  # SMP
            smp_op = l2_pay[0]
            smp_name = SMP_OPCODES.get(smp_op, f"SMP_0x{smp_op:02X}")
            return smp_name, f"{hdr_flags} Data={l2_pay[1:].hex()[:24]}"
        return f"L2CAP_CID0x{cid:04X}", f"{hdr_flags} L2Len={l2_len} Pay={l2_pay.hex()[:24]}"

    llid_names = {1: "LL_DATA_CONT", 2: "LL_DATA_START", 3: "LL_CTRL"}
    return llid_names.get(llid, f"DATA_LLID{llid}"), f"{hdr_flags} Raw={body.hex()[:28]}"


def analyze_stage3_stream(
    raw_bytes: bytes,
    manual_aa_crc: Optional[Dict[int, int]] = None,
) -> Tuple[List[BleAirPacket], List[BleAirPacket], List[dict], Dict[int, TrackedConnection]]:
    """
    Full Stage 3 two-pass decoder:
      Pass 1: Discover all CONNECT_IND sessions (AA -> CRCInit, MACs, ChM, Hop).
      Pass 2: Validate CRC-24 for every Adv + Data packet, decode LL/ATT/SMP.
    Returns (all_air_pkts, conn_only_air_pkts, meta_list, connections_by_aa).
    """
    frames = deduplicate_adjacent_ble_frames(unpack_pfbs_raw(raw_bytes))
    conns: Dict[int, TrackedConnection] = {}
    tracked_macs: Set[bytes] = set()

    if manual_aa_crc:
        for aa, ci in manual_aa_crc.items():
            conns[aa] = TrackedConnection(aa=aa, crc_init=ci & 0xFFFFFF)

    # Pass 1: Discover CONNECT_IND connections (with O(1) 1-bit CRC-24 syndrome rescue on borderline frames)
    for fr in frames:
        if fr["aa_val"] != BLE_ADV_AA:
            continue
        pdu = fr["pdu_bytes"]
        if len(pdu) < 36:
            continue
        if (pdu[0] & 0x0F) != 0x05 or pdu[1] != 34:
            continue
        if ble_crc24(pdu, crc_init=BLE_CRC_INIT) != fr["rx_crc"]:
            fix_ci = ble_crc24_correct_1bit(pdu, fr["rx_crc"], crc_init=BLE_CRC_INIT)
            if fix_ci is None:
                continue
            fp_ci, fc_ci, _ = fix_ci
            if (fp_ci[0] & 0x0F) != 0x05 or fp_ci[1] != 34:
                continue
            pdu = fp_ci
            fr["pdu_bytes"] = fp_ci
            fr["rx_crc"] = fc_ci
            fr["crc_corrected"] = True

        tx_add = bool((pdu[0] >> 6) & 1)
        rx_add = bool((pdu[0] >> 7) & 1)
        chsel = (pdu[0] >> 5) & 1
        init_a = pdu[2:8]
        adv_a  = pdu[8:14]
        ll = pdu[14:36]
        conn_aa = struct.unpack_from("<I", ll, 0)[0]
        crc_init = ll[4] | (ll[5] << 8) | (ll[6] << 16)
        win_sz = ll[7]
        win_off, interval, latency, timeout = struct.unpack_from("<HHHH", ll, 8)
        chm = ll[16:21]
        hop = ll[21] & 0x1F

        tracked_macs.add(init_a)
        tracked_macs.add(adv_a)
        conns[conn_aa] = TrackedConnection(
            aa=conn_aa,
            crc_init=crc_init,
            init_a=fmt_mac_le(init_a, tx_add),
            adv_a=fmt_mac_le(adv_a, rx_add),
            init_a_raw=init_a,
            adv_a_raw=adv_a,
            interval_ms=interval * 1.25,
            win_off_ms=win_off * 1.25,
            win_size_ms=win_sz * 1.25,
            latency=latency,
            timeout_ms=timeout * 10,
            hop=hop,
            chsel=chsel,
            chm_hex=bytes(reversed(chm)).hex().upper(),
            first_ts_ns=fr["ts_ns"],
        )

    # Pass 2: Full CRC verification & protocol decoding
    all_air: List[BleAirPacket] = []
    conn_air: List[BleAirPacket] = []
    meta_list: List[dict] = []

    for fr in frames:
        aa_val = fr["aa_val"]
        pdu = fr["pdu_bytes"]
        rx_crc = fr["rx_crc"]
        conn = conns.get(aa_val)

        if aa_val == BLE_ADV_AA:
            crc_init = BLE_CRC_INIT
        elif conn is not None:
            crc_init = conn.crc_init
        else:
            crc_init = BLE_CRC_INIT

        crc_ok = (ble_crc24(pdu, crc_init=crc_init) == rx_crc)
        crc_corrected = bool(fr.get("crc_corrected", False))
        if (not crc_ok) and (aa_val == BLE_ADV_AA or (conn is not None and not conn.encrypted)):
            fix_p2 = ble_crc24_correct_1bit(pdu, rx_crc, crc_init=crc_init)
            if fix_p2 is not None:
                pdu, rx_crc, _ = fix_p2
                crc_ok = True
                crc_corrected = True
        cfo_khz = (fr["cfo_raw"] * (FS_CH / 65536.0)) / 1e3
        rssi_dbm = int(round(20.0 * math.log10(max(fr["rssi_raw"] * 2.0, 1.0) / 32768.0) - 20.0))
        noise_dbm = int(round(20.0 * math.log10(max(fr["noise_raw"] * 2.0, 1.0) / 32768.0) - 20.0))

        phy_code = fr.get("phy_code", 0)
        phy_str = "2Mbps" if phy_code == 2 else "1Mbps"
        phy_tag = "2M" if phy_code == 2 else "1M"

        is_conn_related = False
        if aa_val == BLE_ADV_AA and len(pdu) >= 8:
            pdu_type_id = pdu[0] & 0x0F
            tx_add = bool((pdu[0] >> 6) & 1)
            pdu_type = PDU_TYPE_NAMES.get(pdu_type_id, f"ADV_{pdu_type_id}")
            if pdu_type_id == 0x05 and len(pdu) >= 36:
                mac_str = f"{fmt_mac_le(pdu[2:8])} -> {fmt_mac_le(pdu[8:14])}"
                c_aa = struct.unpack_from("<I", pdu, 14)[0]
                c_ci = pdu[18] | (pdu[19] << 8) | (pdu[20] << 16)
                chsel = (pdu[0] >> 5) & 1
                _, interval = struct.unpack_from("<HH", pdu, 22)
                hop = pdu[35] & 0x1F
                details = (
                    f"AA=0x{c_aa:08X} CRCInit=0x{c_ci:06X} "
                    f"CSA#{2 if chsel else 1} Intv={interval*1.25:.2f}ms Hop={hop}"
                )
                is_conn_related = True
            else:
                adva = pdu[2:8]
                mac_str = fmt_mac_le(adva, tx_add)
                ad_info = parse_ad_structures(pdu[8:])
                parts = []
                if "name" in ad_info:
                    parts.append(f"Name='{ad_info['name']}'")
                if "mfr" in ad_info:
                    parts.append(f"Mfr={ad_info['mfr']}")
                details = " | ".join(parts)
                if adva in tracked_macs:
                    is_conn_related = True
        else:
            is_conn_related = True
            if conn is not None:
                conn.data_pkts += 1
                if crc_ok:
                    conn.crc_ok_pkts += 1
                    if crc_corrected:
                        conn.crc_corrected_pkts += 1
                    conn.ch_hist[fr["ble_ch"]] += 1
                    if phy_code == 2:
                        conn.phy_2m_pkts += 1
                    else:
                        conn.phy_1m_pkts += 1
                    if conn.phy_2m_pkts > 0 and conn.phy_1m_pkts > 0:
                        conn.phy_summary = "1M+2M"
                    elif conn.phy_2m_pkts > 0:
                        conn.phy_summary = "2M"
                    else:
                        conn.phy_summary = "1M"
            pdu_type, details = decode_data_pdu(pdu, conn if crc_ok else None)
            mac_str = f"AA=0x{aa_val:08X}"

        ap = BleAirPacket(
            timestamp_ns=fr["ts_ns"],
            ble_channel=fr["ble_ch"],
            access_address=aa_val,
            pdu_bytes=pdu,
            crc_bytes=rx_crc,
            rssi_dbm=rssi_dbm,
            noise_dbm=noise_dbm,
            crc_ok=crc_ok,
            aa_errors=0,
            phy=phy_str,
        )
        all_air.append(ap)
        if is_conn_related:
            conn_air.append(ap)

        meta_list.append({
            "seq": fr["seq"],
            "slot": fr["aa_slot"],
            "phy": phy_tag,
            "ble_ch": fr["ble_ch"],
            "rf_ch": fr["rf_ch"],
            "freq_mhz": 2402 + 2 * fr["rf_ch"],
            "ts_us": fr["ts_ns"] / 1e3,
            "crc_ok": crc_ok,
            "pdu_type": pdu_type,
            "mac": mac_str,
            "cfo_khz": cfo_khz,
            "rssi_dbm": rssi_dbm,
            "details": details,
            "is_conn_related": is_conn_related,
        })

    return all_air, conn_air, meta_list, conns


def build_pfbs_frame(
    seq: int, slot: int, ble_ch: int, ts_ns: int, aa_val: int,
    pdu_bytes: bytes, crc_init: int, rssi_raw: int = 8000, cfo_raw: int = 120,
    phy_code: int = 0
) -> bytes:
    """Pack a synthetic hardware 32B-header + 8B-aligned PFBS frame for Stage 3 / SNF8 self-test."""
    crc = ble_crc24(pdu_bytes, crc_init=crc_init)
    pay = pdu_bytes + crc
    pay_len = len(pay)
    pad = ((pay_len + 7) // 8) * 8 - pay_len
    rf_ch = ble_logical_to_rf_channel(ble_ch)
    ver_flags = (2 << 12) | ((phy_code & 0x0F) << 8) | (slot & 0x0F)
    hdr = struct.pack(
        "<IHBBQHHhHII",
        PFBS_MAGIC, ver_flags, rf_ch, ble_ch,
        ts_ns,
        rssi_raw, 120, cfo_raw, pay_len,
        aa_val, seq,
    )
    return hdr + pay + (b"\x00" * pad)


def run_stage3_self_test(out_prefix: Path) -> bool:
    """Synthesize a complete 10-packet BLE connection lifecycle and verify Stage 3 end-to-end."""
    init_a = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0])
    adv_a  = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0xC0])
    conn_aa = 0x50655DAB
    crc_init = 0xA1B2C3
    # Channel Map using Ch0..Ch12 (all 13 channels inside LO=2417 MHz 30 MHz window!)
    chm = bytes([0xFF, 0x1F, 0x00, 0x00, 0x00])

    stream = bytearray()
    seq = 0
    t_ns = 1_000_000  # 1.0 ms

    # 1. ADV_IND on Ch37
    ad = bytes([0x02, 0x01, 0x06, 11, 0x09]) + b"E310-DEV01"
    pdu_adv = bytes([0x40, len(adv_a) + len(ad)]) + adv_a + ad
    stream += build_pfbs_frame(seq, 0, 37, t_ns, BLE_ADV_AA, pdu_adv, BLE_CRC_INIT)
    seq += 1; t_ns += 420_000  # +420 us (T_IFS = 150 us after 270 us pkt)

    # 2. CONNECT_IND on Ch37
    ll_data = struct.pack("<I", conn_aa) + bytes([crc_init & 0xFF, (crc_init >> 8) & 0xFF, (crc_init >> 16) & 0xFF])
    ll_data += struct.pack("<BHHHH", 2, 8, 24, 0, 200) + chm + bytes([7 | (0 << 5)])
    pdu_conn = bytes([0xC5, 34]) + init_a + adv_a + ll_data
    stream += build_pfbs_frame(seq, 0, 37, t_ns, BLE_ADV_AA, pdu_conn, BLE_CRC_INIT)
    seq += 1; t_ns += 12_500_000  # +12.5 ms first connection event

    # 3. LL_VERSION_IND (Data Ch7)
    pdu_ver = bytes([0x03, 6, 0x0C, 0x0B]) + struct.pack("<HH", 0x0059, 0x0102)
    stream += build_pfbs_frame(seq, 1, 7, t_ns, conn_aa, pdu_ver, crc_init)
    seq += 1; t_ns += 280_000

    # 4. LL_FEATURE_REQ (Data Ch7)
    pdu_feat = bytes([0x07, 9, 0x08, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    stream += build_pfbs_frame(seq, 1, 7, t_ns, conn_aa, pdu_feat, crc_init)
    seq += 1; t_ns += 30_000_000  # +30 ms next event

    # 5. ATT Exchange MTU Request (Data Ch1)
    att_mtu_req = struct.pack("<HHBH", 3, 0x0004, 0x02, 247)
    pdu_mtu_req = bytes([0x0A, len(att_mtu_req)]) + att_mtu_req
    stream += build_pfbs_frame(seq, 1, 1, t_ns, conn_aa, pdu_mtu_req, crc_init)
    seq += 1; t_ns += 260_000

    # 6. ATT Exchange MTU Response (Data Ch1)
    att_mtu_rsp = struct.pack("<HHBH", 3, 0x0004, 0x03, 247)
    pdu_mtu_rsp = bytes([0x0E, len(att_mtu_rsp)]) + att_mtu_rsp
    stream += build_pfbs_frame(seq, 1, 1, t_ns, conn_aa, pdu_mtu_rsp, crc_init)
    seq += 1; t_ns += 30_000_000

    # 7. ATT Write Request (Data Ch8)
    att_wr = struct.pack("<HHBH", 5, 0x0004, 0x12, 0x0013) + bytes([0x01, 0x00])
    pdu_wr = bytes([0x02, len(att_wr)]) + att_wr
    stream += build_pfbs_frame(seq, 1, 8, t_ns, conn_aa, pdu_wr, crc_init)
    seq += 1; t_ns += 260_000

    # 8. ATT Handle Value Notification (Data Ch8)
    ntf_val = b"HELLO_E310"
    att_ntf = struct.pack("<HHBH", 3 + len(ntf_val), 0x0004, 0x1B, 0x0012) + ntf_val
    pdu_ntf = bytes([0x06, len(att_ntf)]) + att_ntf
    stream += build_pfbs_frame(seq, 1, 8, t_ns, conn_aa, pdu_ntf, crc_init)
    seq += 1; t_ns += 30_000_000

    # 9. Empty Data PDU (Data Ch2)
    pdu_empty = bytes([0x0D, 0])
    stream += build_pfbs_frame(seq, 1, 2, t_ns, conn_aa, pdu_empty, crc_init)
    seq += 1; t_ns += 220_000

    # 10. LE 2M ATT Handle Value Notification (Data Ch11, High-Band 2428 MHz, phy_code=2)
    ntf_2m = b"SNF8_LE_2M"
    att_2m = struct.pack("<HHBH", 3 + len(ntf_2m), 0x0004, 0x1B, 0x0012) + ntf_2m
    pdu_2m = bytes([0x0A, len(att_2m)]) + att_2m
    stream += build_pfbs_frame(seq, 1, 11, t_ns, conn_aa, pdu_2m, crc_init, phy_code=2)
    seq += 1; t_ns += 30_000_000

    # 11. LL_TERMINATE_IND (Data Ch2)
    pdu_term = bytes([0x0F, 2, 0x02, 0x13])
    stream += build_pfbs_frame(seq, 1, 2, t_ns, conn_aa, pdu_term, crc_init)

    all_air, conn_air, meta, conns = analyze_stage3_stream(bytes(stream))
    print_summary(all_air, meta, conns, show_all=True)

    pcap_path = out_prefix.with_suffix(".pcap")
    n_bt = write_ellisys_bttrp(conn_air, out_prefix.with_suffix(".bttrp"), include_crc_fail=False)
    n_pc = write_wireshark_pcap(conn_air, pcap_path, include_crc_fail=True)
    print(f"\n[Self-Test] Exported {n_bt} packets -> {out_prefix.with_suffix('.bttrp')}")
    print(f"[Self-Test] Exported {n_pc} packets -> {pcap_path}")

    bt_txt = out_prefix.with_suffix(".bttrp").read_text(encoding="utf-8")
    pcap_raw = pcap_path.read_bytes()
    has_2m_bt = "phy=2Mbps" in bt_txt
    # Scan DLT=256 packets after 24-byte global header for PHY=2M flag (0x4000 at bytes 8..9 of phdr)
    has_2m_pcap = False
    off = 24
    while off + 16 <= len(pcap_raw):
        incl_len = struct.unpack_from("<I", pcap_raw, off + 8)[0]
        rec = pcap_raw[off + 16 : off + 16 + incl_len]
        if len(rec) >= 10:
            phdr_flags = struct.unpack_from("<H", rec, 8)[0]
            if (phdr_flags & 0xC000) == 0x4000:
                has_2m_pcap = True
        off += 16 + incl_len

    ok = (
        len(all_air) == 11
        and all(p.crc_ok for p in all_air)
        and conn_aa in conns
        and conns[conn_aa].crc_ok_pkts == 9
        and conns[conn_aa].phy_summary == "1M+2M"
        and has_2m_bt
        and has_2m_pcap
    )

    # 12. Open-source upgrade tests: O(1) 1-bit CRC-24 syndrome fix, adjacent-ch dedup, LL Control state updates
    # a) 1-bit flip in PDU & 1-bit flip in CRC
    bad_ntf_pdu = bytearray(pdu_2m)
    bad_ntf_pdu[5] ^= 0x04
    ntf_crc = ble_crc24(pdu_2m, crc_init=crc_init)
    fix_pdu_res = ble_crc24_correct_1bit(bytes(bad_ntf_pdu), ntf_crc, crc_init=crc_init)
    assert fix_pdu_res is not None and fix_pdu_res[0] == pdu_2m, f"BLE 1-bit PDU CRC fix failed: {fix_pdu_res}"
    bad_ntf_crc = bytearray(ntf_crc)
    bad_ntf_crc[1] ^= 0x10
    fix_crc_res = ble_crc24_correct_1bit(pdu_2m, bytes(bad_ntf_crc), crc_init=crc_init)
    assert fix_crc_res is not None and fix_crc_res[1] == ntf_crc, f"BLE 1-bit CRC byte fix failed: {fix_crc_res}"

    # b) Adjacent-channel leakage dedup + LL_LENGTH_REQ / LL_CHANNEL_MAP_IND / LL_CONNECTION_UPDATE_IND + 1-bit recovery
    s_ext = bytearray(stream)
    # Duplicate pdu_term on adjacent channel (+20us, weaker RSSI) -> must be dropped
    s_ext += build_pfbs_frame(seq + 1, 1, 2, t_ns + 20_000, conn_aa, pdu_term, crc_init)
    s_dup_strong = build_pfbs_frame(seq, 1, 2, t_ns, conn_aa, pdu_term, crc_init)
    # LL_CHANNEL_MAP_IND (new ChM = 0x1F0000FFFF) + LL_CONNECTION_UPDATE_IND (intv=15.00ms=12) + LL_LENGTH_REQ
    pdu_chm = bytes([0x03, 8, 0x01, 0xFF, 0xFF, 0x00, 0x00, 0x1F, 20, 0])
    pdu_cup = bytes([0x03, 12, 0x00, 2, 0, 0, 12, 0, 1, 0, 200, 0, 25, 0])
    pdu_len = bytes([0x03, 9, 0x14, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08])
    s_ext2 = bytearray(stream[:-32])  # before LL_TERMINATE_IND
    s_ext2 += build_pfbs_frame(seq + 10, 1, 10, t_ns + 5_000_000, conn_aa, pdu_chm, crc_init)
    s_ext2 += build_pfbs_frame(seq + 11, 1, 12, t_ns + 10_000_000, conn_aa, pdu_cup, crc_init)
    s_ext2 += build_pfbs_frame(seq + 12, 1, 14, t_ns + 15_000_000, conn_aa, pdu_len, crc_init)
    # Inject 1-bit error into 1 Data frame (bytes(bad_ntf_pdu))
    fr_bad = bytearray(build_pfbs_frame(seq + 13, 1, 16, t_ns + 20_000_000, conn_aa, pdu_2m, crc_init))
    fr_bad[32 + 5] ^= 0x04  # flip 1 bit inside PDU payload
    s_ext2 += fr_bad
    # Adjacent channel leakage duplicate (rf_ch+1 via ble_ch=5 vs 6 -> adjacent rf_ch in mock)
    s_ext2 += build_pfbs_frame(seq + 14, 1, 11, t_ns + 20_020_000, conn_aa, pdu_len, crc_init)
    all2, _, meta2, conns2 = analyze_stage3_stream(bytes(s_ext2))
    c2 = conns2[conn_aa]
    dedup_test = deduplicate_adjacent_ble_frames([
        {"aa_val": conn_aa, "ts_ns": 1_000_000, "rf_ch": 12, "rssi_raw": 1000, "seq": 1, "pdu_bytes": pdu_2m},
        {"aa_val": conn_aa, "ts_ns": 1_020_000, "rf_ch": 13, "rssi_raw": 5000, "seq": 2, "pdu_bytes": pdu_2m},
    ])
    ok = ok and (
        c2.chm_hex == "1F0000FFFF"
        and abs(c2.interval_ms - 15.0) < 0.01
        and c2.latency == 1
        and c2.crc_corrected_pkts >= 1
        and any("MaxRx=251B/2120us" in m["details"] for m in meta2)
        and len(dedup_test) == 1 and dedup_test[0]["rssi_raw"] == 5000
    )

    print(f"[Self-Test] RESULT: {'PASS (11/11 CRC_PASS + Syndrome/Dedup/LL Verified!)' if ok else 'FAIL'}")
    return ok


def print_summary(
    all_air: List[BleAirPacket],
    meta_list: List[dict],
    conns: Dict[int, TrackedConnection],
    show_all: bool = False,
):
    n_pass = sum(1 for p in all_air if p.crc_ok)
    print("\n================ Stage 3 BLE 连接态闭环抓包解码汇总 ================")
    print(f"硬件总包数: {len(all_air)} | CRC-24 校验通过: {n_pass} | 捕获连接数: {len(conns)}")

    if conns:
        print("\n--- 已跟踪的 BLE 连接列表 ---")
        for aa, c in conns.items():
            rate = (100.0 * c.crc_ok_pkts / c.data_pkts) if c.data_pkts else 0.0
            ch_str = ", ".join(f"Ch{k:02d}:{v}" for k, v in sorted(c.ch_hist.items()))
            corr_note = f", CRC_1bit_fixed={c.crc_corrected_pkts}" if c.crc_corrected_pkts else ""
            print(
                f"  AA=0x{aa:08X} | CRCInit=0x{c.crc_init:06X} | {c.init_a} -> {c.adv_a}\n"
                f"    CSA#{2 if c.chsel else 1} | PHY={c.phy_summary} | "
                f"Intv={c.interval_ms:.2f}ms Hop={c.hop} ChM={c.chm_hex} | "
                f"DataPkts={c.data_pkts} (CRC_OK={c.crc_ok_pkts}, {rate:.1f}%{corr_note}) | "
                f"{'ENCRYPTED' if c.encrypted else 'PLAIN'}{', TERMINATED' if c.terminated else ''}\n"
                f"    Data Channels: {ch_str or '(none yet)'}"
            )

    print("\n--- 连接交互帧详情 ---")
    shown = 0
    for m in meta_list:
        if not show_all and not m["is_conn_related"]:
            continue
        if not m["crc_ok"] and not show_all:
            continue
        st = "CRC_PASS" if m["crc_ok"] else "CRC_FAIL"
        print(
            f"seq={m['seq']:04d} slot={m['slot']} [{m.get('phy', '1M')}] Ch{m['ble_ch']:02d} ({m['freq_mhz']}MHz) | "
            f"t={m['ts_us']:9.1f}us | {st} | {m['pdu_type']:24s} | {m['mac']} | "
            f"RSSI={m['rssi_dbm']}dBm | {m['details']}"
        )
        shown += 1
        if not show_all and shown >= 120:
            print(f"  ... (已省略后续帧，完整内容已导出至 Ellisys .bttrp 与 Wireshark .pcap)")
            break


def main():
    parser = argparse.ArgumentParser(
        description="Stage 3 BLE Connection Session Decoder -> Ellisys .bttrp & Wireshark .pcap"
    )
    parser.add_argument("--bin", type=str, default=None, help="Raw DDR3 DMA dump (e.g., sim_data/stage3_conn.bin)")
    parser.add_argument("--aa", action="append", default=[], help="Manual AA:CRCInit pair, e.g. 0x50655DAB:0xA1B2C3")
    parser.add_argument("--out-prefix", type=str, default="sim_data/stage3_conn", help="Output .bttrp/.pcap prefix")
    parser.add_argument("--show-all", action="store_true", help="Print all advertising + data packets")
    parser.add_argument("--self-test", action="store_true", help="Run offline 10-packet full BLE session self-test")
    args = parser.parse_args()

    out_base = Path(args.out_prefix)
    if not out_base.is_absolute():
        out_base = SCRIPT_DIR / out_base

    if args.self_test:
        ok = run_stage3_self_test(SIM_DATA_DIR / "stage3_selftest")
        raise SystemExit(0 if ok else 1)

    if not args.bin:
        parser.print_help()
        return

    manual_map: Dict[int, int] = {}
    for spec in args.aa:
        aa_s, ci_s = spec.split(":")
        manual_map[int(aa_s, 0)] = int(ci_s, 0)

    raw = Path(args.bin).read_bytes()
    all_air, conn_air, meta_list, conns = analyze_stage3_stream(raw, manual_aa_crc=manual_map)
    print_summary(all_air, meta_list, conns, show_all=args.show_all)

    n_bt = write_ellisys_bttrp(all_air, out_base.with_suffix(".bttrp"), include_crc_fail=False)
    n_pc = write_wireshark_pcap(all_air, out_base.with_suffix(".pcap"), include_crc_fail=True)
    print(f"\n[Ellisys] 全量导出 {n_bt} 个包 -> {out_base.with_suffix('.bttrp')}")
    print(f"[Wireshark] 全量导出 {n_pc} 个包 -> {out_base.with_suffix('.pcap')}")

    if conns and conn_air:
        c_prefix = out_base.parent / f"{out_base.name}_conn_only"
        n_cbt = write_ellisys_bttrp(conn_air, c_prefix.with_suffix(".bttrp"), include_crc_fail=False)
        n_cpc = write_wireshark_pcap(conn_air, c_prefix.with_suffix(".pcap"), include_crc_fail=True)
        print(f"[Ellisys] 纯连接会话导出 {n_cbt} 个包 -> {c_prefix.with_suffix('.bttrp')}  <-- 推荐直接拖进 Ellisys!")
        print(f"[Wireshark] 纯连接会话导出 {n_cpc} 个包 -> {c_prefix.with_suffix('.pcap')}")


if __name__ == "__main__":
    main()
