#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Over-the-air Bluetooth Classic (BR/EDR) + BLE Active Link & MAC/Name Scanner.

Extracts active links, both sides' MAC addresses (full 48-bit BD_ADDR from FHS /
BLE CONNECT_IND / ADV, or UAP:LAP from Classic header HEC), and device names
(from Classic LMP_name_res + Inquiry EIR, and BLE AD 0x08/0x09).

Usage (offline on any saved capture):
    python bt_air_link_scanner.py --bin sim_data/20261224_170834-171139/V27_xiaomi.bin

Live over-the-air scan (single command via bt_live_udp_receiver.py):
    python bt_live_udp_receiver.py --board-ip 192.168.1.10 --bind-ip 192.168.1.100 --scan-links
"""

import argparse
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from analyze_ble_ila import BLE_ADV_AA, BLE_CRC_INIT, ble_crc24
from ble_sniffer_stage3_host import fmt_mac_le, unpack_pfbs_raw
from bt_bredr_decoder import (
    BT_GIAC_LAP,
    BT_LIAC_LAP,
    bytes_to_bits_lsb,
    decode_fhs_payload,
    parse_dualmode_stream,
)


def _fmt_bd_addr(lap: int, uap: Optional[int] = None, nap: Optional[int] = None) -> str:
    l2 = (lap >> 16) & 0xFF
    l1 = (lap >> 8) & 0xFF
    l0 = lap & 0xFF
    u_s = f"{uap & 0xFF:02X}" if uap is not None else "??"
    n_s = f"{(nap >> 8) & 0xFF:02X}:{nap & 0xFF:02X}" if nap is not None else "??:??"
    return f"{n_s}:{u_s}:{l2:02X}:{l1:02X}:{l0:02X}"


def _parse_ad_name(ad_bytes: bytes) -> Optional[str]:
    """Extract Complete (0x09) or Shortened (0x08) Local Name from EIR / BLE AD data."""
    pos = 0
    n = len(ad_bytes)
    short_name: Optional[str] = None
    while pos < n:
        length = ad_bytes[pos]
        if length == 0:
            break
        if pos + 1 + length > n:
            break
        ad_type = ad_bytes[pos + 1]
        val = ad_bytes[pos + 2 : pos + 1 + length]
        pos += 1 + length
        if ad_type in (0x09, 0x08) and val:
            txt = val.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            if txt:
                if ad_type == 0x09:
                    return txt
                if short_name is None:
                    short_name = txt
    return short_name


def _extract_lmp_name_res(pkt: dict) -> Optional[Tuple[int, int, int, bytes]]:
    """
    Parse LMP_name_res (opcode=2) from a CRC-valid BR/EDR ACL packet.
    Returns (tid, name_offset, name_length, name_fragment) or None.
      - tid == 0: Central initiated LMP_name_req -> responder is Peripheral (Slave).
      - tid == 1: Peripheral initiated LMP_name_req -> responder is Central (Master).
    """
    if not (pkt.get("hec_ok") and pkt.get("crc_ok")):
        return None
    pay = pkt.get("payload_bytes", b"")
    if not pay:
        return None
    rate_code = pkt.get("rate_code", 0)
    hdr_len = 2 if rate_code in (1, 2) or pkt.get("pkt_type_id") in (0xA, 0xB, 0xE, 0xF) else 1
    if len(pay) <= hdr_len:
        return None
    if (pay[0] & 0x03) != 3:  # LLID=3 (LMP)
        return None
    pay_len = (int.from_bytes(pay[:hdr_len], "little") >> 3) & (0x1F if hdr_len == 1 else 0x1FF)
    body = pay[hdr_len : hdr_len + pay_len]
    if len(body) < 4:
        return None
    opcode = (body[0] >> 1) & 0x7F
    if opcode != 2:  # LMP_name_res
        return None
    tid = body[0] & 1
    name_offset = body[1]
    name_length = body[2]
    frag = body[3:17]
    if name_length == 0 or name_offset >= name_length or name_length > 248:
        return None
    return tid, name_offset, name_length, frag


class _NameReassembler:
    """Reassembles multi-fragment 14-byte LMP_name_res UTF-8 device names."""

    def __init__(self) -> None:
        self._buf: Dict[int, bytearray] = {}
        self._best_len: int = 0

    def add(self, offset: int, total_len: int, frag: bytes) -> None:
        if total_len <= 0 or total_len > 248 or offset >= total_len:
            return
        if total_len not in self._buf:
            self._buf[total_len] = bytearray(total_len)
        buf = self._buf[total_len]
        take = min(len(frag), total_len - offset)
        if take > 0:
            buf[offset : offset + take] = frag[:take]
        if total_len > self._best_len:
            self._best_len = total_len

    def decode(self) -> Optional[str]:
        if not self._buf:
            return None
        # Prefer buffer with the most non-zero bytes (complete name over partial)
        best_txt: Optional[str] = None
        best_score = -1
        for total_len, raw in self._buf.items():
            trimmed = bytes(raw).split(b"\x00", 1)[0]
            if not trimmed:
                continue
            txt = trimmed.decode("utf-8", errors="replace").strip()
            # Filter out unprintable garbage
            printable = sum(1 for ch in txt if ch.isprintable())
            if not txt or printable < max(1, int(0.8 * len(txt))):
                continue
            score = len(trimmed) + (100 if len(trimmed) >= total_len - 1 else 0)
            if score > best_score:
                best_score = score
                best_txt = txt
        return best_txt


def _rssi_dbm_from_raw(rssi_raw: int) -> int:
    # Keep consistent with ble_sniffer_stage3_host / bt_bredr_decoder display convention
    if rssi_raw <= 0:
        return -100
    import math
    return max(-100, min(-5, int(round(20.0 * math.log10(rssi_raw / 32768.0)))))


def analyze_air_links(
    br_pkts: List[dict],
    ble_raw: bytes = b"",
    min_classic_hec: int = 3,
    min_ble_data_pkts: int = 5,
) -> dict:
    """
    Analyze decoded Classic BR/EDR packets + raw PFBS BLE bytes into:
      - classic_links: list of active Classic links (with both sides' MACs & names if seen)
      - classic_inquiry: list of Inquiry-only discoverable devices
      - ble_links: list of active BLE connections (with InitA/AdvA MACs & names if seen)
      - ble_advertisers: list of BLE advertising devices (with MACs & names)
      - duration_s: capture span in seconds
    """
    ts_min: Optional[int] = None
    ts_max: Optional[int] = None

    def _note_ts(ts: int) -> None:
        nonlocal ts_min, ts_max
        if ts <= 0:
            return
        if ts_min is None or ts < ts_min:
            ts_min = ts
        if ts_max is None or ts > ts_max:
            ts_max = ts

    # ------------------------------------------------------------------
    # 1. Classic BR/EDR device stats, FHS peer edges, EIR & LMP names
    # ------------------------------------------------------------------
    dev_info: Dict[int, dict] = {}

    def _dev(lap: int) -> dict:
        lap &= 0xFFFFFF
        d = dev_info.get(lap)
        if d is None:
            d = {
                "lap": lap,
                "uap": None,
                "nap": None,
                "cod": None,
                "name_reasm": _NameReassembler(),
                "eir_name": None,
                "hec_pkts": 0,
                "id_pkts": 0,
                "rssi_sum": 0.0,
                "rssi_cnt": 0,
                "rssi_max": -999,
                "channels": set(),
                "fhs_seen": False,
                "inquiry_only": False,
            }
            dev_info[lap] = d
        return d

    # Edge evidence between two LAPs: edge[(min_lap, max_lap)] -> {"fhs_count", "last_central", "roles": set}
    peer_edges: Dict[Tuple[int, int], dict] = {}
    # Peer names learned from LMP_name_res(tid=0) on master_lap (before/without knowing peer LAP)
    peer_name_by_master: Dict[int, _NameReassembler] = {}
    # Inquiry devices seen only via GIAC/LIAC FHS
    inquiry_laps: Set[int] = set()
    # Track last GIAC/LIAC FHS for matching immediate EIR packet (<= 3 ms)
    pending_eir: Optional[Tuple[int, int]] = None  # (ts_ns, fhs_lap)

    sorted_br = sorted(br_pkts, key=lambda x: x.get("ts_ns", 0))
    for p in sorted_br:
        ts = int(p.get("ts_ns", 0))
        _note_ts(ts)
        pkt_lap = int(p.get("lap", 0)) & 0xFFFFFF
        is_iac = pkt_lap in (BT_GIAC_LAP, BT_LIAC_LAP)
        rf_ch = int(p.get("rf_ch", -1))
        rssi = p.get("rssi_dbm")

        # Match immediate EIR packet following an Inquiry FHS with eir=1
        if is_iac and pending_eir is not None:
            eir_ts, eir_lap = pending_eir
            if 0 <= (ts - eir_ts) <= 3_500_000 and p.get("hec_ok") and p.get("crc_ok") and p.get("pkt_type_id") != 0x2:
                pay = p.get("payload_bytes", b"")
                if len(pay) > 2:
                    hdr_len = 2 if p.get("pkt_type_id") in (0xA, 0xB, 0xE, 0xF) else 1
                    nm = _parse_ad_name(pay[hdr_len:])
                    if nm:
                        _dev(eir_lap)["eir_name"] = nm
                pending_eir = None
            elif (ts - eir_ts) > 3_500_000:
                pending_eir = None

        # Check FHS packet (Page FHS, Role-Switch FHS, or Inquiry FHS)
        if p.get("hec_ok") and p.get("crc_ok") and p.get("pkt_type_id") == 0x2:
            pb = p.get("payload_bytes", b"")
            if len(pb) == 18:
                finfo = decode_fhs_payload(bytes_to_bits_lsb(pb))
                f_lap = finfo["lap"] & 0xFFFFFF
                f_uap = finfo["uap"] & 0xFF
                f_nap = finfo["nap"] & 0xFFFF
                if f_lap not in (BT_GIAC_LAP, BT_LIAC_LAP):
                    fd = _dev(f_lap)
                    fd["uap"] = f_uap
                    fd["nap"] = f_nap
                    fd["cod"] = finfo["cod"]
                    fd["fhs_seen"] = True
                    if rssi is not None:
                        fd["rssi_sum"] += float(rssi)
                        fd["rssi_cnt"] += 1
                        if rssi > fd["rssi_max"]:
                            fd["rssi_max"] = int(rssi)
                    if is_iac:
                        inquiry_laps.add(f_lap)
                        if finfo.get("eir"):
                            pending_eir = (ts, f_lap)
                    elif pkt_lap != f_lap:
                        # Direct link proof: Master (f_lap, full 48-bit MAC) <-> Peer (pkt_lap)
                        _dev(pkt_lap)
                        ekey = (min(f_lap, pkt_lap), max(f_lap, pkt_lap))
                        edge = peer_edges.setdefault(ekey, {"fhs_count": 0, "central": f_lap, "peer": pkt_lap})
                        edge["fhs_count"] += 1
                        edge["central"] = f_lap
                        edge["peer"] = pkt_lap

        if is_iac:
            continue

        d = _dev(pkt_lap)
        if p.get("is_id_pkt"):
            d["id_pkts"] += 1
            if rssi is not None:
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = int(rssi)
            continue

        if p.get("hec_ok"):
            d["hec_pkts"] += 1
            if p.get("uap") is not None and d["uap"] is None:
                d["uap"] = int(p["uap"]) & 0xFF
            if 0 <= rf_ch <= 78:
                d["channels"].add(rf_ch)
            if rssi is not None:
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = int(rssi)

            # Extract LMP_name_res (opcode=2)
            lmp_nm = _extract_lmp_name_res(p)
            if lmp_nm is not None:
                tid, off, tlen, frag = lmp_nm
                if tid == 1:
                    # Peripheral initiated -> Central (pkt_lap) replied with its own name
                    d["name_reasm"].add(off, tlen, frag)
                else:
                    # Central initiated -> Peripheral replied with Peripheral's name
                    peer_name_by_master.setdefault(pkt_lap, _NameReassembler()).add(off, tlen, frag)

    # Propagate peer names (LMP_name_res tid=0) onto known peer LAPs when a master has a unique peer
    peers_of: Dict[int, Set[int]] = {}
    for la, lb in peer_edges:
        peers_of.setdefault(la, set()).add(lb)
        peers_of.setdefault(lb, set()).add(la)

    def _dev_name(lap: int) -> Optional[str]:
        d = dev_info.get(lap)
        if not d:
            return None
        return d["name_reasm"].decode() or d["eir_name"]

    for m_lap, reasm in peer_name_by_master.items():
        pname = reasm.decode()
        if not pname:
            continue
        ps = peers_of.get(m_lap, set())
        if len(ps) == 1:
            peer_lap = next(iter(ps))
            pd = _dev(peer_lap)
            if not _dev_name(peer_lap):
                pd["eir_name"] = pname

    # Build Classic active links list:
    # 1) All paired edges from FHS (Page or Role Switch)
    classic_links: List[dict] = []
    linked_laps: Set[int] = set()
    for (la, lb), edge in peer_edges.items():
        da = _dev(la)
        db = _dev(lb)
        tot_hec = da["hec_pkts"] + db["hec_pkts"]
        tot_id = da["id_pkts"] + db["id_pkts"]
        if tot_hec == 0 and tot_id == 0 and edge["fhs_count"] == 0:
            continue
        linked_laps.add(la)
        linked_laps.add(lb)
        # Put the most recent Central first (or the side with more packets)
        c_lap = edge.get("central", la)
        p_lap = lb if c_lap == la else la
        dc, dp = _dev(c_lap), _dev(p_lap)
        rssi_cnt = dc["rssi_cnt"] + dp["rssi_cnt"]
        rssi_avg = round((dc["rssi_sum"] + dp["rssi_sum"]) / rssi_cnt, 1) if rssi_cnt else None
        rssi_max = max(dc["rssi_max"], dp["rssi_max"])
        if rssi_max <= -900:
            rssi_max = None
        ch_cnt = len(dc["channels"] | dp["channels"])
        full_c = dc["nap"] is not None and dc["uap"] is not None
        full_p = dp["nap"] is not None and dp["uap"] is not None
        if full_c and full_p:
            mac_status = "双方完整48-bit MAC (via FHS)"
        elif full_c or full_p:
            mac_status = "单方完整MAC + 对端LAP (再触发Role Switch/反向FHS可补全对端NAP)"
        else:
            mac_status = "UAP:LAP"
        classic_links.append({
            "a_lap": c_lap,
            "a_uap": dc["uap"],
            "a_nap": dc["nap"],
            "a_mac": _fmt_bd_addr(c_lap, dc["uap"], dc["nap"]),
            "a_name": _dev_name(c_lap),
            "b_lap": p_lap,
            "b_uap": dp["uap"],
            "b_nap": dp["nap"],
            "b_mac": _fmt_bd_addr(p_lap, dp["uap"], dp["nap"]),
            "b_name": _dev_name(p_lap),
            "pkts": tot_hec,
            "id_pkts": tot_id,
            "channels": ch_cnt,
            "rssi_avg": rssi_avg,
            "rssi_max": rssi_max,
            "both_full_mac": bool(full_c and full_p),
            "mac_status": mac_status,
            "paired": True,
        })

    # 2) Active solo Classic Master LAPs (traffic observed, but no FHS linking peer yet)
    for lap, d in dev_info.items():
        if lap in linked_laps:
            continue
        if d["hec_pkts"] < min_classic_hec:
            continue
        rssi_avg = round(d["rssi_sum"] / d["rssi_cnt"], 1) if d["rssi_cnt"] else None
        rssi_max = d["rssi_max"] if d["rssi_max"] > -900 else None
        p_name = peer_name_by_master[lap].decode() if lap in peer_name_by_master else None
        full_a = d["nap"] is not None and d["uap"] is not None
        mac_status = (
            "Master完整MAC, 对端未知 (断开重连/配对可暴露对端)"
            if full_a
            else "仅Master UAP:LAP (断开重连/配对可补全NAP与对端MAC)"
        )
        classic_links.append({
            "a_lap": lap,
            "a_uap": d["uap"],
            "a_nap": d["nap"],
            "a_mac": _fmt_bd_addr(lap, d["uap"], d["nap"]),
            "a_name": _dev_name(lap),
            "b_lap": None,
            "b_uap": None,
            "b_nap": None,
            "b_mac": None,
            "b_name": p_name,
            "pkts": d["hec_pkts"],
            "id_pkts": d["id_pkts"],
            "channels": len(d["channels"]),
            "rssi_avg": rssi_avg,
            "rssi_max": rssi_max,
            "both_full_mac": False,
            "mac_status": mac_status,
            "paired": False,
        })

    classic_links.sort(key=lambda x: (1 if x["paired"] else 0, x["pkts"], x["id_pkts"]), reverse=True)

    # 3) Standalone Inquiry-discovered devices (not already shown in an active link)
    shown_laps = {x["a_lap"] for x in classic_links} | {x["b_lap"] for x in classic_links if x["b_lap"] is not None}
    classic_inquiry: List[dict] = []
    for lap in sorted(inquiry_laps):
        if lap in shown_laps:
            continue
        d = _dev(lap)
        rssi_avg = round(d["rssi_sum"] / d["rssi_cnt"], 1) if d["rssi_cnt"] else None
        classic_inquiry.append({
            "lap": lap,
            "mac": _fmt_bd_addr(lap, d["uap"], d["nap"]),
            "name": _dev_name(lap),
            "cod": d["cod"],
            "rssi_avg": rssi_avg,
        })

    # ------------------------------------------------------------------
    # 2. BLE Active Links (CONNECT_IND + Data AA) & Advertising Devices
    # ------------------------------------------------------------------
    ble_adv_map: Dict[str, dict] = {}
    ble_conn_by_aa: Dict[int, dict] = {}
    ble_data_stats: Dict[int, dict] = {}

    if ble_raw:
        ble_frames = unpack_pfbs_raw(ble_raw)
        for fr in ble_frames:
            _note_ts(int(fr["ts_ns"]))
            aa = int(fr["aa_val"])
            pdu = fr["pdu_bytes"]
            rx_crc = fr["rx_crc"]
            rssi_dbm = _rssi_dbm_from_raw(int(fr["rssi_raw"]))
            if aa == BLE_ADV_AA:
                if len(pdu) < 8:
                    continue
                if ble_crc24(pdu, crc_init=BLE_CRC_INIT) != rx_crc:
                    continue
                pdu_type = pdu[0] & 0x0F
                tx_add = bool((pdu[0] >> 6) & 1)
                rx_add = bool((pdu[0] >> 7) & 1)
                if pdu_type == 0x05 and len(pdu) >= 36 and pdu[1] == 34:
                    init_a = fmt_mac_le(pdu[2:8], tx_add)
                    adv_a = fmt_mac_le(pdu[8:14], rx_add)
                    conn_aa = struct.unpack_from("<I", pdu, 14)[0]
                    entry = ble_conn_by_aa.setdefault(conn_aa, {
                        "aa": conn_aa,
                        "init_a": init_a,
                        "adv_a": adv_a,
                        "pkts": 0,
                        "rssi_sum": 0.0,
                        "rssi_cnt": 0,
                        "rssi_max": -999,
                    })
                    entry["init_a"] = init_a
                    entry["adv_a"] = adv_a
                    entry["rssi_sum"] += float(rssi_dbm)
                    entry["rssi_cnt"] += 1
                    entry["rssi_max"] = max(entry["rssi_max"], rssi_dbm)
                elif pdu_type in (0x00, 0x01, 0x02, 0x04, 0x06):
                    adv_a = fmt_mac_le(pdu[2:8], tx_add)
                    ad = ble_adv_map.setdefault(adv_a, {
                        "mac": adv_a,
                        "name": None,
                        "pkts": 0,
                        "rssi_sum": 0.0,
                        "rssi_cnt": 0,
                        "rssi_max": -999,
                    })
                    ad["pkts"] += 1
                    ad["rssi_sum"] += float(rssi_dbm)
                    ad["rssi_cnt"] += 1
                    ad["rssi_max"] = max(ad["rssi_max"], rssi_dbm)
                    if pdu_type in (0x00, 0x02, 0x04, 0x06) and len(pdu) > 8:
                        nm = _parse_ad_name(pdu[8:])
                        if nm and (ad["name"] is None or len(nm) > len(ad["name"])):
                            ad["name"] = nm
            else:
                st = ble_data_stats.setdefault(aa, {"pkts": 0, "rssi_sum": 0.0, "rssi_cnt": 0, "rssi_max": -999})
                st["pkts"] += 1
                st["rssi_sum"] += float(rssi_dbm)
                st["rssi_cnt"] += 1
                st["rssi_max"] = max(st["rssi_max"], rssi_dbm)

    ble_links: List[dict] = []
    for aa, info in ble_conn_by_aa.items():
        st = ble_data_stats.get(aa)
        pkts = st["pkts"] if st else 0
        rcnt = info["rssi_cnt"] + (st["rssi_cnt"] if st else 0)
        rsum = info["rssi_sum"] + (st["rssi_sum"] if st else 0.0)
        rmax = max(info["rssi_max"], st["rssi_max"] if st else -999)
        ble_links.append({
            "aa": aa,
            "init_a": info["init_a"],
            "init_name": ble_adv_map.get(info["init_a"], {}).get("name"),
            "adv_a": info["adv_a"],
            "adv_name": ble_adv_map.get(info["adv_a"], {}).get("name"),
            "pkts": pkts,
            "rssi_avg": round(rsum / rcnt, 1) if rcnt else None,
            "rssi_max": rmax if rmax > -900 else None,
            "has_connect_ind": True,
        })
    for aa, st in ble_data_stats.items():
        if aa in ble_conn_by_aa or st["pkts"] < min_ble_data_pkts:
            continue
        ble_links.append({
            "aa": aa,
            "init_a": None,
            "init_name": None,
            "adv_a": None,
            "adv_name": None,
            "pkts": st["pkts"],
            "rssi_avg": round(st["rssi_sum"] / st["rssi_cnt"], 1) if st["rssi_cnt"] else None,
            "rssi_max": st["rssi_max"] if st["rssi_max"] > -900 else None,
            "has_connect_ind": False,
        })
    ble_links.sort(key=lambda x: (1 if x["has_connect_ind"] else 0, x["pkts"]), reverse=True)

    ble_advertisers = []
    for ad in ble_adv_map.values():
        ble_advertisers.append({
            "mac": ad["mac"],
            "name": ad["name"],
            "pkts": ad["pkts"],
            "rssi_avg": round(ad["rssi_sum"] / ad["rssi_cnt"], 1) if ad["rssi_cnt"] else None,
            "rssi_max": ad["rssi_max"] if ad["rssi_max"] > -900 else None,
        })
    ble_advertisers.sort(key=lambda x: (1 if x["name"] else 0, x["pkts"]), reverse=True)

    duration_s = ((ts_max - ts_min) / 1e9) if (ts_min is not None and ts_max is not None and ts_max >= ts_min) else 0.0
    return {
        "duration_s": duration_s,
        "classic_links": classic_links,
        "classic_inquiry": classic_inquiry,
        "ble_links": ble_links,
        "ble_advertisers": ble_advertisers,
    }


def format_air_links_report(report: dict, max_ble_adv: int = 15) -> str:
    """Format analyze_air_links() result as a concise, human-readable table."""
    lines: List[str] = []
    dur = report.get("duration_s", 0.0)
    lines.append(f"\n================ 空口活跃链路扫描结果 ({dur:.1f} s) ================")

    clinks = report.get("classic_links", [])
    lines.append(f"[Classic BR/EDR 活跃链路] (共 {len(clinks)} 条)")
    if not clinks:
        lines.append("  (未检测到有效 Classic BR/EDR 链路；可延长扫描时间或在目标设备触发重连/播放)")
    for idx, lk in enumerate(clinks, 1):
        a_nm = f' ("{lk["a_name"]}")' if lk.get("a_name") else ""
        b_mac = lk["b_mac"] if lk.get("b_mac") else "未知对端MAC"
        b_nm = f' ("{lk["b_name"]}")' if lk.get("b_name") else ""
        rssi_s = (
            f"RSSI={lk['rssi_avg']:.0f} dBm (peak {lk['rssi_max']} dBm)"
            if lk.get("rssi_avg") is not None
            else "RSSI=N/A"
        )
        lines.append(f"  #{idx}  {lk['a_mac']}{a_nm}  <-->  {b_mac}{b_nm}")
        lines.append(
            f"       pkts={lk['pkts']} (ID={lk['id_pkts']}) | ch={lk['channels']}/79 | {rssi_s} | {lk['mac_status']}"
        )
        if lk.get("both_full_mac"):
            lines.append(f"       精准抓包: --pair {lk['a_mac']} {lk['b_mac']}")
        else:
            u_opt = f" --track-uap {lk['a_uap']:02X}" if lk.get("a_uap") is not None else ""
            lines.append(f"       单链跟踪: --track-lap {lk['a_lap']:06X}{u_opt}")

    inq = report.get("classic_inquiry", [])
    if inq:
        lines.append(f"\n[Classic Inquiry / 可发现设备] (共 {len(inq)} 台)")
        for dev in inq:
            nm = f' "{dev["name"]}"' if dev.get("name") else ""
            cod_s = f" CoD=0x{dev['cod']:06X}" if dev.get("cod") is not None else ""
            rssi_s = f" RSSI={dev['rssi_avg']:.0f} dBm" if dev.get("rssi_avg") is not None else ""
            lines.append(f"  - {dev['mac']}{nm}{cod_s}{rssi_s}")

    blinks = report.get("ble_links", [])
    if blinks:
        lines.append(f"\n[BLE 活跃链路] (共 {len(blinks)} 条)")
        for idx, blk in enumerate(blinks, 1):
            rssi_s = f"RSSI={blk['rssi_avg']:.0f} dBm" if blk.get("rssi_avg") is not None else "RSSI=N/A"
            if blk.get("has_connect_ind"):
                inm = f' ("{blk["init_name"]}")' if blk.get("init_name") else ""
                anm = f' ("{blk["adv_name"]}")' if blk.get("adv_name") else ""
                lines.append(f"  #{idx}  {blk['init_a']}{inm}  <-->  {blk['adv_a']}{anm}")
                lines.append(f"       AA=0x{blk['aa']:08X} | data_pkts={blk['pkts']} | {rssi_s}")
            else:
                lines.append(
                    f"  #{idx}  AA=0x{blk['aa']:08X} (已连接存量BLE链路，未抓到CONNECT_IND) | "
                    f"data_pkts={blk['pkts']} | {rssi_s}"
                )

    badv = report.get("ble_advertisers", [])
    if badv:
        named = [x for x in badv if x.get("name")]
        show_list = named[:max_ble_adv] if named else badv[:max_ble_adv]
        tag = f"带设备名 {len(named)} 台 / " if named else ""
        lines.append(f"\n[BLE 广播设备] ({tag}总计 {len(badv)} 台，显示前 {len(show_list)} 台)")
        for ad in show_list:
            nm = f' "{ad["name"]}"' if ad.get("name") else ""
            rssi_s = f" RSSI={ad['rssi_avg']:.0f} dBm" if ad.get("rssi_avg") is not None else ""
            lines.append(f"  - {ad['mac']}{nm}  pkts={ad['pkts']}{rssi_s}")

    lines.append("=================================================================")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze active Classic BR/EDR & BLE links (MACs + Device Names) from a captured .bin file"
    )
    parser.add_argument("--bin", type=str, required=True, help="Path to captured .bin stream")
    parser.add_argument("--min-classic-hec", type=int, default=3, help="Minimum HEC-valid packets for solo Classic LAP")
    parser.add_argument("--max-ble-adv", type=int, default=15, help="Max BLE advertisers to display")
    args = parser.parse_args()

    bin_path = Path(args.bin)
    if not bin_path.exists():
        print(f"[ERROR] File not found: {bin_path}")
        return 1
    raw = bin_path.read_bytes()
    br_pkts, ble_raw = parse_dualmode_stream(raw, verbose=False)
    rep = analyze_air_links(br_pkts, ble_raw, min_classic_hec=args.min_classic_hec)
    print(format_air_links_report(rep, max_ble_adv=args.max_ble_adv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
