#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Over-the-air Bluetooth Classic (BR/EDR) + BLE Active Link & MAC/Name Scanner.

Supports both:
  1) Real-time live link discovery & updating (`LiveAirLinkTracker`, used by
     `bt_live_udp_receiver.py --scan-links`)
  2) Offline analysis on any saved `.bin` capture (`analyze_air_links` / CLI `--bin`)

Extracts active links, both sides' MAC addresses (full 48-bit BD_ADDR from FHS /
BLE CONNECT_IND / ADV, or UAP:LAP from Classic header HEC), and device names
(from Classic LMP_name_res + Inquiry EIR, and BLE AD 0x08/0x09).
"""

import argparse
import ctypes
import math
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import numpy as np

from analyze_ble_ila import BLE_ADV_AA, BLE_CRC_INIT, ble_crc24
from ble_sniffer_stage3_host import fmt_mac_le, unpack_pfbs_raw
from bt_bredr_decoder import (
    BT_GIAC_LAP,
    BT_LIAC_LAP,
    auto_recover_uap_and_clk,
    bt_whiten,
    bytes_to_bits_lsb,
    decode_fhs_payload,
    decode_pfbr_frame,
    fec13_decode,
    parse_dualmode_stream,
    reverse_uap_from_hec,
)


def enable_windows_ansi() -> bool:
    """Enable ANSI VT100 escape sequences on Windows console if stdout is a TTY."""
    if not sys.stdout.isatty():
        return False
    if sys.platform != "win32":
        return True
    try:
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if not (mode.value & 0x0004):  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            if not k32.SetConsoleMode(handle, mode.value | 0x0004):
                return False
        return True
    except Exception:
        return False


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

    def add(self, offset: int, total_len: int, frag: bytes) -> bool:
        """Add a fragment; returns True if the decoded name changed."""
        if total_len <= 0 or total_len > 248 or offset >= total_len:
            return False
        prev = self.decode()
        if total_len not in self._buf:
            self._buf[total_len] = bytearray(total_len)
        buf = self._buf[total_len]
        take = min(len(frag), total_len - offset)
        if take > 0:
            buf[offset : offset + take] = frag[:take]
        if total_len > self._best_len:
            self._best_len = total_len
        return self.decode() != prev

    def decode(self) -> Optional[str]:
        if not self._buf:
            return None
        best_txt: Optional[str] = None
        best_score = -1
        for total_len, raw in self._buf.items():
            trimmed = bytes(raw).split(b"\x00", 1)[0]
            if not trimmed:
                continue
            txt = trimmed.decode("utf-8", errors="replace").strip()
            printable = sum(1 for ch in txt if ch.isprintable())
            if not txt or printable < max(1, int(0.8 * len(txt))):
                continue
            score = len(trimmed) + (100 if len(trimmed) >= total_len - 1 else 0)
            if score > best_score:
                best_score = score
                best_txt = txt
        return best_txt


def _rssi_dbm_from_raw(rssi_raw: int) -> int:
    if rssi_raw <= 0:
        return -110
    return int(round(20.0 * math.log10(max(rssi_raw * 2.0, 1.0) / 32768.0) - 20.0))


class LiveAirLinkTracker:
    """
    Incremental real-time Classic BR/EDR + BLE link, MAC, and device-name extractor.

    Decodes FHS (including on previously-unseen Paged Slave DACs via 4-seed FHS check
    + 34-bit BCH parity + 16-bit CRC), incremental UAP recovery per active LAP,
    multi-fragment LMP_name_res, Inquiry EIR, and BLE ADV/CONNECT_IND on the fly.
    """

    def __init__(
        self,
        uap_map: Optional[Dict[int, int]] = None,
        min_classic_hec: int = 3,
        min_ble_data_pkts: int = 5,
    ) -> None:
        self.min_classic_hec = min_classic_hec
        self.min_ble_data_pkts = min_ble_data_pkts
        self.uap_by_lap: Dict[int, int] = {BT_GIAC_LAP: 0x00, BT_LIAC_LAP: 0x00}
        if uap_map:
            for k, v in uap_map.items():
                self.uap_by_lap[k & 0xFFFFFF] = v & 0xFF
        self.clk_lock: Dict[int, Tuple[int, int, int]] = {}
        self._probe_bufs: Dict[int, List[dict]] = {}
        self._last_probe_ts: Dict[int, int] = {}

        # Precompute 64-seed 18-bit whitening table & 4-seed type lookup tables
        self._wtab18 = [bt_whiten(np.zeros(18, dtype=np.int32), c) for c in range(64)]
        self._fhs_seeds: List[List[int]] = [[] for _ in range(16)]
        self._dm1_seeds: List[List[int]] = [[] for _ in range(16)]
        for ck in range(64):
            w_type = sum(int(self._wtab18[ck][3 + i]) << i for i in range(4))
            self._fhs_seeds[w_type ^ 0x2].append(ck)
            self._dm1_seeds[w_type ^ 0x3].append(ck)

        self.ts_min: Optional[int] = None
        self.ts_max: Optional[int] = None
        self.dev_info: Dict[int, dict] = {}
        self.peer_edges: Dict[Tuple[int, int], dict] = {}
        self.peer_name_by_master: Dict[int, _NameReassembler] = {}
        self.inquiry_laps: Set[int] = set()
        self._pending_eir: Optional[Tuple[int, int]] = None
        self.ble_adv_map: Dict[str, dict] = {}
        self.ble_conn_by_aa: Dict[int, dict] = {}
        self.ble_data_stats: Dict[int, dict] = {}
        self.version: int = 0
        # Incremental non-scrolling event queue + dedup state
        self._events: List[str] = []
        self._emitted_solo_laps: Set[int] = set()
        self._emitted_edge_sig: Dict[Tuple[int, int], Tuple[str, str]] = {}
        self._emitted_dev_name: Dict[int, str] = {}
        self._emitted_peer_name: Dict[int, str] = {}
        self._emitted_inq_sig: Dict[int, Tuple[str, Optional[str]]] = {}
        self._emitted_ble_conn: Set[int] = set()
        self._emitted_ble_data: Set[int] = set()
        self._emitted_ble_adv_name: Dict[str, str] = {}

    def _emit_classic_updates(self) -> None:
        """Emit concise one-line discovery events whenever links, MACs, or names appear/upgrade."""
        # 1) Paired Classic links (FHS)
        peers_of: Dict[int, Set[int]] = {}
        for la, lb in self.peer_edges:
            peers_of.setdefault(la, set()).add(lb)
            peers_of.setdefault(lb, set()).add(la)

        for ekey, edge in self.peer_edges.items():
            c_lap = edge.get("central", ekey[0])
            p_lap = ekey[1] if c_lap == ekey[0] else ekey[0]
            dc, dp = self._dev(c_lap), self._dev(p_lap)
            c_mac = _fmt_bd_addr(c_lap, dc["uap"], dc["nap"])
            p_mac = _fmt_bd_addr(p_lap, dp["uap"], dp["nap"])
            sig = tuple(sorted((c_mac, p_mac)))
            if self._emitted_edge_sig.get(ekey) != sig:
                self._emitted_edge_sig[ekey] = sig
                both_full = (
                    dc["nap"] is not None and dc["uap"] is not None
                    and dp["nap"] is not None and dp["uap"] is not None
                )
                tag = "Classic 双方MAC" if both_full else "Classic 链路配对"
                hint = f"  |  --pair {c_mac} {p_mac}" if both_full else ""
                self._events.append(f"[{tag}]  {c_mac}  <-->  {p_mac}{hint}")

        # 2) Solo Classic active LAPs (not yet paired via FHS)
        paired_laps = set(peers_of.keys())
        for lap, d in self.dev_info.items():
            if lap in paired_laps or lap in self._emitted_solo_laps:
                continue
            if d["hec_pkts"] >= self.min_classic_hec:
                self._emitted_solo_laps.add(lap)
                mac = _fmt_bd_addr(lap, d["uap"], d["nap"])
                rssi_s = f"RSSI={d['rssi_sum']/d['rssi_cnt']:.0f} dBm" if d["rssi_cnt"] else "RSSI=N/A"
                u_opt = f" --track-uap {d['uap']:02X}" if d["uap"] is not None else ""
                self._events.append(
                    f"[Classic 活跃链路]  {mac}  ({rssi_s})  |  --track-lap {lap:06X}{u_opt}"
                )

        # 3) Classic device names (direct + propagated peer names)
        for lap, d in self.dev_info.items():
            nm = self._dev_name(lap)
            if nm and self._emitted_dev_name.get(lap) != nm:
                self._emitted_dev_name[lap] = nm
                mac = _fmt_bd_addr(lap, d["uap"], d["nap"])
                self._events.append(f'[Classic 设备名]    {mac} = "{nm}"')

        for m_lap, reasm in self.peer_name_by_master.items():
            pname = reasm.decode()
            if not pname:
                continue
            ps = peers_of.get(m_lap, set())
            if len(ps) == 1:
                peer_lap = next(iter(ps))
                if not self._dev_name(peer_lap) and self._emitted_dev_name.get(peer_lap) != pname:
                    self._emitted_dev_name[peer_lap] = pname
                    pd = self._dev(peer_lap)
                    mac = _fmt_bd_addr(peer_lap, pd["uap"], pd["nap"])
                    self._events.append(f'[Classic 设备名]    {mac} = "{pname}"')
            elif self._emitted_peer_name.get(m_lap) != pname:
                self._emitted_peer_name[m_lap] = pname
                md = self._dev(m_lap)
                m_mac = _fmt_bd_addr(m_lap, md["uap"], md["nap"])
                self._events.append(f'[Classic 对端名]    {m_mac} 的对端 = "{pname}"')

        # 4) Standalone Inquiry devices
        for lap in self.inquiry_laps:
            if lap in paired_laps or lap in self._emitted_solo_laps:
                continue
            d = self._dev(lap)
            mac = _fmt_bd_addr(lap, d["uap"], d["nap"])
            nm = self._dev_name(lap)
            sig = (mac, nm)
            if self._emitted_inq_sig.get(lap) != sig:
                self._emitted_inq_sig[lap] = sig
                nm_s = f' "{nm}"' if nm else ""
                cod_s = f" CoD=0x{d['cod']:06X}" if d["cod"] is not None else ""
                self._events.append(f"[Classic Inquiry]   {mac}{nm_s}{cod_s}")

    def pop_events(self) -> List[str]:
        """Return and clear newly discovered one-line events since last call."""
        self._emit_classic_updates()
        if not self._events:
            return []
        out = list(self._events)
        self._events.clear()
        return out

    def _note_ts(self, ts: int) -> None:
        if ts <= 0:
            return
        if self.ts_min is None or ts < self.ts_min:
            self.ts_min = ts
        if self.ts_max is None or ts > self.ts_max:
            self.ts_max = ts

    def _dev(self, lap: int) -> dict:
        lap &= 0xFFFFFF
        d = self.dev_info.get(lap)
        if d is None:
            d = {
                "lap": lap,
                "uap": self.uap_by_lap.get(lap),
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
            }
            self.dev_info[lap] = d
        return d

    def _dev_name(self, lap: int) -> Optional[str]:
        d = self.dev_info.get(lap)
        if not d:
            return None
        return d["name_reasm"].decode() or d["eir_name"]

    def _ingest_fhs_info(self, finfo: dict, pkt_lap: int, ts_ns: int, rssi_dbm: Optional[int]) -> None:
        is_iac = pkt_lap in (BT_GIAC_LAP, BT_LIAC_LAP)
        f_lap = finfo["lap"] & 0xFFFFFF
        f_uap = finfo["uap"] & 0xFF
        f_nap = finfo["nap"] & 0xFFFF
        if f_lap in (BT_GIAC_LAP, BT_LIAC_LAP):
            return
        fd = self._dev(f_lap)
        changed = (fd["nap"] != f_nap) or (fd["uap"] != f_uap) or (not fd["fhs_seen"])
        fd["uap"] = f_uap
        fd["nap"] = f_nap
        fd["cod"] = finfo["cod"]
        fd["fhs_seen"] = True
        self.uap_by_lap[f_lap] = f_uap
        if rssi_dbm is not None:
            fd["rssi_sum"] += float(rssi_dbm)
            fd["rssi_cnt"] += 1
            if rssi_dbm > fd["rssi_max"]:
                fd["rssi_max"] = int(rssi_dbm)
        if is_iac:
            if f_lap not in self.inquiry_laps:
                changed = True
            self.inquiry_laps.add(f_lap)
            if finfo.get("eir"):
                self._pending_eir = (ts_ns, f_lap)
        elif pkt_lap != f_lap:
            self._dev(pkt_lap)
            ekey = (min(f_lap, pkt_lap), max(f_lap, pkt_lap))
            if ekey not in self.peer_edges:
                changed = True
            edge = self.peer_edges.setdefault(ekey, {"fhs_count": 0, "central": f_lap, "peer": pkt_lap})
            edge["fhs_count"] += 1
            edge["central"] = f_lap
            edge["peer"] = pkt_lap
        if changed:
            self.version += 1

    def ingest_decoded_br_pkt(self, p: dict) -> None:
        """Ingest an already-decoded Classic BR/EDR packet dict (from parse_dualmode_stream or decode_pfbr_frame)."""
        ts = int(p.get("ts_ns", 0))
        self._note_ts(ts)
        pkt_lap = int(p.get("lap", 0)) & 0xFFFFFF
        is_iac = pkt_lap in (BT_GIAC_LAP, BT_LIAC_LAP)
        rf_ch = int(p.get("rf_ch", -1))
        rssi = p.get("rssi_dbm")

        if is_iac and self._pending_eir is not None:
            eir_ts, eir_lap = self._pending_eir
            if 0 <= (ts - eir_ts) <= 3_500_000 and p.get("hec_ok") and p.get("crc_ok") and p.get("pkt_type_id") != 0x2:
                pay = p.get("payload_bytes", b"")
                if len(pay) > 2:
                    hdr_len = 2 if p.get("pkt_type_id") in (0xA, 0xB, 0xE, 0xF) else 1
                    nm = _parse_ad_name(pay[hdr_len:])
                    if nm and self._dev(eir_lap)["eir_name"] != nm:
                        self._dev(eir_lap)["eir_name"] = nm
                        self.version += 1
                self._pending_eir = None
            elif (ts - eir_ts) > 3_500_000:
                self._pending_eir = None

        if p.get("hec_ok") and p.get("crc_ok") and p.get("pkt_type_id") == 0x2:
            pb = p.get("payload_bytes", b"")
            if len(pb) == 18:
                finfo = decode_fhs_payload(bytes_to_bits_lsb(pb))
                self._ingest_fhs_info(finfo, pkt_lap, ts, rssi)

        if is_iac:
            return

        d = self._dev(pkt_lap)
        if p.get("is_id_pkt"):
            d["id_pkts"] += 1
            if rssi is not None:
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = int(rssi)
            return

        if p.get("hec_ok"):
            prev_n = d["hec_pkts"]
            d["hec_pkts"] += 1
            if p.get("uap") is not None and d["uap"] is None:
                d["uap"] = int(p["uap"]) & 0xFF
                self.uap_by_lap[pkt_lap] = d["uap"]
            if 0 <= rf_ch <= 78:
                d["channels"].add(rf_ch)
            if rssi is not None:
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = int(rssi)
            if prev_n < self.min_classic_hec <= d["hec_pkts"]:
                self.version += 1

            lmp_nm = _extract_lmp_name_res(p)
            if lmp_nm is not None:
                tid, off, tlen, frag = lmp_nm
                if tid == 1:
                    if d["name_reasm"].add(off, tlen, frag):
                        self.version += 1
                else:
                    if self.peer_name_by_master.setdefault(pkt_lap, _NameReassembler()).add(off, tlen, frag):
                        self.version += 1

    def _try_solve_probe_lap(self, lap: int) -> bool:
        buf = self._probe_bufs.get(lap)
        if not buf or len(buf) < 6:
            return False
        res = auto_recover_uap_and_clk(buf, self.uap_by_lap, verbose=False)
        if lap not in res:
            return False
        uap, c0, t0 = res[lap]
        self.uap_by_lap[lap] = uap
        self.clk_lock[lap] = (uap, c0, t0)
        d = self._dev(lap)
        d["uap"] = uap
        for pfr in buf:
            h18_w, corr_h = fec13_decode(bytes_to_bits_lsb(pfr["pay_bytes"][:8])[4:58])
            if corr_h > 3:
                continue
            sd = int(round((pfr["ts_ns"] - t0) / 625000.0))
            matched = False
            for ds in (0, 1, -1):
                ck = (c0 + sd + ds) & 0x3F
                h = h18_w ^ self._wtab18[ck]
                if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                    matched = True
                    break
            if matched:
                d["hec_pkts"] += 1
                rf_ch = int(pfr.get("rf_ch", -1))
                if 0 <= rf_ch <= 78:
                    d["channels"].add(rf_ch)
                rssi = _rssi_dbm_from_raw(int(pfr.get("rssi_raw", 0)))
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = rssi
        self._probe_bufs.pop(lap, None)
        if d["hec_pkts"] >= self.min_classic_hec:
            self.version += 1
        return True

    def feed_pfbr(self, fr: dict) -> None:
        """Process a live raw PFBR frame dict incrementally with minimal CPU overhead."""
        ts = int(fr.get("ts_ns", 0))
        self._note_ts(ts)
        lap = int(fr.get("lap", 0)) & 0xFFFFFF
        is_iac = lap in (BT_GIAC_LAP, BT_LIAC_LAP)
        pay = fr.get("pay_bytes", b"")
        rssi = _rssi_dbm_from_raw(int(fr.get("rssi_raw", 0)))

        if fr.get("phy") == 4 or len(pay) == 0:
            if not is_iac:
                d = self._dev(lap)
                d["id_pkts"] += 1
                d["rssi_sum"] += float(rssi)
                d["rssi_cnt"] += 1
                if rssi > d["rssi_max"]:
                    d["rssi_max"] = rssi
            return

        if len(pay) < 8:
            return
        hdr18_w, corr_h = fec13_decode(bytes_to_bits_lsb(pay[:8])[4:58])
        if corr_h > 3:
            return
        type_xor = (
            int(hdr18_w[3])
            | (int(hdr18_w[4]) << 1)
            | (int(hdr18_w[5]) << 2)
            | (int(hdr18_w[6]) << 3)
        )

        # 1) Fast 4-seed FHS check (works even BEFORE UAP is known for a Paged Slave DAC!)
        if len(pay) >= 38:
            known_uap = self.uap_by_lap.get(lap)
            for ck in self._fhs_seeds[type_xor]:
                h = hdr18_w ^ self._wtab18[ck]
                uap_cand = reverse_uap_from_hec(h[:10], h[10:18])
                if known_uap is not None and uap_cand != known_uap:
                    continue
                dec = decode_pfbr_frame(fr, {**self.uap_by_lap, lap: uap_cand}, clk_lock_by_lap=None)
                if dec.get("crc_ok") and dec.get("pkt_type_id") == 0x2 and len(dec.get("payload_bytes", b"")) == 18:
                    if not is_iac:
                        self.uap_by_lap[lap] = uap_cand
                        self._dev(lap)["uap"] = uap_cand
                    self.ingest_decoded_br_pkt(dec)
                    return

        # 2) GIAC/LIAC Inquiry EIR packet right after an Inquiry FHS
        if is_iac:
            if self._pending_eir is not None:
                if 0 <= (ts - self._pending_eir[0]) <= 3_500_000:
                    dec = decode_pfbr_frame(fr, self.uap_by_lap, clk_lock_by_lap=None)
                    self.ingest_decoded_br_pkt(dec)
                elif (ts - self._pending_eir[0]) > 3_500_000:
                    self._pending_eir = None
            return

        # 3) Unknown UAP: buffer header-only frames and solve UAP incrementally
        uap = self.uap_by_lap.get(lap)
        if uap is None:
            buf = self._probe_bufs.setdefault(lap, [])
            buf.append({
                "ver_flags": fr.get("ver_flags", 0x5200),
                "phy": fr.get("phy", 2),
                "rf_ch": fr.get("rf_ch", 0),
                "ts_ns": ts,
                "rssi_raw": fr.get("rssi_raw", 0),
                "noise_raw": fr.get("noise_raw", 0),
                "cfo_raw": fr.get("cfo_raw", 0),
                "lap": lap,
                "seq": fr.get("seq", 0),
                "pay_bytes": pay[:8],
            })
            if len(buf) > 32:
                del buf[: len(buf) - 32]
            last_t = self._last_probe_ts.get(lap, 0)
            if len(buf) in (6, 12, 20) or (len(buf) >= 12 and (ts - last_t) >= 1_500_000_000):
                self._last_probe_ts[lap] = ts
                self._try_solve_probe_lap(lap)
            return

        # 4) Known UAP: fast HEC check + DM1 LMP_name_res extraction
        matched_ck: Optional[int] = None
        pkt_type_id = -1
        lk = self.clk_lock.get(lap)
        if lk is not None:
            _, c0, t0 = lk
            sd = int(round((ts - t0) / 625000.0))
            for ds in (0, 1, -1):
                ck = (c0 + sd + ds) & 0x3F
                h = hdr18_w ^ self._wtab18[ck]
                if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                    matched_ck = ck
                    pkt_type_id = int(h[3]) | (int(h[4]) << 1) | (int(h[5]) << 2) | (int(h[6]) << 3)
                    break

        if matched_ck is None:
            # Re-sync or check DM1 quickly across 4 DM1 seeds first, then full 64 seeds
            for ck in self._dm1_seeds[type_xor]:
                h = hdr18_w ^ self._wtab18[ck]
                if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                    matched_ck = ck
                    pkt_type_id = 0x3
                    self.clk_lock[lap] = (uap, ck, ts)
                    break
        if matched_ck is None:
            for ck in range(64):
                h = hdr18_w ^ self._wtab18[ck]
                if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                    matched_ck = ck
                    pkt_type_id = int(h[3]) | (int(h[4]) << 1) | (int(h[5]) << 2) | (int(h[6]) << 3)
                    self.clk_lock[lap] = (uap, ck, ts)
                    break
        if matched_ck is None:
            return

        d = self._dev(lap)
        prev_n = d["hec_pkts"]
        d["hec_pkts"] += 1
        d["uap"] = uap
        rf_ch = int(fr.get("rf_ch", -1))
        if 0 <= rf_ch <= 78:
            d["channels"].add(rf_ch)
        d["rssi_sum"] += float(rssi)
        d["rssi_cnt"] += 1
        if rssi > d["rssi_max"]:
            d["rssi_max"] = rssi
        if prev_n < self.min_classic_hec <= d["hec_pkts"]:
            self.version += 1

        if pkt_type_id == 0x3 and len(pay) >= 12:
            dec = decode_pfbr_frame(fr, self.uap_by_lap, clk_lock_by_lap={lap: (uap, matched_ck, ts)})
            lmp_nm = _extract_lmp_name_res(dec)
            if lmp_nm is not None:
                tid, off, tlen, frag = lmp_nm
                if tid == 1:
                    if d["name_reasm"].add(off, tlen, frag):
                        self.version += 1
                else:
                    if self.peer_name_by_master.setdefault(lap, _NameReassembler()).add(off, tlen, frag):
                        self.version += 1

    def feed_pfbs(self, aa_val: int, pdu: bytes, rx_crc: bytes, rssi_raw: int, ts_ns: int) -> None:
        """Process a live BLE PFBS frame incrementally."""
        self._note_ts(ts_ns)
        rssi_dbm = _rssi_dbm_from_raw(rssi_raw)
        if aa_val == BLE_ADV_AA:
            if len(pdu) < 8:
                return
            if ble_crc24(pdu, crc_init=BLE_CRC_INIT) != rx_crc:
                return
            pdu_type = pdu[0] & 0x0F
            tx_add = bool((pdu[0] >> 6) & 1)
            rx_add = bool((pdu[0] >> 7) & 1)
            if pdu_type == 0x05 and len(pdu) >= 36 and pdu[1] == 34:
                init_a = fmt_mac_le(pdu[2:8], tx_add)
                adv_a = fmt_mac_le(pdu[8:14], rx_add)
                conn_aa = struct.unpack_from("<I", pdu, 14)[0]
                is_new = conn_aa not in self.ble_conn_by_aa
                entry = self.ble_conn_by_aa.setdefault(conn_aa, {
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
                if is_new:
                    self.version += 1
                    if conn_aa not in self._emitted_ble_conn:
                        self._emitted_ble_conn.add(conn_aa)
                        inm = self.ble_adv_map.get(init_a, {}).get("name")
                        anm = self.ble_adv_map.get(adv_a, {}).get("name")
                        i_s = f'{init_a} ("{inm}")' if inm else init_a
                        a_s = f'{adv_a} ("{anm}")' if anm else adv_a
                        self._events.append(f"[BLE 活跃连接]      {i_s}  <-->  {a_s}  |  AA=0x{conn_aa:08X}")
            elif pdu_type in (0x00, 0x01, 0x02, 0x04, 0x06):
                adv_a = fmt_mac_le(pdu[2:8], tx_add)
                ad = self.ble_adv_map.setdefault(adv_a, {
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
                        self.version += 1
                        if self._emitted_ble_adv_name.get(adv_a) != nm:
                            self._emitted_ble_adv_name[adv_a] = nm
                            self._events.append(f'[BLE 具名广播]      {adv_a}  "{nm}"  (RSSI={rssi_dbm} dBm)')
        else:
            st = self.ble_data_stats.setdefault(aa_val, {"pkts": 0, "rssi_sum": 0.0, "rssi_cnt": 0, "rssi_max": -999})
            prev_n = st["pkts"]
            st["pkts"] += 1
            st["rssi_sum"] += float(rssi_dbm)
            st["rssi_cnt"] += 1
            st["rssi_max"] = max(st["rssi_max"], rssi_dbm)
            if prev_n < self.min_ble_data_pkts <= st["pkts"] and aa_val not in self.ble_conn_by_aa:
                self.version += 1
                if aa_val not in self._emitted_ble_data:
                    self._emitted_ble_data.add(aa_val)
                    self._events.append(f"[BLE 存量链路]      AA=0x{aa_val:08X} (未抓到CONNECT_IND, RSSI={rssi_dbm} dBm)")

    def flush_pending(self) -> None:
        """Attempt final UAP recovery on any remaining buffered Classic LAPs."""
        for lap in list(self._probe_bufs.keys()):
            if lap not in self.uap_by_lap:
                self._try_solve_probe_lap(lap)

    def snapshot(self) -> dict:
        """Build the current link/MAC/name report dict."""
        peers_of: Dict[int, Set[int]] = {}
        for la, lb in self.peer_edges:
            peers_of.setdefault(la, set()).add(lb)
            peers_of.setdefault(lb, set()).add(la)

        # Resolve peer names learned via LMP_name_res(tid=0) on a unique edge
        peer_name_overlay: Dict[int, str] = {}
        for m_lap, reasm in self.peer_name_by_master.items():
            pname = reasm.decode()
            if not pname:
                continue
            ps = peers_of.get(m_lap, set())
            if len(ps) == 1:
                peer_lap = next(iter(ps))
                if not self._dev_name(peer_lap):
                    peer_name_overlay[peer_lap] = pname

        def _resolved_name(lap: int) -> Optional[str]:
            return self._dev_name(lap) or peer_name_overlay.get(lap)

        classic_links: List[dict] = []
        linked_laps: Set[int] = set()
        for (la, lb), edge in self.peer_edges.items():
            da = self._dev(la)
            db = self._dev(lb)
            tot_hec = da["hec_pkts"] + db["hec_pkts"]
            tot_id = da["id_pkts"] + db["id_pkts"]
            if tot_hec == 0 and tot_id == 0 and edge["fhs_count"] == 0:
                continue
            linked_laps.add(la)
            linked_laps.add(lb)
            c_lap = edge.get("central", la)
            p_lap = lb if c_lap == la else la
            dc, dp = self._dev(c_lap), self._dev(p_lap)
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
                "a_name": _resolved_name(c_lap),
                "b_lap": p_lap,
                "b_uap": dp["uap"],
                "b_nap": dp["nap"],
                "b_mac": _fmt_bd_addr(p_lap, dp["uap"], dp["nap"]),
                "b_name": _resolved_name(p_lap),
                "pkts": tot_hec,
                "id_pkts": tot_id,
                "channels": ch_cnt,
                "rssi_avg": rssi_avg,
                "rssi_max": rssi_max,
                "both_full_mac": bool(full_c and full_p),
                "mac_status": mac_status,
                "paired": True,
            })

        for lap, d in self.dev_info.items():
            if lap in linked_laps or d["hec_pkts"] < self.min_classic_hec:
                continue
            rssi_avg = round(d["rssi_sum"] / d["rssi_cnt"], 1) if d["rssi_cnt"] else None
            rssi_max = d["rssi_max"] if d["rssi_max"] > -900 else None
            p_name = self.peer_name_by_master[lap].decode() if lap in self.peer_name_by_master else None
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
                "a_name": _resolved_name(lap),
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

        shown_laps = {x["a_lap"] for x in classic_links} | {
            x["b_lap"] for x in classic_links if x["b_lap"] is not None
        }
        classic_inquiry: List[dict] = []
        for lap in sorted(self.inquiry_laps):
            if lap in shown_laps:
                continue
            d = self._dev(lap)
            rssi_avg = round(d["rssi_sum"] / d["rssi_cnt"], 1) if d["rssi_cnt"] else None
            classic_inquiry.append({
                "lap": lap,
                "mac": _fmt_bd_addr(lap, d["uap"], d["nap"]),
                "name": _resolved_name(lap),
                "cod": d["cod"],
                "rssi_avg": rssi_avg,
            })

        ble_links: List[dict] = []
        for aa, info in self.ble_conn_by_aa.items():
            st = self.ble_data_stats.get(aa)
            pkts = st["pkts"] if st else 0
            rcnt = info["rssi_cnt"] + (st["rssi_cnt"] if st else 0)
            rsum = info["rssi_sum"] + (st["rssi_sum"] if st else 0.0)
            rmax = max(info["rssi_max"], st["rssi_max"] if st else -999)
            ble_links.append({
                "aa": aa,
                "init_a": info["init_a"],
                "init_name": self.ble_adv_map.get(info["init_a"], {}).get("name"),
                "adv_a": info["adv_a"],
                "adv_name": self.ble_adv_map.get(info["adv_a"], {}).get("name"),
                "pkts": pkts,
                "rssi_avg": round(rsum / rcnt, 1) if rcnt else None,
                "rssi_max": rmax if rmax > -900 else None,
                "has_connect_ind": True,
            })
        for aa, st in self.ble_data_stats.items():
            if aa in self.ble_conn_by_aa or st["pkts"] < self.min_ble_data_pkts:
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
        for ad in self.ble_adv_map.values():
            ble_advertisers.append({
                "mac": ad["mac"],
                "name": ad["name"],
                "pkts": ad["pkts"],
                "rssi_avg": round(ad["rssi_sum"] / ad["rssi_cnt"], 1) if ad["rssi_cnt"] else None,
                "rssi_max": ad["rssi_max"] if ad["rssi_max"] > -900 else None,
            })
        ble_advertisers.sort(key=lambda x: (1 if x["name"] else 0, x["pkts"]), reverse=True)

        duration_s = (
            ((self.ts_max - self.ts_min) / 1e9)
            if (self.ts_min is not None and self.ts_max is not None and self.ts_max >= self.ts_min)
            else 0.0
        )
        return {
            "duration_s": duration_s,
            "classic_links": classic_links,
            "classic_inquiry": classic_inquiry,
            "ble_links": ble_links,
            "ble_advertisers": ble_advertisers,
        }


def analyze_air_links(
    br_pkts: List[dict],
    ble_raw: bytes = b"",
    min_classic_hec: int = 3,
    min_ble_data_pkts: int = 5,
) -> dict:
    """Offline batch analysis of decoded Classic BR/EDR packets + raw PFBS BLE bytes."""
    tracker = LiveAirLinkTracker(min_classic_hec=min_classic_hec, min_ble_data_pkts=min_ble_data_pkts)
    for p in sorted(br_pkts, key=lambda x: x.get("ts_ns", 0)):
        tracker.ingest_decoded_br_pkt(p)
    if ble_raw:
        for fr in unpack_pfbs_raw(ble_raw):
            tracker.feed_pfbs(
                int(fr["aa_val"]),
                fr["pdu_bytes"],
                fr["rx_crc"],
                int(fr["rssi_raw"]),
                int(fr["ts_ns"]),
            )
    return tracker.snapshot()


def format_air_links_report(
    report: dict,
    max_ble_adv: int = 15,
    live_header: Optional[str] = None,
    section_filter: str = "all",
) -> str:
    """Format analyze_air_links() / LiveAirLinkTracker.snapshot() as a readable table.

    max_ble_adv <= 0 displays all discovered BLE advertisers (no cap).
    section_filter: 'all' | 'classic' | 'ble_conn' | 'ble_adv'.
    """
    lines: List[str] = []
    if live_header:
        lines.append(live_header)
    else:
        dur = report.get("duration_s", 0.0)
        lines.append(f"\n================ 空口活跃链路扫描结果 ({dur:.1f} s) ================")

    show_classic = section_filter in ("all", "classic")
    show_ble_conn = section_filter in ("all", "ble_conn")
    show_ble_adv = section_filter in ("all", "ble_adv")

    if show_classic:
        clinks = report.get("classic_links", [])
        lines.append(f"[Classic BR/EDR 活跃链路] (共 {len(clinks)} 条)")
        if not clinks:
            lines.append("  (暂未解出 Classic BR/EDR 链路；目标设备播放/重连/配对后会自动浮现)")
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

    if show_ble_conn:
        blinks = report.get("ble_links", [])
        if blinks or section_filter == "ble_conn":
            lines.append(f"\n[BLE 活跃链路] (共 {len(blinks)} 条)")
            if not blinks:
                lines.append("  (暂未检测到 BLE 活跃连接)")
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

    if show_ble_adv:
        badv = report.get("ble_advertisers", [])
        if badv or section_filter == "ble_adv":
            named = [x for x in badv if x.get("name")]
            if max_ble_adv <= 0:
                show_list = badv
            else:
                show_list = named[:max_ble_adv] if named else badv[:max_ble_adv]
            tag = f"带设备名 {len(named)} 台 / " if named else ""
            cap_s = f"，显示前 {len(show_list)} 台" if len(show_list) < len(badv) else ""
            lines.append(f"\n[BLE 广播设备] ({tag}总计 {len(badv)} 台{cap_s})")
            if not show_list:
                lines.append("  (暂未检测到 BLE 广播设备)")
            for idx, ad in enumerate(show_list, 1):
                nm = f' "{ad["name"]}"' if ad.get("name") else ""
                rssi_s = f" RSSI={ad['rssi_avg']:.0f} dBm" if ad.get("rssi_avg") is not None else ""
                lines.append(f"  {idx:3d}. {ad['mac']}{nm}  pkts={ad['pkts']}{rssi_s}")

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
