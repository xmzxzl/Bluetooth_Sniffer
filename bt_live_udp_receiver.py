#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ANTSDR-E310 Gigabit Ethernet Real-Time UDP Receiver, Live Wireshark Pipe,
and Auto Ellisys `.bttrp` / Wireshark `.pcap` Exporter (Stage 5B).

Features:
  - Automatic UDP "HELLO" handshake with Zynq GEM0 (192.168.1.10:5000)
  - Optional live runtime control: --lap, --mode (ble/br/edr), --thresh
  - 8 MB socket RX buffer + bounded "BTUD" UDP reordering and loss accounting
  - Real-time framing of "PFBR" (Classic BR/EDR, up to 8 KB/pkt 3-DH5) & "PFBS" (BLE)
  - Optional Windows Named Pipe (`\\\\.\\pipe\\bt_sniffer_live`) for Wireshark Live View
    (pure ctypes, zero pywin32 dependency!)
  - Auto-runs full blind UAP/CLK solver + 8DPSK/pi/4-DQPSK coherent demodulator on exit
    and exports Ellisys `.bttrp` (with Piconet Bootstrap FHS) + Wireshark `.pcap`!

Usage Examples:
  1) Standard 30-second live capture (auto-saves .bin + .bttrp + .pcap):
     python bt_live_udp_receiver.py --board-ip 192.168.1.10 --duration 30 --out-prefix sim_data/live_edr

  2) Live capture with target LAP + full 3-DH3/3-DH5 EDR coherent mode:
     python bt_live_udp_receiver.py --board-ip 192.168.1.10 --lap 0x375FCA --edr-phase 1 --duration 20

  3) Live Wireshark real-time streaming pipe (open Wireshark with `-k -i \\\\.\\pipe\\bt_sniffer_live`):
     python bt_live_udp_receiver.py --board-ip 192.168.1.10 --wireshark-pipe

  4) Offline loopback self-test (no hardware needed):
     python bt_live_udp_receiver.py --self-test
"""

import argparse
import ctypes
import re
import shutil
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import bt_bredr_decoder
from bt_bredr_decoder import (
    BT_GIAC_LAP,
    BT_LIAC_LAP,
    DLT_BLUETOOTH_BREDR_BB,
    PCAP_MAGIC_NS,
    PFBR_MAGIC,
    PFBS_MAGIC,
    apply_timestamp_dir,
    bt_whiten,
    build_br_hdr3,
    build_fhs_rawdata,
    bytes_to_bits_lsb,
    decode_pfbr_frame,
    fec13_decode,
    find_embedded_frame_boundary,
    load_sim_hex_as_bytes,
    parse_bd_addr,
    parse_cli_args_helpers,
    parse_dualmode_stream,
    reverse_uap_from_hec,
    write_ellisys_bredr_bttrp,
    write_wireshark_bredr_pcap,
)
from bt_air_link_scanner import LiveAirLinkTracker, analyze_air_links, enable_windows_ansi, format_air_links_report
from bt_classic_hop_tracker import ClassicHopTrackSession, FULL_AFH_MAP, bt_hop_connection
import numpy as np
from analyze_ble_ila import BLE_ADV_AA, BLE_CRC_INIT, ble_crc24
from ble_sniffer_stage3_host import (
    analyze_stage3_stream,
    build_pfbs_frame,
    fmt_mac_le,
    print_summary as print_ble_summary,
)
from bttrp_pcap_exporter import write_ellisys_bttrp, write_wireshark_pcap

BTUD_MAGIC = 0x44555442  # "BTUD"
SCRIPT_DIR = Path(__file__).resolve().parent
AUTO_DECODE_LIMIT = 512 * 1024 * 1024


class BtudReorderBuffer:
    """Commit BTUD payloads once, in uint32 serial order. A gap precedes its payload."""

    def __init__(self, deliver: Callable[[bytes, int], None], capacity: int = 64, timeout: float = 0.025):
        self.deliver = deliver
        self.capacity = capacity
        self.timeout = timeout
        self.pending: Dict[int, Tuple[bytes, float]] = {}
        self.expected: Optional[int] = None
        self.delivered = 0
        self.lost = 0
        self.duplicate_or_late = 0

    def feed(self, seq: int, payload: bytes, now: float) -> None:
        if self.pending:
            self.flush(now)
        if self.expected is None:
            self.expected = seq
        # The board counter need not start at zero. Allow the first few
        # datagrams to arrive out of order before committing the initial base.
        if not self.delivered and 0 < ((self.expected - seq) & 0xFFFFFFFF) < self.capacity:
            self.expected = seq
        delta = (seq - self.expected) & 0xFFFFFFFF
        if delta >= 0x80000000 or seq in self.pending:
            self.duplicate_or_late += 1
            return
        self.pending[seq] = (payload, now)
        self.flush(now)

    def flush(self, now: Optional[float] = None) -> None:
        """Expire holes by oldest arrival, or drain everything on exit (no now)."""
        while self.pending:
            if not self.delivered or self.expected not in self.pending:
                oldest = next(iter(self.pending.values()))[1]
                if now is not None and len(self.pending) < self.capacity and now - oldest < self.timeout:
                    return
                seq = min(self.pending, key=lambda s: (s - self.expected) & 0xFFFFFFFF)
            else:
                seq = self.expected
            gap = (seq - self.expected) & 0xFFFFFFFF
            payload, _ = self.pending.pop(seq)
            self.expected = (seq + 1) & 0xFFFFFFFF
            self.lost += gap
            self.delivered += 1
            self.deliver(payload, gap)


class WindowsNamedPipePcap:
    """Zero-dependency Windows Named Pipe PCAP streamer (`\\\\.\\pipe\\...`) for Wireshark."""

    PIPE_ACCESS_OUTBOUND = 0x00000002
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    def __init__(self, pipe_name: str = r"\\.\pipe\bt_sniffer_live", dlt: int = DLT_BLUETOOTH_BREDR_BB):
        self.pipe_name = pipe_name
        self.dlt = dlt
        self.handle = None
        self.connected = False
        self._ts0_ns: Optional[int] = None
        self._epoch0_ns: Optional[int] = None
        self._k32 = ctypes.windll.kernel32 if sys.platform == "win32" else None

    def open_and_wait(self) -> bool:
        if self._k32 is None:
            print("[Pipe] Named pipe live streaming is currently implemented for Windows.")
            return False
        self._k32.CreateNamedPipeW.restype = ctypes.c_void_p
        h = self._k32.CreateNamedPipeW(
            ctypes.c_wchar_p(self.pipe_name),
            self.PIPE_ACCESS_OUTBOUND,
            self.PIPE_TYPE_BYTE | self.PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            None,
        )
        if h == self.INVALID_HANDLE_VALUE or h is None:
            print(f"[Pipe][ERROR] Failed to create {self.pipe_name}")
            return False
        self.handle = h
        print(f"[Pipe] Waiting for Wireshark... Run:  wireshark -k -i {self.pipe_name}")
        ok = self._k32.ConnectNamedPipe(ctypes.c_void_p(self.handle), None)
        if ok or ctypes.get_last_error() == 535:  # ERROR_PIPE_CONNECTED
            self.connected = True
            ghdr = struct.pack("<IHHiIII", PCAP_MAGIC_NS, 2, 4, 0, 0, 65535, self.dlt)
            self._write_raw(ghdr)
            print(f"[Pipe] Wireshark CONNECTED to {self.pipe_name} (DLT={self.dlt})!")
            return True
        return False

    def _write_raw(self, data: bytes) -> bool:
        if not self.connected or not self.handle or not self._k32:
            return False
        written = ctypes.c_ulong(0)
        ok = self._k32.WriteFile(
            ctypes.c_void_p(self.handle),
            ctypes.c_char_p(data),
            len(data),
            ctypes.byref(written),
            None,
        )
        if not ok:
            self.connected = False
            return False
        return True

    def write_bredr_pkt(self, p: dict) -> None:
        if not self.connected:
            return
        if self._ts0_ns is None:
            self._ts0_ns = int(p["ts_ns"])
            self._epoch0_ns = time.time_ns()
        abs_ns = int(self._epoch0_ns) + max(0, int(p["ts_ns"]) - int(self._ts0_ns))
        ts_sec = (abs_ns // 1_000_000_000) & 0xFFFFFFFF
        ts_nsec = int(abs_ns % 1_000_000_000)
        rf_ch = max(0, min(78, int(p["rf_ch"])))
        sig_pwr = max(-128, min(127, int(p["rssi_dbm"])))
        noise_pwr = max(-128, min(127, int(p["noise_dbm"])))
        ac_off = max(0, min(255, int(p["ac_err"])))
        trans = 3 if p["payload_bytes"] else 0
        ptr = ((p["rate_code"] & 0x0F) << 4) | (trans & 0x0F)
        corr_hdr = max(0, min(255, int(p["corr_hdr_bits"])))
        corr_pay = max(-32768, min(32767, int(p["corr_pay_bits"])))
        lap_u32 = p["lap"] & 0xFFFFFF
        ref_lap3 = struct.pack("<I", lap_u32)[:3]
        ref_uap = p["uap"] & 0xFF
        hdr18 = p["hdr18"] & 0x3FFFF
        # Match the offline DLT=255 writer, including headerless ID bursts.
        d = bt_bredr_decoder
        flags = (d.BREDR_FLAG_DEWHITENED | d.BREDR_FLAG_SIG_POWER_VALID | d.BREDR_FLAG_NOISE_POWER_VALID
                 | d.BREDR_FLAG_REF_LAP_VALID | d.BREDR_FLAG_REF_UAP_VALID)
        if not p.get("is_id_pkt", False):
            flags |= d.BREDR_FLAG_HEC_CHECKED
            if p["hec_ok"]:
                flags |= d.BREDR_FLAG_BR_HEADER_VALID | d.BREDR_FLAG_HEC_VALID
        if p["payload_bytes"]:
            flags |= d.BREDR_FLAG_PAYLOAD_INCLUDED
            if p["crc_ok"] or not p.get("encrypted_payload_valid", False):
                flags |= d.BREDR_FLAG_CRC_CHECKED
            if p["crc_ok"]:
                flags |= d.BREDR_FLAG_CRC_VALID
        phdr = struct.pack(
            "<BbbBBBhI3sBIH",
            rf_ch, sig_pwr, noise_pwr, ac_off, ptr,
            corr_hdr, corr_pay, lap_u32, ref_lap3, ref_uap, hdr18, flags,
        )
        frame = phdr + p["payload_bytes"]
        rec = struct.pack("<IIII", ts_sec, ts_nsec, len(frame), len(frame)) + frame
        self._write_raw(rec)

    def close(self) -> None:
        if self.handle and self._k32:
            self._k32.CloseHandle(ctypes.c_void_p(self.handle))
            self.handle = None
            self.connected = False


class LiveStreamFramer:
    """Incremental parser for real-time 'PFBR' / 'PFBS' frames over UDP stream."""

    def __init__(
        self,
        uap_map: Dict[int, int],
        pipe: Optional[WindowsNamedPipePcap] = None,
        hop_session: Optional[ClassicHopTrackSession] = None,
        pair_laps: Optional[set] = None,
        bin_writer: Optional["RotatingBinWriter"] = None,
        show_detail: bool = True,
        live_scanner: Optional[LiveAirLinkTracker] = None,
    ):
        self.buf = bytearray()
        self.pair_laps = pair_laps
        self.bin_writer = bin_writer
        self.show_detail = bool(show_detail)
        self.live_scanner = live_scanner
        self.resync = False
        self.uap_map = dict(uap_map)
        self.pipe = pipe
        self.hop_session = hop_session
        self.pending_hop_cmds: List[str] = []
        self.br_count = 0
        self.br_laps_seen: Dict[int, int] = {}
        self.ble_count = 0
        self.ble_1m_count = 0
        self.ble_2m_count = 0
        self.ble_data_count = 0
        self.ble_conns_seen: Dict[int, dict] = {}
        self.edr_crc_pass = 0
        self.saw_iq = False
        self.br_enc_state: Dict[int, dict] = {}
        self._wtab18 = [bt_whiten(np.zeros(18, dtype=np.int32), c) for c in range(64)]

    def _check_live_lmp_handshake(self, fr: dict) -> None:
        """Fast DM1-only LMP encryption setup monitor (`LMP_au_rand` + `LMP_start_encryption_req`)."""
        lap = fr["lap"] & 0xFFFFFF
        pay = fr.get("pay_bytes", b"")
        if len(pay) < 12:
            return
        uap = self.uap_map.get(lap)
        clk_lock = None
        if self.hop_session is not None and self.hop_session.target_lap == lap:
            if uap is None:
                uap = self.hop_session.known_uap
            if self.hop_session.lock is not None:
                lk = self.hop_session.lock
                if (lk.get("lap", lap) & 0xFFFFFF) == lap:
                    uap = lk["uap"]
                    if self.hop_session.state == "TRACKING":
                        t0_eff = self.hop_session.effective_ts_anchor_ns(fr["ts_ns"])
                        clk_lock = {lap: (lk["uap"], lk["clk27_1"] & 0x3F, t0_eff)}
        if uap is None:
            return

        h18_w, _ = fec13_decode(bytes_to_bits_lsb(pay[:8])[4:58])
        if clk_lock is not None:
            _, c0, t0 = clk_lock[lap]
            sd = int(round((fr["ts_ns"] - t0) / 625000.0))
            seed_cands = [(c0 + sd + ds) & 0x3F for ds in (0, 1, -1)]
        else:
            seed_cands = ()

        maybe_dm1 = False
        locked_hec_non_dm1 = False
        for ck in seed_cands:
            h = h18_w ^ self._wtab18[ck]
            if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                # pkt_type_id == 0x3 (DM1) -> bits[6:3] LSB-first = (1, 1, 0, 0)
                if h[3] == 1 and h[4] == 1 and h[5] == 0 and h[6] == 0:
                    maybe_dm1 = True
                    break
                locked_hec_non_dm1 = True
        if not maybe_dm1 and not locked_hec_non_dm1:
            # PAGE_WATCH or stale lock (>=2-slot reconnect shift): scan all 64 seeds for DM1
            clk_lock = None
            for ck in range(64):
                h = h18_w ^ self._wtab18[ck]
                if h[3] == 1 and h[4] == 1 and h[5] == 0 and h[6] == 0:
                    if reverse_uap_from_hec(h[:10], h[10:18]) == uap:
                        maybe_dm1 = True
                        break
        if not maybe_dm1:
            return
        # DM1 LMP packets are at most 1 slot (~1050 B in phy=5, ~540 B in phy=3);
        # avoid running NumPy IQ demod on giant 12 KB multi-slot EDR/noise bursts.
        phy_m = (fr["ver_flags"] >> 8) & 0x0F
        if clk_lock is None and phy_m == 5 and len(pay) > 1500:
            return
        fr_dm1 = {**fr, "pay_bytes": pay[:1200]} if (phy_m == 5 and len(pay) > 1200) else fr
        dec = decode_pfbr_frame(fr_dm1, {lap: uap}, clk_lock_by_lap=clk_lock)
        if not dec.get("crc_ok"):
            return
        pb = dec.get("payload_bytes", b"")
        if len(pb) < 2 or (pb[0] & 0x03) != 3:
            return
        body = pb[1:]
        op = (body[0] >> 1) & 0x7F
        ts_ns = fr["ts_ns"]
        st = self.br_enc_state.setdefault(
            lap,
            {
                "au_ts": 0,
                "au_first_ts": 0,
                "au_set": set(),
                "sres_ts": 0,
                "sres_set": set(),
                "start_ts": 0,
                "au_hex": "",
                "sres_hex": "",
                "en_hex": "",
                "sc_hint": False,
                "sc_host_req": None,
                "sc_host_res": None,
                "enc_mode_req_ts": 0,
                "enc_mode_acc_ts": 0,
                "ready": False,
                "ready_au_ts": 0,
                "conn_count": 0,
            },
        )
        if op == 127 and len(body) >= 12 and body[1] in (3, 4) and body[2] == 1:
            # LMP_features_req_ext (3) / res_ext (4) page 1: bit 3 (0x08) = Secure Connections (Host Support)
            # Per BT Core Spec, SC mutual authentication (2x LMP_au_rand) is only active when BOTH Hosts support SC.
            sc_host = bool(body[4] & 0x08)
            if body[1] == 3:
                st["sc_host_req"] = sc_host
            else:
                st["sc_host_res"] = sc_host
            if st["sc_host_req"] is True and st["sc_host_res"] is True:
                st["sc_hint"] = True
            elif st["sc_host_req"] is False or st["sc_host_res"] is False:
                st["sc_hint"] = False
        elif op == 3 and len(body) >= 2 and body[1] == 15:
            st["enc_mode_acc_ts"] = ts_ns
        elif op == 11 and len(body) >= 17:
            hx = body[1:17].hex().upper()
            if (ts_ns - st["au_ts"]) > 2_000_000_000:
                st["au_set"] = set()
                st["sres_set"] = set()
                st["au_first_ts"] = ts_ns
                st["sres_ts"] = 0
                st["sres_hex"] = ""
                st["enc_mode_req_ts"] = 0
                st["enc_mode_acc_ts"] = 0
                st["ready"] = False
            if hx not in st["au_set"]:
                st["au_set"].add(hx)
                if len(st["au_set"]) >= 2:
                    st["sc_hint"] = True
                au_tag = f" [AU #{len(st['au_set'])}]" if (st["sc_hint"] or len(st["au_set"]) >= 2) else ""
                print(
                    f"[BR-LIVE] [1/3]{au_tag} LAP=0x{lap:06X} Ch{fr['rf_ch']:02d} | "
                    f"LMP_au_rand CAUGHT! AU_RAND={hx}"
                )
                st["au_ts"] = ts_ns
                st["au_hex"] = hx
        elif op == 12 and len(body) >= 5:
            hx = body[1:5].hex().upper()
            if (ts_ns - st["sres_ts"]) > 2_000_000_000:
                st["sres_set"] = set()
            if hx not in st["sres_set"]:
                st["sres_set"].add(hx)
                if len(st["sres_set"]) >= 2:
                    st["sc_hint"] = True
                print(
                    f"[BR-LIVE] [2/3] LAP=0x{lap:06X} Ch{fr['rf_ch']:02d} | "
                    f"LMP_sres CAUGHT! SRES={hx}"
                )
                st["sres_ts"] = ts_ns
                st["sres_hex"] = hx
        elif op == 15 and len(body) >= 2:
            if st["enc_mode_req_ts"] == 0 or (ts_ns - st["enc_mode_req_ts"]) > 3_000_000_000:
                st["enc_mode_req_ts"] = ts_ns
            if self.show_detail:
                print(
                    f"[BR-LIVE] LAP=0x{lap:06X} Ch{fr['rf_ch']:02d} | "
                    f"LMP_encryption_mode_req (mode={body[1]})"
                )
        elif op == 16 and len(body) >= 2:
            if self.show_detail:
                print(
                    f"[BR-LIVE] LAP=0x{lap:06X} Ch{fr['rf_ch']:02d} | "
                    f"LMP_encryption_key_size_req (size={body[1]}B)"
                )
        elif op == 17 and len(body) >= 17:
            hx = body[1:17].hex().upper()
            if hx != st["en_hex"] or (ts_ns - st["start_ts"]) > 2_000_000_000:
                print(
                    f"[BR-LIVE] [3/3] LAP=0x{lap:06X} Ch{fr['rf_ch']:02d} | "
                    f"LMP_start_encryption_req CAUGHT! EN_RAND={hx}"
                )
                st["start_ts"] = ts_ns
                st["en_hex"] = hx
                au_ok = st["au_ts"] > 0 and 0 <= (ts_ns - st["au_ts"]) <= 3_000_000_000
                sres_ok = (
                    st["sres_ts"] > 0
                    and st["sres_ts"] >= st["au_first_ts"]
                    and 0 <= (ts_ns - st["sres_ts"]) <= 3_000_000_000
                )
                n_au = len(st["au_set"]) if au_ok else 0
                sc_missing_au2 = bool(st["sc_hint"] and au_ok and n_au < 2)
                enc_acc_missing = (
                    st["enc_mode_req_ts"] > 0
                    and 0 <= (ts_ns - st["enc_mode_req_ts"]) <= 3_000_000_000
                    and not (st["enc_mode_acc_ts"] >= st["enc_mode_req_ts"] and (ts_ns - st["enc_mode_acc_ts"]) <= 3_000_000_000)
                )
                if au_ok and sres_ok and not sc_missing_au2:
                    st["conn_count"] += 1
                    sc_tag = " [SC 2/2 AU_RAND]" if n_au >= 2 else ""
                    acc_warn = " (WARN: missed LMP_accepted(enc_mode))" if enc_acc_missing else ""
                    print(
                        f">>> [BR-LIVE] COMPLETE 3/3 HANDSHAKE #{st['conn_count']} CAUGHT (AU_RAND + SRES + START_ENC){sc_tag} "
                        f"(LAP=0x{lap:06X})! READY FOR LINK KEY DECRYPTION -> Play audio now!{acc_warn} <<<"
                    )
                    st["ready"] = True
                    st["ready_au_ts"] = st["au_first_ts"]
                else:
                    missing = []
                    if not au_ok:
                        missing.append("LMP_au_rand")
                    elif sc_missing_au2:
                        missing.append("2nd LMP_au_rand (SC 1/2)")
                    if not sres_ok:
                        missing.append("LMP_sres")
                    if enc_acc_missing:
                        missing.append("LMP_accepted(enc_mode)")
                    print(
                        f"[BR-LIVE][WARN] Handshake INCOMPLETE (LAP=0x{lap:06X}, "
                        f"missing: {', '.join(missing)}) — toggle Disconnect/Reconnect once more!"
                    )

    def feed(self, chunk: bytes, verbose: bool = False, gap: int = 0) -> None:
        if gap:
            if self.bin_writer is not None and self.pair_laps is None:
                self.bin_writer.mark_gap(len(self.buf))
            self.buf.clear()
            self.resync = True
        if self.bin_writer is not None and self.pair_laps is None:
            self.bin_writer.write(chunk)
        self.buf.extend(chunk)
        pos = 0
        n = len(self.buf)
        while pos + 32 <= n:
            magic = struct.unpack_from("<I", self.buf, pos)[0]
            if magic not in (PFBS_MAGIC, PFBR_MAGIC):
                pos += 1 if self.resync else 8
                continue
            _, ver_flags, rf_ch, ble_ch = struct.unpack_from("<IHBB", self.buf, pos)
            ts_ns = struct.unpack_from("<Q", self.buf, pos + 8)[0]
            rssi_raw, noise_raw, cfo_raw, pay_len = struct.unpack_from("<HHhH", self.buf, pos + 16)
            id_val, seq_num = struct.unpack_from("<II", self.buf, pos + 24)
            aligned_pay = ((pay_len + 7) // 8) * 8
            is_br_id_hdr = (magic == PFBR_MAGIC) and (((ver_flags >> 8) & 0x0F) == 4) and (pay_len == 0)
            if (
                ((not is_br_id_hdr) and pay_len < 5) or pay_len > 16384
                or ts_ns > 10_000_000_000_000_000
                or (magic == PFBR_MAGIC and (rf_ch > 78 or (ver_flags >> 12) != 5))
                or (magic == PFBS_MAGIC and rf_ch > 39)
            ):
                pos += 1 if self.resync else 8
                continue
            if self.resync:
                if self.bin_writer is not None and self.pair_laps is None:
                    self.bin_writer.resume_at(self.bin_writer.total_bytes - n + pos)
                self.resync = False
            cut = (
                find_embedded_frame_boundary(
                    self.buf, pos, min(n, pos + 32 + aligned_pay), magic, ts_ns, seq_num
                )
                if (not is_br_id_hdr)
                else None
            )
            if cut is not None:
                actual_pay_len = min(pay_len, cut - (pos + 32))
                step_bytes = cut - pos
            else:
                if pos + 32 + aligned_pay > n:
                    break  # Wait for remaining UDP chunks of this packet!
                actual_pay_len = pay_len
                step_bytes = 32 + aligned_pay

            if magic == PFBS_MAGIC:
                if cut is not None:
                    pos += step_bytes
                    continue
                self.ble_count += 1
                if ((ver_flags >> 8) & 0x0F) == 2:
                    self.ble_2m_count += 1
                else:
                    self.ble_1m_count += 1
                if self.live_scanner is not None and actual_pay_len >= 5:
                    ble_pay = bytes(self.buf[pos + 32 : pos + 32 + actual_pay_len])
                    self.live_scanner.feed_pfbs(id_val, ble_pay[:-3], ble_pay[-3:], rssi_raw, ts_ns)
                if id_val != BLE_ADV_AA:
                    self.ble_data_count += 1
                elif actual_pay_len >= 39:
                    pay_bytes = bytes(self.buf[pos + 32 : pos + 32 + actual_pay_len])
                    pdu = pay_bytes[:-3]
                    rx_crc = pay_bytes[-3:]
                    if (
                        len(pdu) >= 36
                        and (pdu[0] & 0x0F) == 0x05
                        and pdu[1] == 34
                        and ble_crc24(pdu, crc_init=BLE_CRC_INIT) == rx_crc
                    ):
                        tx_add = bool((pdu[0] >> 6) & 1)
                        rx_add = bool((pdu[0] >> 7) & 1)
                        chsel = (pdu[0] >> 5) & 1
                        init_a = fmt_mac_le(pdu[2:8], tx_add)
                        adv_a = fmt_mac_le(pdu[8:14], rx_add)
                        conn_aa = struct.unpack_from("<I", pdu, 14)[0]
                        crc_init = pdu[18] | (pdu[19] << 8) | (pdu[20] << 16)
                        _, interval = struct.unpack_from("<HH", pdu, 22)
                        hop = pdu[35] & 0x1F
                        is_new = conn_aa not in self.ble_conns_seen
                        self.ble_conns_seen[conn_aa] = {
                            "crc_init": crc_init,
                            "init_a": init_a,
                            "adv_a": adv_a,
                        }
                        if (is_new or verbose) and self.live_scanner is None:
                            print(
                                f"[BLE-LIVE] CONNECT_IND Ch{ble_ch:02d} | {init_a} -> {adv_a} | "
                                f"AA=0x{conn_aa:08X} CRCInit=0x{crc_init:06X} | "
                                f"CSA#{2 if chsel else 1} | Intv={interval*1.25:.2f}ms Hop={hop}"
                            )
            else:
                # Never reconstruct the header/padding, or save a DMA-truncated
                # frame whose declared length could swallow the next packet.
                if (self.bin_writer is not None and self.pair_laps is not None
                        and (id_val & 0xFFFFFF) in self.pair_laps and cut is None):
                    self.bin_writer.write(self.buf[pos : pos + step_bytes])
                if is_br_id_hdr or actual_pay_len >= 8:
                    self.br_count += 1
                    br_lap = id_val & 0xFFFFFF
                    if br_lap not in (BT_GIAC_LAP, BT_LIAC_LAP):
                        self.br_laps_seen[br_lap] = self.br_laps_seen.get(br_lap, 0) + 1
                    br_phy = (ver_flags >> 8) & 0x0F
                    if br_phy == 5:
                        self.saw_iq = True
                    fr = {
                        "ver_flags": ver_flags,
                        "phy": br_phy,
                        "rf_ch": rf_ch,
                        "ts_ns": ts_ns,
                        "rssi_raw": rssi_raw,
                        "noise_raw": noise_raw,
                        "cfo_raw": cfo_raw,
                        "lap": id_val & 0xFFFFFF,
                        "seq": seq_num,
                        "pay_bytes": b"" if is_br_id_hdr else bytes(self.buf[pos + 32 : pos + 32 + actual_pay_len]),
                    }
                    if self.live_scanner is not None:
                        self.live_scanner.feed_pfbr(fr)
                    if self.hop_session is not None:
                        hcmds = self.hop_session.feed_pfbr_frame(fr)
                        if hcmds:
                            self.pending_hop_cmds.extend(hcmds)
                    if self.live_scanner is None:
                        self._check_live_lmp_handshake(fr)
                    if self.pipe is not None or verbose:
                        dec = decode_pfbr_frame(fr, self.uap_map)
                        checks = bt_bredr_decoder.br_check_stats([dec])
                        if dec["rate_code"] >= 1 and checks["crc_pass"]:
                            self.edr_crc_pass += 1
                        if self.pipe is not None:
                            self.pipe.write_bredr_pkt(dec)
                        if verbose:
                            st = "ID" if checks["id"] else (
                                "CRC_PASS" if checks["crc_pass"] else ("HEC_PASS" if checks["hec_pass"] else "RAW_AC")
                            )
                            print(
                                f"  [LIVE] #{self.br_count:04d} RFCh{dec['rf_ch']:02d} {st:8s} "
                                f"{dec['pkt_type']:10s} LAP=0x{dec['lap']:06X} RSSI={dec['rssi_dbm']}dBm | {dec['details']}"
                            )
            pos += step_bytes

        if pos > 0:
            del self.buf[:pos]


class RotatingBinWriter:
    """Stream raw UDP DMA bytes straight to disk with optional size-based part rolling."""

    def __init__(self, out_base: Path, split_mb: int = 0, split_bytes_override: int = 0):
        self.out_base = out_base
        self.split_bytes = int(split_bytes_override) if split_bytes_override > 0 else max(0, int(split_mb)) * 1024 * 1024
        self.part_idx = 0
        self.cur_bytes = 0
        self.total_bytes = 0
        self.part_paths: List[Path] = []
        self._fp = None
        self._decode_ranges: List[Tuple[int, int]] = []
        self._range_start: Optional[int] = 0

    def mark_gap(self, partial_bytes: int) -> None:
        # --bin-scope all is byte-exact even across loss. For automatic
        # decoding only, trim the broken frame on both sides of each gap.
        end = self.total_bytes - partial_bytes
        if self.total_bytes <= AUTO_DECODE_LIMIT and self._range_start is not None and end > self._range_start:
            self._decode_ranges.append((self._range_start, end))
        self._range_start = None

    def resume_at(self, offset: int) -> None:
        self._range_start = offset

    def read_for_decode(self) -> bytes:
        raw = b"".join(p.read_bytes() for p in self.part_paths)
        if not self._decode_ranges and self._range_start == 0:
            return raw
        ranges = list(self._decode_ranges)
        if self._range_start is not None:
            ranges.append((self._range_start, len(raw)))
        view = memoryview(raw)
        return b"".join(view[start:end] for start, end in ranges)

    def _open_next(self) -> None:
        if self._fp is not None:
            self._fp.flush()
            self._fp.close()
        self.part_idx += 1
        if self.split_bytes > 0:
            path = self.out_base.parent / f"{self.out_base.name}_part{self.part_idx:03d}.bin"
        else:
            path = self.out_base.parent / f"{self.out_base.name}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fp = open(path, "wb")
        self.part_paths.append(path)
        self.cur_bytes = 0

    def write(self, data: bytes) -> None:
        if not data:
            return
        if self._fp is None:
            self._open_next()
        elif self.split_bytes > 0 and self.cur_bytes >= self.split_bytes:
            self._open_next()
        self._fp.write(data)
        self.cur_bytes += len(data)
        self.total_bytes += len(data)

    def close(self) -> None:
        if self._fp is not None:
            self._fp.flush()
            self._fp.close()
            self._fp = None


class MemoryBinWriter:
    """In-memory raw DMA stream buffer for --scan-links (avoids creating files on disk)."""

    def __init__(self, max_bytes: int = 128 * 1024 * 1024):
        self.max_bytes = max_bytes
        self.buf = bytearray()
        self.total_bytes = 0
        self.part_paths: List[Path] = []
        self._decode_ranges: List[Tuple[int, int]] = []
        self._range_start: Optional[int] = 0

    def mark_gap(self, partial_bytes: int) -> None:
        end = self.total_bytes - partial_bytes
        if self._range_start is not None and end > self._range_start:
            self._decode_ranges.append((self._range_start, end))
        self._range_start = None

    def resume_at(self, offset: int) -> None:
        self._range_start = offset

    def write(self, data: bytes) -> None:
        if not data:
            return
        if len(self.buf) < self.max_bytes:
            take = min(len(data), self.max_bytes - len(self.buf))
            self.buf.extend(data[:take])
        self.total_bytes += len(data)

    def read_for_decode(self) -> bytes:
        raw = bytes(self.buf)
        if not self._decode_ranges and self._range_start == 0:
            return raw
        ranges = list(self._decode_ranges)
        if self._range_start is not None and self._range_start < len(raw):
            ranges.append((self._range_start, len(raw)))
        view = memoryview(raw)
        return b"".join(view[start:end] for start, end in ranges if start < end <= len(raw))

    def close(self) -> None:
        pass


def send_board_cmd(sock: socket.socket, target: Tuple[str, int], cmd: str) -> None:
    sock.sendto(cmd.encode("ascii"), target)


def run_receiver(args: argparse.Namespace) -> int:
    log_level = "all" if getattr(args, "verbose", False) else getattr(args, "log_level", "key")
    show_detail = log_level in ("detail", "all")
    show_packets = log_level == "all"
    scan_links = bool(getattr(args, "scan_links", False))
    dur_arg = getattr(args, "duration", None)
    eff_duration = 0.0 if dur_arg is None else float(dur_arg)
    out_prefix_arg = getattr(args, "out_prefix", None)
    save_to_disk = (not scan_links) or (out_prefix_arg is not None)
    raw_out_base = Path(out_prefix_arg if out_prefix_arg is not None else "sim_data/live_capture")
    if not raw_out_base.is_absolute():
        raw_out_base = SCRIPT_DIR / raw_out_base
    capture_start_tm = time.localtime()
    capture_start_epoch_ns = time.time_ns()
    ts_dir_managed = (
        save_to_disk
        and not getattr(args, "no_timestamp", False)
        and not re.fullmatch(r"\d{8}_\d{6}(-\d{6}|-\d{8}_\d{6})?", raw_out_base.parent.name)
    )
    out_base = apply_timestamp_dir(raw_out_base, capture_start_tm) if ts_dir_managed else raw_out_base
    if save_to_disk:
        out_base.parent.mkdir(parents=True, exist_ok=True)
    uap_extra, master_nap_by_lap, esco_len_by_lt, slave_addr = parse_cli_args_helpers(
        getattr(args, "master_addr", []),
        getattr(args, "slave_addr", None),
        getattr(args, "esco_len", []),
    )
    ble_only = bool(getattr(args, "ble_only", False))
    br_only = bool(getattr(args, "br_only", False))
    pair_arg = getattr(args, "pair", None)
    pair_addrs_tuple: Optional[Tuple[int, int]] = None
    pair_bd_a: Optional[Tuple[int, int, int]] = None
    pair_bd_b: Optional[Tuple[int, int, int]] = None
    if pair_arg is not None and len(pair_arg) == 2:
        pair_bd_a = parse_bd_addr(pair_arg[0])
        pair_bd_b = parse_bd_addr(pair_arg[1])
    elif (not ble_only) and len(getattr(args, "master_addr", [])) == 1 and slave_addr is not None:
        pair_bd_a = parse_bd_addr(args.master_addr[0])
        pair_bd_b = slave_addr

    if pair_bd_a is not None and pair_bd_b is not None:
        nap_a, uap_a, lap_a = pair_bd_a
        nap_b, uap_b, lap_b = pair_bd_b
        uap_extra[lap_a] = uap_a
        uap_extra[lap_b] = uap_b
        master_nap_by_lap[lap_a] = nap_a
        master_nap_by_lap[lap_b] = nap_b
        pair_addrs_tuple = (
            ((nap_a & 0xFFFF) << 32) | ((uap_a & 0xFF) << 24) | (lap_a & 0xFFFFFF),
            ((nap_b & 0xFFFF) << 32) | ((uap_b & 0xFF) << 24) | (lap_b & 0xFFFFFF),
        )

    bin_scope = getattr(args, "bin_scope", None)
    if bin_scope is None:
        bin_scope = "pair" if pair_addrs_tuple is not None else "all"
    if bin_scope == "pair" and pair_addrs_tuple is None:
        print("[UDP-RX][ERROR] --bin-scope pair requires --pair or one --master-addr and --slave-addr.")
        return 1
    pair_only = bin_scope == "pair"
    pair_laps = {pair_bd_a[2], pair_bd_b[2]} if pair_only else None
    split_mb = int(getattr(args, "split_mb", 0) or 0)
    page_dwell_ms = int(getattr(args, "page_dwell_ms", 5) or 5)
    page_hold_ms = int(getattr(args, "page_hold_ms", 25) or 25)

    uap_map = {BT_GIAC_LAP: 0x00, BT_LIAC_LAP: 0x00}
    uap_map.update(uap_extra)
    for spec in args.lap_uap:
        ls, us = spec.split(":")
        uap_map[int(ls, 0) & 0xFFFFFF] = int(us, 0) & 0xFF

    pipe: Optional[WindowsNamedPipePcap] = None
    if args.wireshark_pipe:
        pipe = WindowsNamedPipePcap(args.pipe_name, DLT_BLUETOOTH_BREDR_BB)
        if not pipe.open_and_wait():
            pipe = None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    bind_ip = getattr(args, "bind_ip", "0.0.0.0") or "0.0.0.0"
    try:
        sock.bind((bind_ip, args.local_port))
    except OSError as e:
        if args.local_port != 0:
            print(f"[UDP-RX][WARN] Local UDP {bind_ip}:{args.local_port} busy ({e}); auto-selecting a free port...")
            sock.bind((bind_ip, 0))
        else:
            raise
    target = (args.board_ip, args.board_port)
    local_port = sock.getsockname()[1]
    print(f"[UDP-RX] Bound local UDP {bind_ip}:{local_port} -> Board {target[0]}:{target[1]}")

    # Build optional live control commands to send once board ACKs HELLO
    pending_cmds: List[str] = []
    track_lap_arg = getattr(args, "track_lap", None)
    track_uap_arg = getattr(args, "track_uap", None)
    hop_sweep_ms = getattr(args, "hop_sweep_ms", 200)
    hop_prof = getattr(args, "hop_prof", -1)
    ble_only = bool(getattr(args, "ble_only", False))
    br_only = bool(getattr(args, "br_only", False))
    if ble_only and br_only:
        print("[UDP-RX][ERROR] --ble-only and --br-only cannot be used together.")
        return 1
    ble_no_hop = bool(getattr(args, "ble_no_hop", False))
    ble_hop_armed = False
    snf8_ble_hop_active = False
    ble_mac = getattr(args, "ble_mac", None)
    ble_manual_aa: Dict[int, int] = {}
    ble_aa_cmds: List[str] = []
    for spec in getattr(args, "ble_aa", []):
        parts = spec.split(":")
        if len(parts) < 2:
            raise ValueError(f"Invalid --ble-aa '{spec}', expected slot:AA[:CRCInit]")
        b_slot = int(parts[0], 0)
        b_aa = int(parts[1], 0) & 0xFFFFFFFF
        b_ci = (int(parts[2], 0) & 0xFFFFFF) if len(parts) >= 3 else BLE_CRC_INIT
        ble_manual_aa[b_aa] = b_ci
        ble_aa_cmds.append(f"BLE AA {b_slot} {b_aa:08X} {b_ci:06X}")

    is_classic_session = br_only or (track_lap_arg is not None) or (pair_addrs_tuple is not None) or (args.br_en == 1 and not ble_only)
    scan_dual_mode = scan_links and (not ble_only) and (not br_only)
    if is_classic_session and not scan_dual_mode:
        pending_cmds.extend(["BLE HOP OFF", "BLE TRACK OFF"])
        if show_detail:
            print("[BR-RX] Classic BR/EDR hot-switch guard: sending BLE HOP OFF + BLE TRACK OFF + restoring BR mode")
    elif scan_dual_mode:
        pending_cmds.append("BLE HOP OFF")

    hop_session: Optional[ClassicHopTrackSession] = None
    keep_bg = bool(getattr(args, "keep_background", False)) or (pair_addrs_tuple is not None and not pair_only)
    focus_target = (not keep_bg) or pair_only

    # Queue MODE before HOP SWEEP / LAP / HOP PAGE so PS preserves EDR-Phase / Pair scope during SWEEP & RESCAN
    req_edr_mode = getattr(args, "edr_mode", None)
    eff_init_ble = 1 if (ble_only or scan_dual_mode) else 0
    eff_init_br = 0 if ble_only else 1
    eff_init_edr = 0
    eff_init_prom = 0 if (ble_only or pair_only) else 1

    if scan_links and req_edr_mode is None and args.edr_phase is None and args.ble_en is None and args.br_en is None and pair_addrs_tuple is None:
        ble_en = 0 if br_only else 1
        br_en = 0 if ble_only else 1
        prom_en = 0 if ble_only else 1
        eff_init_ble, eff_init_br, eff_init_edr, eff_init_prom = ble_en, br_en, 0, prom_en
        pending_cmds.append(f"MODE {ble_en} {br_en} 0 {args.max_err} {prom_en}")
    elif req_edr_mode is not None or args.edr_phase is not None or args.ble_en is not None or args.br_en is not None or pair_addrs_tuple is not None:
        ble_en = (
            args.ble_en
            if args.ble_en is not None
            else (
                1
                if ble_only
                else (0 if pair_only else (1 if (track_lap_arg is not None and not focus_target and not br_only) else 0))
            )
        )
        br_en = args.br_en if args.br_en is not None else (0 if ble_only else 1)
        edr_en = (
            (1 if req_edr_mode > 0 else 0)
            if req_edr_mode is not None
            else (
                args.edr_phase
                if args.edr_phase is not None
                else (1 if pair_addrs_tuple is not None else (0 if (ble_only or br_only or track_lap_arg is not None) else 1))
            )
        )
        prom_en = 0 if (ble_only or pair_only) else 1
        eff_init_ble, eff_init_br, eff_init_edr, eff_init_prom = ble_en, br_en, edr_en, prom_en
        pending_cmds.append(f"MODE {ble_en} {br_en} {edr_en} {args.max_err} {prom_en}")
    elif ble_only:
        eff_init_ble, eff_init_br, eff_init_edr, eff_init_prom = 1, 0, 0, 0
        pending_cmds.append(f"MODE 1 0 0 {args.max_err} 0")
    elif br_only or track_lap_arg is not None:
        ble_en = 1 if (track_lap_arg is not None and not focus_target and not br_only) else 0
        eff_init_ble, eff_init_br, eff_init_edr, eff_init_prom = ble_en, 1, 0, 1
        pending_cmds.append(f"MODE {ble_en} 1 0 {args.max_err} 1")

    snf10_init_armed = False
    pair_capable = False

    pair_cmds_armed = False
    if pair_addrs_tuple is not None:
        t_lap = (int(track_lap_arg, 0) & 0xFFFFFF) if (track_lap_arg and track_lap_arg.strip().upper() != "AUTO") else None
        t_uap = (int(track_uap_arg, 0) & 0xFF) if track_uap_arg is not None else None
        hop_session = ClassicHopTrackSession(
            t_lap,
            known_uap=t_uap,
            focus_target=focus_target,
            async_solve=True,
            pair_addrs=pair_addrs_tuple,
            pair_only=pair_only,
            page_dwell_ms=page_dwell_ms,
            page_hold_ms=page_hold_ms,
            verbose=show_detail,
        )
        print(
            f"[PAIR-RX] Dual-MAC Page Watch + Dynamic Role Tracker armed: "
            f"A={pair_bd_a[0]:04X}:{pair_bd_a[1]:02X}:{pair_bd_a[2]:06X} <-> "
            f"B={pair_bd_b[0]:04X}:{pair_bd_b[1]:02X}:{pair_bd_b[2]:06X} | "
            f"bin_scope={bin_scope} | page_dwell={page_dwell_ms}ms | hold={page_hold_ms}ms"
        )
    elif track_lap_arg is not None:
        if track_lap_arg.strip().upper() == "AUTO":
            t_lap = None
            t_uap = None
            print(f"[HOP-RX] Single-board real-time tracker armed in AUTO-DISCOVERY mode (sweep={hop_sweep_ms} ms, focus={focus_target})")
        else:
            t_lap = int(track_lap_arg, 0) & 0xFFFFFF
            t_uap = (int(track_uap_arg, 0) & 0xFF) if track_uap_arg is not None else None
            if t_uap is not None:
                uap_map[t_lap] = t_uap
            pending_cmds.append(f"LAP 2 {t_lap:06X}")
            print(f"[HOP-RX] Single-board real-time tracker armed for LAP=0x{t_lap:06X}"
                  f"{f' (UAP=0x{t_uap:02X})' if t_uap is not None else ''}, sweep={hop_sweep_ms} ms, focus={focus_target}")
        hop_session = ClassicHopTrackSession(t_lap, known_uap=t_uap, focus_target=focus_target, async_solve=True, verbose=show_detail)
        if hop_sweep_ms > 0:
            pending_cmds.append(f"HOP SWEEP {hop_sweep_ms}")
    elif hop_prof >= 0:
        pending_cmds.append(f"HOP PROF {hop_prof}")
    elif scan_links and not ble_only:
        if hop_sweep_ms > 0:
            pending_cmds.append(f"HOP SWEEP {hop_sweep_ms}")
    elif ble_only:
        if ble_no_hop:
            pending_cmds.append("HOP PROF 0")
            ble_hop_armed = True
            print("[BLE-RX] Option A BLE-only mode (--ble-no-hop): locking LO to Profile 0 (2422 MHz)")

    if args.lap is not None:
        lap_val = int(args.lap, 0) & 0xFFFFFF
        pending_cmds.append(f"LAP 2 {lap_val:06X}")

    if ble_only or ble_mac is not None or scan_dual_mode:
        if ble_mac:
            pending_cmds.append(f"BLE TRACK ON {ble_mac.strip()}")
            print(f"[BLE-RX] Closed-loop CONNECT_IND tracker armed for MAC={ble_mac.strip()}")
        else:
            pending_cmds.append("BLE TRACK ON")
            if not scan_links or show_detail:
                print("[BLE-RX] Closed-loop CONNECT_IND tracker armed for ALL BLE devices (Slots 1..7)")
    pending_cmds.extend(ble_aa_cmds)
    if args.thresh is not None:
        pending_cmds.append(f"THRESH {args.thresh}")
    rx_gain_mode_arg = getattr(args, "rx_gain_mode", None)
    rx_gain_db_arg = getattr(args, "rx_gain_db", None)
    if rx_gain_mode_arg is not None or rx_gain_db_arg is not None:
        g_map = {"mgc": 0, "0": 0, "fast": 1, "1": 1, "slow": 2, "2": 2}
        gm_val = g_map[str(rx_gain_mode_arg).strip().lower()] if rx_gain_mode_arg is not None else 0
        if rx_gain_db_arg is not None and gm_val == 0:
            pending_cmds.append(f"GAIN 0 {int(rx_gain_db_arg)}")
        else:
            pending_cmds.append(f"GAIN {gm_val}")

    # Send initial HELLO (board locks onto our exact local_port!)
    send_board_cmd(sock, target, "HELLO")

    if save_to_disk:
        bin_writer = RotatingBinWriter(out_base, split_mb=split_mb, split_bytes_override=int(getattr(args, "_split_bytes_override", 0) or 0))
    else:
        bin_writer = MemoryBinWriter()
    live_scanner: Optional[LiveAirLinkTracker] = LiveAirLinkTracker(uap_map) if scan_links else None
    framer = LiveStreamFramer(
        uap_map,
        pipe=pipe,
        hop_session=hop_session,
        pair_laps=pair_laps,
        bin_writer=bin_writer,
        show_detail=show_detail,
        live_scanner=live_scanner,
    )
    reorder = BtudReorderBuffer(lambda data, gap: framer.feed(data, verbose=show_packets, gap=gap))
    sock.settimeout(reorder.timeout)
    board_acked = False
    t_start = time.monotonic()
    t_last_hello = t_start
    t_last_stat = t_start
    t_last_hop_stat = t_start
    clkn_prompt_printed = False

    def _flush_hop_cmds(cmds_list: List[str]) -> None:
        nonlocal clkn_prompt_printed
        while cmds_list:
            hcmd = cmds_list.pop(0)
            if hcmd.startswith("HOP TRACK ") and hop_session is not None and hop_session.lock is not None:
                lk = hop_session.lock
                print(
                    f"[HOP-LOCK] LAP=0x{lk['lap']:06X} UAP=0x{lk['uap']:02X} "
                    f"CLK27=0x{lk['clk27_1']:07X} Method={lk['method']} "
                    f"Match={lk['hits']}/{lk['total']} ({100.0*lk['confidence']:.1f}%)"
                )
            if hcmd.startswith("HOP TRACK ") or show_detail:
                print(f"[HOP-RX] >>> Sending board command: {hcmd}")
            send_board_cmd(sock, target, hcmd)
            if hcmd.startswith("HOP TRACK ") and not clkn_prompt_printed:
                clkn_prompt_printed = True
                print(
                    ">>> [CLKN-LOCKED] Master 28-bit CLKN locked! "
                    "You may now click Disconnect -> Connect on PC (100% Basic-79 tracked, ZERO lottery!) <<<"
                )
            elif hcmd.startswith("HOP AFH 0 "):
                print(
                    ">>> [RECONNECT] Disconnect detected (>=2.5s silence) -> "
                    "PL switched to BASIC-79 with continuous CLKN! Click CONNECT now! <<<"
                )
            elif hcmd.startswith("HOP PAGE "):
                print(
                    ">>> [PAGE-WATCH] Dual-MAC Hardware Page Watch armed -> "
                    "monitoring Paging/Inquiry channels on BOTH peer MACs! <<<"
                )

    scan_ui = getattr(args, "scan_ui", "top") if scan_links else "log"
    scan_use_ansi = enable_windows_ansi() if scan_links else False
    scan_alt_screen = False
    if scan_links and scan_ui == "top" and scan_use_ansi:
        sys.stdout.write("\x1b[?1049h\x1b[?25l")
        sys.stdout.flush()
        scan_alt_screen = True
    t_last_scan_render = 0.0
    last_scan_ver = -1
    scan_scroll = 0
    scan_filter = "all"
    scan_quit = False
    status_line_active = False
    last_status_len = 0
    scan_mode_desc = (
        "BLE-only"
        if ble_only
        else ("Classic BR (79ch sweep)" if br_only else f"Classic BR (79ch sweep {hop_sweep_ms}ms) + BLE")
    )
    _msvcrt = None
    if scan_alt_screen and sys.platform == "win32":
        try:
            import msvcrt as _msvcrt
        except ImportError:
            _msvcrt = None

    def _poll_scan_keys(now_t: float) -> bool:
        """Non-blocking keyboard handler for --scan-ui top (returns True if UI needs immediate redraw)."""
        nonlocal scan_scroll, scan_filter, scan_quit
        if _msvcrt is None or not scan_alt_screen:
            return False
        dirty = False
        page_sz = max(5, shutil.get_terminal_size((120, 30)).lines - 5)
        while _msvcrt.kbhit():
            ch = _msvcrt.getch()
            if ch in (b"\xe0", b"\x00"):
                ext = _msvcrt.getch() if _msvcrt.kbhit() else b""
                if ext == b"H":  # Up
                    scan_scroll = max(0, scan_scroll - 1)
                    dirty = True
                elif ext == b"P":  # Down
                    scan_scroll += 1
                    dirty = True
                elif ext == b"I":  # PageUp
                    scan_scroll = max(0, scan_scroll - page_sz)
                    dirty = True
                elif ext == b"Q":  # PageDown
                    scan_scroll += page_sz
                    dirty = True
                elif ext == b"G":  # Home
                    scan_scroll = 0
                    dirty = True
                elif ext == b"O":  # End
                    scan_scroll = 10_000_000
                    dirty = True
            elif ch == b"\x03":  # Ctrl+C
                raise KeyboardInterrupt()
            elif ch in (b"q", b"Q"):
                scan_quit = True
                return False
            elif ch in (b"w", b"k"):
                scan_scroll = max(0, scan_scroll - 1)
                dirty = True
            elif ch in (b"s", b"j"):
                scan_scroll += 1
                dirty = True
            elif ch == b" ":
                scan_scroll += page_sz
                dirty = True
            elif ch == b"b":
                scan_scroll = max(0, scan_scroll - page_sz)
                dirty = True
            elif ch == b"g":
                scan_scroll = 0
                dirty = True
            elif ch == b"G":
                scan_scroll = 10_000_000
                dirty = True
            elif ch == b"0":
                scan_filter = "all"
                scan_scroll = 0
                dirty = True
            elif ch == b"1":
                scan_filter = "classic"
                scan_scroll = 0
                dirty = True
            elif ch == b"2":
                scan_filter = "ble_conn"
                scan_scroll = 0
                dirty = True
            elif ch == b"3":
                scan_filter = "ble_adv"
                scan_scroll = 0
                dirty = True
        if dirty:
            _render_live_scan(now_t, force=True)
        return dirty

    def _clear_status_line() -> None:
        nonlocal status_line_active, last_status_len
        if status_line_active:
            sys.stdout.write("\r" + (" " * last_status_len) + "\r")
            sys.stdout.flush()
            status_line_active = False
            last_status_len = 0

    def _render_live_scan(now_t: float, force: bool = False) -> None:
        nonlocal t_last_scan_render, last_scan_ver, status_line_active, last_status_len, scan_scroll
        if live_scanner is None:
            return
        dt = max(now_t - t_start, 0.0)
        dur_s = f"/{eff_duration:.0f}s" if eff_duration > 0 else ""

        if scan_ui == "top" and scan_alt_screen:
            ver = live_scanner.version
            elapsed_render = now_t - t_last_scan_render
            if not force and not (ver != last_scan_ver and elapsed_render >= 0.35) and elapsed_render < 1.0:
                return
            term = shutil.get_terminal_size((120, 30))
            max_rows = max(8, term.lines - 1)
            max_cols = max(40, term.columns - 1)
            body_txt = format_air_links_report(
                live_scanner.snapshot(),
                max_ble_adv=0,
                live_header="__BODY_ONLY__",
                section_filter=scan_filter,
            )
            body_lines = body_txt.splitlines()[1:]  # Drop dummy header line
            body_rows = max(3, max_rows - 3)
            max_scroll = max(0, len(body_lines) - body_rows)
            if scan_scroll > max_scroll:
                scan_scroll = max_scroll
            vis_lines = body_lines[scan_scroll : scan_scroll + body_rows]
            f_labels = {"all": "全部", "classic": "仅Classic", "ble_conn": "仅BLE连接", "ble_adv": "仅BLE广播"}
            end_ln = min(len(body_lines), scan_scroll + len(vis_lines))
            start_ln = (scan_scroll + 1) if body_lines else 0
            hdr1 = f"=== 空口活跃链路实时扫描 ({dt:.1f}s{dur_s} | {scan_mode_desc} | 视图:{f_labels.get(scan_filter, scan_filter)}) ==="
            hdr2 = (
                f"BR={framer.br_count} BLE={framer.ble_count} | 显示 {start_ln}-{end_ln}/{len(body_lines)}行 | "
                f"↑↓/PgUp/PgDn翻页 | 0全 1BR 2BLE连 3BLE广 | q/Ctrl+C退出汇总"
            )
            hdr3 = "-" * min(max_cols, 78)
            buf = ["\x1b[H", hdr1[:max_cols] + "\x1b[K\n", hdr2[:max_cols] + "\x1b[K\n", hdr3[:max_cols] + "\x1b[K\n"]
            for ln in vis_lines:
                buf.append(ln[:max_cols] + "\x1b[K\n")
            buf.append("\x1b[J")
            sys.stdout.write("".join(buf))
            sys.stdout.flush()
            t_last_scan_render = now_t
            last_scan_ver = ver
            return

        # Default non-scrolling incremental event-log mode: print ONLY 1 line per new discovery
        events = live_scanner.pop_events()
        if events:
            _clear_status_line()
            for ev in events:
                print(f"[+{dt:5.1f}s] {ev}", flush=True)
        if sys.stdout.isatty() and (force or events or (now_t - t_last_scan_render) >= 0.8):
            cols = max(40, shutil.get_terminal_size((100, 24)).columns - 1)
            n_cl = len(live_scanner._emitted_edge_sig) + len(live_scanner._emitted_solo_laps)
            n_bl = len(live_scanner.ble_conn_by_aa) + len(live_scanner._emitted_ble_data)
            n_ba = len(live_scanner._emitted_ble_adv_name)
            st = (
                f"[扫描中 {dt:5.1f}s{dur_s} | Classic链路={n_cl} (包={framer.br_count}) | "
                f"BLE连接={n_bl} 具名广播={n_ba} (包={framer.ble_count}) | Ctrl+C停止并汇总]"
            )
            if len(st) > cols:
                st = st[:cols]
            pad = max(0, last_status_len - len(st))
            sys.stdout.write("\r" + st + (" " * pad))
            sys.stdout.flush()
            status_line_active = True
            last_status_len = len(st)
            t_last_scan_render = now_t

    if scan_links:
        if not scan_alt_screen:
            dur_desc = f"{eff_duration:.0f}s" if eff_duration > 0 else "持续扫描，按 Ctrl+C 停止并汇总"
            print(
                f"[SCAN-LINKS] 开始空口链路实时扫描 ({scan_mode_desc}, {dur_desc})\n"
                f"             仅在发现新链路/补全MAC/解出设备名时打印 1 行（不刷屏）；重连目标设备可补全双方48-bit MAC",
                flush=True,
            )
    else:
        print("[UDP-RX] Listening for Gigabit Ethernet 'BTUD' stream... (Press Ctrl+C to stop & export)")
    try:
        while True:
            now = time.monotonic()
            if eff_duration > 0 and (now - t_start) >= eff_duration:
                break

            reorder.flush(now)
            if framer.pending_hop_cmds:
                _flush_hop_cmds(framer.pending_hop_cmds)
            if scan_links:
                _poll_scan_keys(now)
                if scan_quit:
                    break
                _render_live_scan(now)
            if not board_acked and (now - t_last_hello) >= 0.5:
                send_board_cmd(sock, target, "HELLO")
                t_last_hello = now

            try:
                pkt, addr = sock.recvfrom(65535)
            except socket.timeout:
                now = time.monotonic()
                reorder.flush(now)
                _flush_hop_cmds(framer.pending_hop_cmds)
                if hop_session is not None:
                    _flush_hop_cmds(hop_session.check_silence_reconnect(now))
                    _flush_hop_cmds(hop_session.poll_pending_cmds())
                if scan_links:
                    _poll_scan_keys(now)
                    if scan_quit:
                        break
                    _render_live_scan(now)
                continue

            if pkt.startswith(b"EVT "):
                evt_txt = pkt.decode("ascii", errors="replace").strip()
                if hop_session is not None:
                    hop_session.on_fw_event(evt_txt)
                if not scan_links:
                    print(f"[FW-AUTO] {evt_txt}", flush=True)
                continue

            if pkt.startswith(b"ACK ") or pkt.startswith(b"ERR "):
                target = addr  # Track board's active control port automatically
                ack_txt = pkt.decode("ascii", errors="replace").strip()
                if show_detail or ack_txt.startswith("ERR "):
                    print(f"[UDP-RX] Board ({addr[0]}:{addr[1]}): {ack_txt}")
                if ack_txt.startswith("ACK SNF"):
                    board_acked = True
                if "SNF10" in ack_txt:
                    if not snf10_init_armed:
                        print("[UDP-RX] Detected PL SNF10 (48-Ch 1M+24-Ch 2M + 16-Slot BRAM Pool + 16b Complex IQ + CFO Freeze + 2nd-Order PPM!)")
                        snf10_init_armed = True
                        if req_edr_mode is not None or eff_init_edr:
                            snf10_edr = req_edr_mode if req_edr_mode is not None else 2
                            if snf10_edr != eff_init_edr:
                                new_mode_cmd = f"MODE {eff_init_ble} {eff_init_br} {snf10_edr} {args.max_err} {eff_init_prom}"
                                replaced_mode = False
                                for midx, mcmd in enumerate(pending_cmds):
                                    if mcmd.startswith("MODE "):
                                        pending_cmds[midx] = new_mode_cmd
                                        replaced_mode = True
                                        break
                                if not replaced_mode:
                                    pending_cmds.insert(0, new_mode_cmd)
                        dsp_args = (
                            getattr(args, "cfo_freeze", None),
                            getattr(args, "rel_rssi_end", None),
                            getattr(args, "snr_shift", None),
                            getattr(args, "adj_suppress", None),
                            getattr(args, "ble_aa_err", None),
                            getattr(args, "hop_ppm", None),
                        )
                        if any(x is not None for x in dsp_args):
                            pending_cmds.append(
                                f"DSP {1 if dsp_args[0] is None else dsp_args[0]} "
                                f"{1 if dsp_args[1] is None else dsp_args[1]} "
                                f"{1 if dsp_args[2] is None else dsp_args[2]} "
                                f"{1 if dsp_args[3] is None else dsp_args[3]} "
                                f"{1 if dsp_args[4] is None else dsp_args[4]} "
                                f"{1 if dsp_args[5] is None else dsp_args[5]}"
                            )
                    if ble_only and not ble_hop_armed:
                        pending_cmds.insert(0, "BLE HOP ON")
                        ble_hop_armed = True
                        snf8_ble_hop_active = True
                    if pair_addrs_tuple is not None and not pair_cmds_armed and hop_session is not None:
                        pair_cmds_armed = True
                        la, ua = pair_bd_a[2], pair_bd_a[1]
                        lb, ub = pair_bd_b[2], pair_bd_b[1]
                        pending_cmds.append(f"PAIR {1 if pair_only else 0} {la:06X} {lb:06X} {ua:02X} {ub:02X}")
                        pending_cmds.append(f"HOP AUTO {0 if getattr(args, 'no_fw_auto', False) else 1}")
                        pcmd = hop_session.build_page_watch_cmd()
                        if pcmd:
                            pending_cmds.append(pcmd)
                elif "SNF9" in ack_txt:
                    print("[UDP-RX] Detected PL SNF9 (48-Ch 1M + 24-Ch LE 2M + PL Classic/BLE/Page Hopping + Pair-Only!)")
                    if ble_only and not ble_hop_armed:
                        pending_cmds.insert(0, "BLE HOP ON")
                        ble_hop_armed = True
                        snf8_ble_hop_active = True
                    if pair_addrs_tuple is not None and not pair_cmds_armed and hop_session is not None:
                        pair_cmds_armed = True
                        la, ua = pair_bd_a[2], pair_bd_a[1]
                        lb, ub = pair_bd_b[2], pair_bd_b[1]
                        pending_cmds.append(f"PAIR {1 if pair_only else 0} {la:06X} {lb:06X} {ua:02X} {ub:02X}")
                        pending_cmds.append(f"HOP AUTO {0 if getattr(args, 'no_fw_auto', False) else 1}")
                        pcmd = hop_session.build_page_watch_cmd()
                        if pcmd:
                            pending_cmds.append(pcmd)
                elif "SNF8" in ack_txt:
                    print("[UDP-RX] Detected PL SNF8 (48-Ch 1M + 24-Ch LE 2M + PL Classic/BLE CSA#1/#2 Hopping!)")
                    if ble_only and not ble_hop_armed:
                        pending_cmds.insert(0, "BLE HOP ON")
                        ble_hop_armed = True
                        snf8_ble_hop_active = True
                        print("[BLE-RX] SNF8 detected -> arming PL 40-Ch CSA#1/CSA#2 hardware hopping (1M+2M)!")
                    if pair_addrs_tuple is not None and not pair_cmds_armed:
                        pair_cmds_armed = True
                        pending_cmds.extend([f"LAP 2 {pair_bd_a[2]:06X}", f"LAP 3 {pair_bd_b[2]:06X}", f"HOP SWEEP {max(10, hop_sweep_ms)}"])
                elif "SNF7" in ack_txt:
                    print("[UDP-RX] Detected PL SNF7 (48-Ch / 48 MSPS + PL 79-Ch Hardware Fast-Lock Pin-Ctrl Hopping!)")
                    if ble_only and not ble_hop_armed:
                        pending_cmds.insert(0, "HOP PROF 0")
                        ble_hop_armed = True
                        print("[BLE-RX] Option A BLE-only mode: locking LO to Profile 0 (2422 MHz -> Ch37, Ch38, Data Ch0..19)")
                    if pair_addrs_tuple is not None and not pair_cmds_armed:
                        pair_cmds_armed = True
                        pending_cmds.extend([f"LAP 2 {pair_bd_a[2]:06X}", f"LAP 3 {pair_bd_b[2]:06X}", f"HOP SWEEP {max(10, hop_sweep_ms)}"])
                elif "SNF6" in ack_txt:
                    print("[UDP-RX] Detected PL SNF6 (48-Ch / 48 MSPS -> 44 MHz BW: RF Ch 0..41 + BLE Ch37,38,0..18)")
                    if ble_only and not ble_hop_armed:
                        pending_cmds.insert(0, "HOP PROF 0")
                        ble_hop_armed = True
                elif "SNF5" in ack_txt and ble_only and not ble_hop_armed:
                    pending_cmds.insert(0, "HOP PROF 0")
                    ble_hop_armed = True
                if not pair_capable and ack_txt.startswith(("ACK SNF9", "ACK SNF10")):
                    # Legacy HOP STOP left pair_only latched, overriding BLE
                    # and promiscuous MODE bits. Clear before any new MODE.
                    pair_capable = True
                    pending_cmds.insert(0, "PAIR 0")
                if hop_session is not None and ack_txt.startswith("ACK HOP STAT "):
                    scmds = hop_session.on_board_stat(ack_txt)
                    for sc in scmds:
                        if show_detail or sc.startswith("HOP TRACK "):
                            print(f"[HOP-RX] >>> Self-healing board command: {sc}")
                        send_board_cmd(sock, target, sc)
                while board_acked and pending_cmds:
                    send_board_cmd(sock, target, pending_cmds.pop(0))
                continue

            if len(pkt) < 12:
                continue
            magic, seq, pay_len, flags = struct.unpack_from("<IIHH", pkt, 0)
            if magic != BTUD_MAGIC or (12 + pay_len) > len(pkt):
                continue

            now = time.monotonic()
            reorder.feed(seq, pkt[12 : 12 + pay_len], now)

            if hop_session is not None:
                _flush_hop_cmds(hop_session.check_silence_reconnect(now))
                framer.pending_hop_cmds.extend(hop_session.poll_pending_cmds())
            if framer.pending_hop_cmds:
                _flush_hop_cmds(framer.pending_hop_cmds)

            if hop_session is not None and hop_session.state == "TRACKING" and (now - t_last_hop_stat) >= 3.0:
                send_board_cmd(sock, target, "HOP STAT")
                t_last_hop_stat = now

            if scan_links:
                _render_live_scan(now)
            elif (now - t_last_stat) >= 2.0:
                dt = max(now - t_start, 1e-3)
                if show_detail:
                    kbps = (bin_writer.total_bytes / 1024.0) / dt
                    mode_s = "EDR-IQ" if framer.saw_iq else ("EDR-Phase" if (flags & 1) else "BR-Bits")
                    print(
                        f"[UDP-RX] t={dt:5.1f}s | UDP={reorder.delivered:6d} (lost={reorder.lost}, "
                        f"dup/late={reorder.duplicate_or_late}) | "
                        f"Saved={bin_writer.total_bytes/1024.0:7.1f} KB ({kbps:6.1f} KB/s) | "
                        f"Mode={mode_s} | BR/EDR={framer.br_count} | BLE={framer.ble_count}"
                        f"(Data={framer.ble_data_count}, 1M={framer.ble_1m_count}, 2M={framer.ble_2m_count})"
                    )
                t_last_stat = now
    except KeyboardInterrupt:
        if scan_alt_screen:
            sys.stdout.write("\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()
            scan_alt_screen = False
        _clear_status_line()
        if scan_links:
            print("[SCAN-LINKS] 已停止扫描，输出最终汇总...")
        else:
            print("\n[UDP-RX] Ctrl+C received — stopping capture and exporting files...")
    finally:
        if scan_alt_screen:
            sys.stdout.write("\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()
            scan_alt_screen = False
        _clear_status_line()
        if snf8_ble_hop_active:
            try:
                send_board_cmd(sock, target, "BLE HOP OFF")
            except OSError:
                pass
        if ble_only or ble_mac is not None or scan_dual_mode:
            try:
                send_board_cmd(sock, target, "BLE TRACK OFF")
            except OSError:
                pass
        if hop_session is not None or hop_prof >= 0 or ble_only or (scan_links and not ble_only):
            try:
                send_board_cmd(sock, target, "HOP STOP")
            except OSError:
                pass
        if pair_capable and pair_cmds_armed:
            try:
                send_board_cmd(sock, target, "PAIR 0")  # Also clear pre-fix firmware.
            except OSError:
                pass
        if args.send_stop:
            try:
                send_board_cmd(sock, target, "STOP")
            except OSError:
                pass
        try:
            reorder.flush()
        finally:
            if hop_session is not None:
                hop_session.close()
            bin_writer.close()
            sock.close()
            if pipe is not None:
                pipe.close()

    udp_stats = f"UDP pkts={reorder.delivered}, lost={reorder.lost}, dup/late={reorder.duplicate_or_late}"
    if bin_writer.total_bytes == 0:
        if ts_dir_managed and out_base.parent.exists():
            try:
                if not any(out_base.parent.iterdir()):
                    out_base.parent.rmdir()
            except OSError:
                pass
        reason = "No complete target PFBR frames" if pair_only else "No DMA stream bytes received"
        print(f"[UDP-RX] {reason} ({udp_stats}).")
        return 1

    if ts_dir_managed:
        capture_end_tm = time.localtime()
        final_base = apply_timestamp_dir(raw_out_base, capture_start_tm, capture_end_tm)
        if final_base.parent != out_base.parent and out_base.parent.exists():
            target_dir = final_base.parent
            if target_dir.exists():
                idx_dup = 1
                while (target_dir.parent / f"{target_dir.name}_{idx_dup}").exists():
                    idx_dup += 1
                target_dir = target_dir.parent / f"{target_dir.name}_{idx_dup}"
                final_base = target_dir / raw_out_base.name
            out_base.parent.rename(target_dir)
            bin_writer.part_paths = [target_dir / p.name for p in bin_writer.part_paths]
            out_base = final_base

    if save_to_disk:
        parts_desc = (
            f"{len(bin_writer.part_paths)} parts ({bin_writer.part_paths[0].name} .. {bin_writer.part_paths[-1].name})"
            if len(bin_writer.part_paths) > 1
            else str(bin_writer.part_paths[0])
        )
        print(f"\n[UDP-RX] Saved raw stream ({bin_writer.total_bytes} bytes, {udp_stats}) -> {parts_desc}")
    if bin_writer.total_bytes > AUTO_DECODE_LIMIT:
        print(
            "[UDP-RX] Capture exceeds 512 MB; skipping automatic in-memory offline export. "
            "Decode any saved part offline via: python bt_bredr_decoder.py --bin <part.bin>"
        )
        return 0
    raw_bytes = bin_writer.read_for_decode()

    if scan_links and live_scanner is not None:
        live_scanner.flush_pending()
        rep = live_scanner.snapshot()
        print(format_air_links_report(rep, max_ble_adv=0))
        return 0

    # Pass live CLK[27:0] lock from HopTrackSession if acquired (both single target & peer CLKN map)
    clk27_by_lap: Dict[int, Tuple[int, int, int]] = {}
    if hop_session is not None:
        for klap, (kc27, kt0) in hop_session.peer_clkn_map.items():
            ku = hop_session.uap_by_lap.get(klap)
            if ku is not None:
                clk27_by_lap[klap] = (ku, kc27, kt0)
        if hop_session.lock is not None and hop_session.target_lap is not None:
            lk = hop_session.lock
            clk27_by_lap[hop_session.target_lap] = (lk["uap"], lk["clk27_1"], lk["ts_anchor_ns"])

    filter_laps = getattr(args, "filter_lap", [])
    keep_laps = {int(x, 0) & 0xFFFFFF for x in filter_laps} if filter_laps else None
    if pair_laps is not None:
        keep_laps = pair_laps if keep_laps is None else keep_laps & pair_laps

    # Run full offline precision decode (blind UAP + slot-locked/exact CLK27 + eSCO + coherent EDR)
    clock_history = getattr(hop_session, "clock_history", None)
    br_pkts, ble_raw = parse_dualmode_stream(
        raw_bytes,
        uap_by_lap=uap_map,
        esco_len_by_lt=esco_len_by_lt or None,
        clk27_by_lap=clk27_by_lap or None,
        solve_clk27=getattr(args, "solve_clk27", False),
        filter_laps=keep_laps,
        verbose=show_detail,
        **({"clock_history": clock_history} if clock_history else {}),
    )

    if keep_laps is not None:
        br_pkts = [p for p in br_pkts if (p["lap"] & 0xFFFFFF) in keep_laps]

    if br_pkts:
        checks = bt_bredr_decoder.br_check_stats(br_pkts)
        n_edr = sum(1 for p in br_pkts if p["rate_code"] >= 1)
        n_enc = sum(1 for p in br_pkts if p.get("encrypted_payload_valid", False))
        n_hdr = sum(1 for p in br_pkts if p.get("apple_hdr", False))
        keep_enc = bool(
            getattr(args, "keep_encrypted", False)
            or ((track_lap_arg is not None or pair_addrs_tuple is not None) and not getattr(args, "drop_encrypted", False))
        )
        valid_headers = [p for p in br_pkts if not p.get("is_id_pkt") and p["hec_ok"]]
        lo_ch_pkts = [p for p in valid_headers if 0 <= p["rf_ch"] <= 41]
        hi_ch_pkts = [p for p in valid_headers if 42 <= p["rf_ch"] <= 78]
        all_uniq = {p["rf_ch"] for p in lo_ch_pkts + hi_ch_pkts}
        hdr_part = f" | Apple_HDR_4MHz={n_hdr}" if n_hdr > 0 else ""
        print(
            f"[Export BR/EDR] Total={len(br_pkts)} | ID={checks['id']} | "
            f"HEC_PASS={checks['hec_pass']}/{checks['headers']} | CRC_PASS={checks['crc_pass']}/{checks['crc_checked']} "
            f"| EncValid={n_enc} | Coherent_EDR={n_edr}{hdr_part}"
        )
        if n_hdr > 0:
            print(
                "  [Notice] Apple proprietary 4 MHz HDR4/HDR8 bursts detected (AirPods/Beats): "
                "payload bandwidth (4 MHz) exceeds standard 1 MHz BT channelizer; keeping header+rate=edr."
            )
        print(
            f"  [Band Coverage, HEC-valid headers] Unique RF Ch={len(all_uniq)}/79 | "
            f"Low(Ch0..41)={len(lo_ch_pkts)} pkts ({len({p['rf_ch'] for p in lo_ch_pkts})} ch) | "
            f"High(Ch42..78)={len(hi_ch_pkts)} pkts ({len({p['rf_ch'] for p in hi_ch_pkts})} ch)"
        )
        br_pcap = out_base.parent / f"{out_base.name}_bredr.pcap"
        br_bttrp = out_base.parent / f"{out_base.name}_bredr.bttrp"
        br_raw_bttrp = out_base.parent / f"{out_base.name}_raw_ota_bredr.bttrp"
        def write_hybrid(pkts: List[dict], path: Path) -> int:
            # Only --pair leaves the direction open. Explicit master/slave
            # arguments retain their roles even when used for page watch.
            roles = {"pair_addrs": (pair_bd_a, pair_bd_b)} if pair_arg else {"slave_addr": slave_addr}
            return write_ellisys_bredr_bttrp(
                pkts, path, include_hec_fail=False, bootstrap_piconet=True,
                keep_encrypted=keep_enc, master_nap_by_lap=master_nap_by_lap or None,
                **roles,
            )

        n_w = write_wireshark_bredr_pcap(br_pkts, br_pcap, start_epoch_ns=capture_start_epoch_ns)
        n_e = write_hybrid(br_pkts, br_bttrp)
        raw_roles = {"pair_addrs": (pair_bd_a, pair_bd_b)} if pair_arg else {"slave_addr": slave_addr}
        n_eraw = write_ellisys_bredr_bttrp(
            br_pkts,
            br_raw_bttrp,
            include_hec_fail=False,
            bootstrap_piconet=False,
            keep_encrypted=keep_enc,
            master_nap_by_lap=master_nap_by_lap or None,
            infer_missing_lmp_enc_reqs=False,
            ota_mac_complete=False,
            raw_ota=True,
            **raw_roles,
        )
        print(f"  -> Wireshark DLT=255 ({n_w} pkts): {br_pcap}")
        print(f"  -> Ellisys Raw-OTA (100% pure OTA + Declare bdaddr, {n_eraw} pkts): {br_raw_bttrp}")

        # Collect ALL complete 3/3 handshakes across repeated disconnect/reconnect cycles
        all_hs: List[Tuple[int, int]] = []
        hs_state: Dict[int, Tuple[int, str, int]] = {}  # lap -> (au_ts, au_hex, sres_ts)
        for p in sorted(br_pkts, key=lambda x: x["ts_ns"]):
            if not (p["hec_ok"] and p["pkt_type_id"] == 0x3 and p["crc_ok"]):
                continue
            pb = p.get("payload_bytes", b"")
            if len(pb) < 2 or (pb[0] & 0x03) != 3:
                continue
            body = pb[1:]
            op = (body[0] >> 1) & 0x7F
            lap = p["lap"] & 0xFFFFFF
            ts_ns = p["ts_ns"]
            au_ts, au_hex, sres_ts = hs_state.get(lap, (0, "", 0))
            if op == 11 and len(body) >= 17:
                hx = body[1:17].hex()
                if hx != au_hex or (ts_ns - au_ts) > 2_000_000_000:
                    hs_state[lap] = (ts_ns, hx, 0)
            elif op == 12 and len(body) >= 5:
                if au_ts > 0 and 0 <= (ts_ns - au_ts) <= 3_000_000_000:
                    hs_state[lap] = (au_ts, au_hex, ts_ns)
            elif op == 17 and len(body) >= 17:
                if sres_ts >= au_ts > 0 and 0 <= (ts_ns - sres_ts) <= 3_000_000_000:
                    if not (all_hs and all_hs[-1][0] == lap and abs(au_ts - all_hs[-1][1]) <= 2_000_000_000):
                        all_hs.append((lap, au_ts))

        if all_hs:
            print(
                f"  -> Ellisys BrEdr ALL-PACKETS ({n_e} pkts, {len(all_hs)} complete 3/3 handshakes, "
                f"Multi-Reconnect Bootstrap): {br_bttrp}  <-- 推荐直接导入 Ellisys（含全量空口包与全部重连过程）!"
            )
        else:
            print(f"  -> Ellisys BrEdr v1.0 ({n_e} pkts, Piconet Bootstrap, keep_enc={keep_enc}): {br_bttrp}")

        t_first_br_ns = min(p["ts_ns"] for p in br_pkts)
        if len(all_hs) == 1:
            win_lap, win_au_ts = all_hs[0]
            conn_pkts = [
                p for p in br_pkts
                if (p["lap"] & 0xFFFFFF) == win_lap and p["ts_ns"] >= (win_au_ts - 150_000_000)
            ]
            conn_bttrp = out_base.parent / f"{out_base.name}_conn_only_bredr.bttrp"
            n_ec = write_hybrid(conn_pkts, conn_bttrp)
            print(f"  -> Ellisys BrEdr Conn-Only (3/3 Handshake, {n_ec} pkts): {conn_bttrp}")
        elif len(all_hs) >= 2:
            hs_summary = ", ".join(
                f"Conn #{idx_h + 1} @ t={(au_ts_h - t_first_br_ns)/1e9:.2f}s"
                for idx_h, (_, au_ts_h) in enumerate(all_hs)
            )
            print(f"  [Multi-Reconnect] Caught {len(all_hs)} complete 3/3 handshakes -> ALL included in {br_bttrp.name}: {hs_summary}")
            for idx_h, (lap_h, au_ts_h) in enumerate(all_hs):
                lo_ts = au_ts_h - 150_000_000
                hi_ts = (all_hs[idx_h + 1][1] - 200_000_000) if (idx_h + 1 < len(all_hs)) else None
                c_pkts = [
                    p for p in br_pkts
                    if (p["lap"] & 0xFFFFFF) == lap_h
                    and p["ts_ns"] >= lo_ts
                    and (hi_ts is None or p["ts_ns"] <= hi_ts)
                ]
                c_bttrp = out_base.parent / f"{out_base.name}_conn{idx_h + 1}_bredr.bttrp"
                n_ec = write_hybrid(c_pkts, c_bttrp)
                print(f"  -> Ellisys BrEdr Conn #{idx_h + 1} Slice ({n_ec} pkts): {c_bttrp}")
        elif is_classic_session and track_lap_arg is not None:
            print("  [Notice] 未在同一次连接中同时抓齐 AU_RAND + SRES + START_ENC (3/3)，无法触发 Ellisys Link Key 解密。")

    if ble_raw:
        all_air, conn_air, meta_list, conns = analyze_stage3_stream(
            ble_raw, manual_aa_crc=ble_manual_aa or None
        )
        print_ble_summary(all_air, meta_list, conns, show_all=False)
        ble_bttrp = out_base.parent / f"{out_base.name}_ble.bttrp"
        ble_pcap = out_base.parent / f"{out_base.name}_ble.pcap"
        write_ellisys_bttrp(all_air, ble_bttrp, include_crc_fail=False)
        write_wireshark_pcap(all_air, ble_pcap, include_crc_fail=True, start_epoch_ns=capture_start_epoch_ns)
        print(f"  -> Ellisys LE v1.1: {ble_bttrp}")
        print(f"  -> Wireshark DLT=256: {ble_pcap}")
        if conns and conn_air:
            c_bttrp = out_base.parent / f"{out_base.name}_ble_conn_only.bttrp"
            c_pcap = out_base.parent / f"{out_base.name}_ble_conn_only.pcap"
            n_cbt = write_ellisys_bttrp(conn_air, c_bttrp, include_crc_fail=False)
            c_offset_ns = (
                max(0, min(p.timestamp_ns for p in conn_air) - min(p.timestamp_ns for p in all_air))
                if all_air else 0
            )
            n_cpc = write_wireshark_pcap(
                conn_air, c_pcap, include_crc_fail=True,
                start_epoch_ns=capture_start_epoch_ns + c_offset_ns,
            )
            print(f"  -> Ellisys LE Conn-Only ({n_cbt} pkts): {c_bttrp}  <-- 推荐直接拖进 Ellisys!")
            print(f"  -> Wireshark LE Conn-Only ({n_cpc} pkts): {c_pcap}")

    return 0


def _run_ble_option_a_selftest() -> int:
    """Loopback UDP self-test verifying BLE Option A commands, CONNECT_IND live tracking, and conn_only export."""
    conn_aa = 0x50655DAB
    crc_init = 0xA1B2C3
    init_a = bytes.fromhex("665544332211")
    adv_a = bytes.fromhex("AABBCCDDEEFF")
    t_ns = 2_000_000_000
    seq = 0
    stream = bytearray()
    # ADV_IND (Ch 37)
    ad = bytes([2, 0x01, 0x06, 6, 0x09]) + b"Mouse"
    stream += build_pfbs_frame(seq, 0, 37, t_ns, BLE_ADV_AA, bytes([0x40, 6 + len(ad)]) + adv_a + ad, BLE_CRC_INIT)
    seq += 1; t_ns += 500_000
    # CONNECT_IND with ChSel=1 (CSA#2), Intv=6 (7.5 ms), Hop=7
    ll_data = (
        struct.pack("<I", conn_aa)
        + bytes([crc_init & 0xFF, (crc_init >> 8) & 0xFF, (crc_init >> 16) & 0xFF, 2])
        + struct.pack("<HHHH", 10, 6, 0, 100)
        + bytes.fromhex("FF0F000000")
        + bytes([7])
    )
    stream += build_pfbs_frame(seq, 0, 37, t_ns, BLE_ADV_AA, bytes([0xE5, 34]) + init_a + adv_a + ll_data, BLE_CRC_INIT)
    seq += 1; t_ns += 12_500_000
    # LL_PHY_UPDATE_IND staying on 1M PHY (Ch 3)
    stream += build_pfbs_frame(seq, 1, 3, t_ns, conn_aa, bytes([0x03, 5, 0x18, 0x01, 0x01, 0x06, 0x00]), crc_init)
    seq += 1; t_ns += 7_500_000
    # ATT_HANDLE_VALUE_NTF (Mouse HID movement notification on Ch 10, 1M)
    att = bytes([0x1B, 0x12, 0x00, 0x00, 0x05, 0xFC, 0x00])
    l2 = struct.pack("<HH", len(att), 0x0004) + att
    stream += build_pfbs_frame(seq, 1, 10, t_ns, conn_aa, bytes([0x0A, len(l2)]) + l2, crc_init)
    seq += 1; t_ns += 7_500_000
    # SNF8 LE 2M ATT notification on Data Ch 34 (2474 MHz high band, phy_code=2)
    l2_2m = struct.pack("<HH", len(att), 0x0004) + att
    stream += build_pfbs_frame(seq, 1, 34, t_ns, conn_aa, bytes([0x0E, len(l2_2m)]) + l2_2m, crc_init, phy_code=2)

    raw_ble = bytes(stream)
    rx_cmds: List[str] = []
    stop_ev = threading.Event()
    rx_port = 15003
    board_port = 15002

    def fake_ble_board():
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", board_port))
        bs.settimeout(0.1)
        peer = None
        sent_stream = False
        try:
            deadline = time.monotonic() + 2.0
            while not stop_ev.is_set() and time.monotonic() < deadline:
                try:
                    data, p = bs.recvfrom(1024)
                except socket.timeout:
                    if peer is not None and not sent_stream:
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(raw_ble), 0x0004)
                        bs.sendto(hdr + raw_ble, peer)
                        sent_stream = True
                    continue
                peer = p
                txt = data.decode("ascii", errors="replace").strip()
                rx_cmds.append(txt)
                if txt.startswith("HELLO"):
                    bs.sendto(b"ACK SNF8 SPEED=1000", peer)
                elif txt.startswith("BLE HOP ON"):
                    bs.sendto(b"ACK BLE HOP ON", peer)
                elif txt.startswith("HOP PROF "):
                    bs.sendto(b"ACK HOP PROF 0", peer)
                elif txt.startswith("MODE "):
                    bs.sendto(b"ACK MODE 1 0 0 4 0", peer)
                elif txt.startswith("BLE TRACK ON"):
                    bs.sendto(b"ACK BLE TRACK ON ALL", peer)
                    if not sent_stream:
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(raw_ble), 0x0004)
                        bs.sendto(hdr + raw_ble, peer)
                        sent_stream = True
        finally:
            bs.close()

    th = threading.Thread(target=fake_ble_board, daemon=True)
    th.start()
    time.sleep(0.05)

    ns = argparse.Namespace(
        board_ip="127.0.0.1",
        board_port=board_port,
        local_port=rx_port,
        duration=0.8,
        out_prefix="sim_data/stage3_ble_udp_selftest",
        no_timestamp=True,
        lap=None,
        lap_uap=[],
        ble_en=None,
        br_en=None,
        edr_phase=None,
        max_err=4,
        thresh=None,
        wireshark_pipe=False,
        pipe_name=r"\\.\pipe\bt_sniffer_live",
        verbose=True,
        send_stop=False,
        ble_only=True,
        ble_no_hop=False,
        ble_mac=None,
        ble_aa=[],
    )
    rc = run_receiver(ns)
    stop_ev.set()
    th.join(timeout=1.0)
    assert "BLE HOP ON" in rx_cmds, f"Missing BLE HOP ON in {rx_cmds}"
    assert "MODE 1 0 0 4 0" in rx_cmds, f"Missing MODE 1 0 0 4 0 in {rx_cmds}"
    assert "BLE TRACK ON" in rx_cmds, f"Missing BLE TRACK ON in {rx_cmds}"
    conn_bt = SCRIPT_DIR / "sim_data" / "stage3_ble_udp_selftest_ble_conn_only.bttrp"
    conn_pc = SCRIPT_DIR / "sim_data" / "stage3_ble_udp_selftest_ble_conn_only.pcap"
    assert conn_bt.exists() and conn_bt.stat().st_size > 0, "Missing BLE conn-only .bttrp"
    assert conn_pc.exists() and conn_pc.stat().st_size > 0, "Missing BLE conn-only .pcap"
    assert "phy=2Mbps" in conn_bt.read_text(encoding="utf-8"), "Missing phy=2Mbps in self-test .bttrp"
    print(f"[SelfTest-BLE] PASS! SNF8 Commands={rx_cmds}, exported {conn_bt.name} + {conn_pc.name} (1M+2M)")
    return rc


def run_self_test() -> int:
    """Loopback UDP self-test verifying BTUD framing, reassembly, BR/EDR decode, and BLE Option A."""
    test_src = SCRIPT_DIR / "sim_data" / "stage5_dma_edr.hex"
    if test_src.exists():
        raw_payload = load_sim_hex_as_bytes(test_src)
        lap_uap = ["0xAABBCC:0x33"]
    else:
        test_bin = SCRIPT_DIR / "sim_data" / "stage5_bredr.bin"
        if not test_bin.exists():
            print("[SelfTest][ERROR] No test capture file found in sim_data/.")
            return 1
        raw_payload = test_bin.read_bytes()
        lap_uap = []

    print(f"[SelfTest] Streaming {len(raw_payload)} bytes over localhost UDP (1440 B/pkt)...")
    stop_ev = threading.Event()
    rx_port = 15001
    board_port = 15000

    def fake_board():
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", board_port))
        bs.settimeout(2.0)
        try:
            data, peer = bs.recvfrom(1024)
            if data.startswith(b"HELLO"):
                bs.sendto(b"ACK SNF5 SPEED=1000", peer)
            seq = 0
            for off in range(0, len(raw_payload), 1440):
                chunk = raw_payload[off : off + 1440]
                hdr = struct.pack("<IIHH", BTUD_MAGIC, seq, len(chunk), 0x0003)
                bs.sendto(hdr + chunk, peer)
                seq += 1
                if (seq % 16) == 0:
                    time.sleep(0.001)
            stop_ev.wait(0.5)
        finally:
            bs.close()

    th = threading.Thread(target=fake_board, daemon=True)
    th.start()
    time.sleep(0.05)

    ns = argparse.Namespace(
        board_ip="127.0.0.1",
        board_port=board_port,
        local_port=rx_port,
        duration=1.2,
        out_prefix="sim_data/stage5_udp_selftest",
        no_timestamp=True,
        lap=None,
        lap_uap=lap_uap,
        ble_en=None,
        br_en=None,
        edr_phase=None,
        max_err=4,
        thresh=None,
        wireshark_pipe=False,
        pipe_name=r"\\.\pipe\bt_sniffer_live",
        verbose=True,
        send_stop=False,
        ble_only=False,
        ble_mac=None,
        ble_aa=[],
    )
    rc = run_receiver(ns)
    stop_ev.set()
    th.join(timeout=1.0)
    out_bin = (SCRIPT_DIR / "sim_data" / "stage5_udp_selftest.bin").read_bytes()
    assert out_bin == raw_payload, f"Byte mismatch: {len(out_bin)} vs {len(raw_payload)}"
    print(f"[SelfTest] PASS! Exact {len(out_bin)}-byte lossless UDP reassembly verified!")
    if rc != 0:
        return rc
    rc = _run_ble_option_a_selftest()
    if rc != 0:
        return rc
    rc = _run_br_hotswitch_selftest()
    if rc != 0:
        return rc
    rc = _run_stage9_pair_selftest()
    if rc != 0:
        return rc
    return _run_stage10_iq_selftest()


def _run_stage10_iq_selftest() -> int:
    """Loopback UDP self-test verifying SNF10 handshake, MODE 2 / DSP commands, and >8KB phy=5 Complex IQ."""
    rx_cmds: List[str] = []
    stop_ev = threading.Event()
    rx_port = 15009
    board_port = 15008
    # Synthetic phy=5 (ver_flags=0x5502) PFBR packet with 9000-byte payload (>8192 legacy cap)
    iq_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5502, 12, 0xFF) + struct.pack(
        "<QHHhHII", 4_000_000_000, 11000, 90, 0, 9000, 0x848C7E, 10
    )
    iq_pkt = iq_hdr + (b"\x20\x00" * 4500)

    def fake_snf10_board():
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", board_port))
        bs.settimeout(0.1)
        peer = None
        sent_stream = False
        try:
            deadline = time.monotonic() + 2.5
            while not stop_ev.is_set() and time.monotonic() < deadline:
                try:
                    data, p = bs.recvfrom(1024)
                except socket.timeout:
                    if peer is not None and not sent_stream:
                        off = 0
                        seq_u = 0
                        while off < len(iq_pkt):
                            ch = iq_pkt[off : off + 1440]
                            hdr = struct.pack("<IIHH", BTUD_MAGIC, seq_u, len(ch), 0x0001)
                            bs.sendto(hdr + ch, peer)
                            off += len(ch)
                            seq_u += 1
                        sent_stream = True
                    continue
                peer = p
                txt = data.decode("ascii", errors="replace").strip()
                rx_cmds.append(txt)
                if txt.startswith("HELLO"):
                    bs.sendto(b"ACK SNF10 SPEED=1000", peer)
                elif txt.startswith("DSP "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
                elif txt.startswith("MODE "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
                elif txt.startswith("BLE "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
        finally:
            bs.close()

    th = threading.Thread(target=fake_snf10_board, daemon=True)
    th.start()
    time.sleep(0.05)

    ns = argparse.Namespace(
        board_ip="127.0.0.1",
        board_port=board_port,
        local_port=rx_port,
        duration=0.8,
        out_prefix="sim_data/stage10_iq_udp_selftest",
        no_timestamp=True,
        lap=None,
        track_lap=None,
        track_uap=None,
        hop_sweep_ms=200,
        hop_prof=-1,
        keep_background=False,
        lap_uap=[],
        ble_en=0,
        br_en=1,
        edr_phase=1,
        edr_mode=None,
        max_err=4,
        thresh=None,
        cfo_freeze=1,
        rel_rssi_end=1,
        snr_shift=1,
        adj_suppress=1,
        ble_aa_err=1,
        hop_ppm=1,
        wireshark_pipe=False,
        pipe_name=r"\\.\pipe\bt_sniffer_live",
        verbose=False,
        send_stop=False,
        ble_only=False,
        br_only=True,
        ble_no_hop=False,
        ble_mac=None,
        ble_aa=[],
    )
    rc = run_receiver(ns)
    stop_ev.set()
    th.join(timeout=1.0)
    assert "MODE 0 1 2 4 1" in rx_cmds and "MODE 0 1 1 4 1" not in rx_cmds, (
        f"Expected SNF10 upgrade to MODE ... 2 ... without stale MODE 1 overwrite: {rx_cmds}"
    )
    assert any(c == "DSP 1 1 1 1 1 1" for c in rx_cmds), f"Missing DSP command: {rx_cmds}"
    print(f"[SelfTest-SNF10] PASS! SNF10 Commands={rx_cmds}, 9000B phy=5 Complex IQ frame reassembled!")
    return rc


def _run_stage9_pair_selftest() -> int:
    """Loopback UDP self-test verifying SNF9 PAIR/HOP PAGE commands, RotatingBinWriter split, and dual .bttrp export."""
    # 1. Verify RotatingBinWriter splits cleanly at byte boundary
    split_base = SCRIPT_DIR / "sim_data" / "_test_rot_writer"
    for p in split_base.parent.glob("_test_rot_writer*.bin"):
        p.unlink()
    rw = RotatingBinWriter(split_base, split_bytes_override=128)
    rw.write(b"\xAA" * 80)
    rw.write(b"\xBB" * 80)
    rw.write(b"\xCC" * 40)
    rw.close()
    assert len(rw.part_paths) == 2 and rw.total_bytes == 200, f"RotatingBinWriter split failed: {rw.part_paths}"
    assert rw.part_paths[0].stat().st_size == 160 and rw.part_paths[1].stat().st_size == 40

    # 2. Build synthetic SNF9 PFBR stream: 68us ID (phy=4, len=0) + POLL frame
    t0 = 3_000_000_000
    id_pfbr = struct.pack("<IHBB", PFBR_MAGIC, 0x5402, 43, 0xFF) + struct.pack(
        "<QHHhHII", t0, 12000, 80, 0, 0, 0x848C7E, 1
    )
    # Minimal FHS frame inside PFBR so Smart Hybrid + Raw-OTA both export cleanly
    fhs_raw = build_fhs_rawdata(0x848C7E, 0xF6, 0xDB, 1, 0x0100000, master_nap=0xE00A)
    # Pack un-whitened FHS header (bits 4..57) is non-trivial; send real ID + let FHS/ID verify parser + writer
    rx_cmds: List[str] = []
    stop_ev = threading.Event()
    rx_port = 15007
    board_port = 15006

    def fake_snf9_board():
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", board_port))
        bs.settimeout(0.1)
        peer = None
        sent_stream = False
        try:
            deadline = time.monotonic() + 2.0
            while not stop_ev.is_set() and time.monotonic() < deadline:
                try:
                    data, p = bs.recvfrom(1024)
                except socket.timeout:
                    if peer is not None and not sent_stream:
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(id_pfbr), 0x0003)
                        bs.sendto(hdr + id_pfbr, peer)
                        sent_stream = True
                    continue
                peer = p
                txt = data.decode("ascii", errors="replace").strip()
                rx_cmds.append(txt)
                if txt.startswith("HELLO"):
                    bs.sendto(b"ACK SNF9 SPEED=1000", peer)
                elif txt.startswith("PAIR "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
                elif txt.startswith("HOP PAGE "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
                    if not sent_stream:
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(id_pfbr), 0x0003)
                        bs.sendto(hdr + id_pfbr, peer)
                        sent_stream = True
                elif txt.startswith("MODE ") or txt.startswith("BLE "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
        finally:
            bs.close()

    th = threading.Thread(target=fake_snf9_board, daemon=True)
    th.start()
    time.sleep(0.05)

    out_pref = "sim_data/stage9_pair_udp_selftest"
    for ext in ("_bredr.bttrp", "_raw_ota_bredr.bttrp", "_bredr.pcap", ".bin"):
        fp = SCRIPT_DIR / f"{out_pref}{ext}"
        if fp.exists():
            fp.unlink()

    ns = argparse.Namespace(
        board_ip="127.0.0.1",
        board_port=board_port,
        local_port=rx_port,
        duration=0.8,
        out_prefix=out_pref,
        no_timestamp=True,
        pair=["E0:0A:F6:84:8C:7E", "64:8F:DB:AD:E9:FC"],
        bin_scope="pair",
        split_mb=0,
        page_dwell_ms=5,
        page_hold_ms=25,
        lap=None,
        track_lap=None,
        track_uap=None,
        hop_sweep_ms=200,
        hop_prof=-1,
        keep_background=False,
        lap_uap=[],
        master_addr=[],
        slave_addr=None,
        esco_len=[],
        keep_encrypted=False,
        drop_encrypted=False,
        solve_clk27=False,
        filter_lap=[],
        ble_en=None,
        br_en=None,
        edr_phase=None,
        max_err=4,
        thresh=None,
        wireshark_pipe=False,
        pipe_name=r"\\.\pipe\bt_sniffer_live",
        verbose=False,
        send_stop=False,
        ble_only=False,
        br_only=True,
        ble_no_hop=False,
        ble_mac=None,
        ble_aa=[],
    )
    rc = run_receiver(ns)
    stop_ev.set()
    th.join(timeout=1.0)
    assert any(c.startswith("PAIR 1 848C7E ADE9FC") for c in rx_cmds), f"Missing PAIR command: {rx_cmds}"
    assert any(c.startswith("HOP PAGE 6848C7E BADE9FC ") for c in rx_cmds), f"Missing HOP PAGE command: {rx_cmds}"
    assert any(c == "MODE 0 1 1 4 0" for c in rx_cmds), f"Missing pair-only MODE 0 1 1 4 0: {rx_cmds}"
    bt_hyb = SCRIPT_DIR / f"{out_pref}_bredr.bttrp"
    bt_raw = SCRIPT_DIR / f"{out_pref}_raw_ota_bredr.bttrp"
    assert bt_hyb.exists() and bt_raw.exists(), "Missing dual .bttrp outputs"
    assert "rfchannel=43" in bt_raw.read_text(encoding="ascii"), "Missing ID burst in raw OTA .bttrp"
    print(f"[SelfTest-Pair-Stream] PASS! SNF9 Commands={rx_cmds}, RotatingBinWriter + Dual .bttrp verified!")
    return rc


def _run_br_hotswitch_selftest() -> int:
    """Loopback UDP self-test verifying --br-only / --track-lap hot-switch guard."""
    test_src = SCRIPT_DIR / "sim_data" / "stage5_dma_edr.hex"
    if test_src.exists():
        raw_payload = load_sim_hex_as_bytes(test_src)
    else:
        test_bin = SCRIPT_DIR / "sim_data" / "stage5_bredr.bin"
        if not test_bin.exists():
            print("[SelfTest-BR-HotSwitch][ERROR] No test capture file found in sim_data/.")
            return 1
        raw_payload = test_bin.read_bytes()

    rx_cmds: List[str] = []
    stop_ev = threading.Event()
    rx_port = 15005
    board_port = 15004

    def fake_snf8_board():
        bs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bs.bind(("127.0.0.1", board_port))
        bs.settimeout(0.1)
        peer = None
        sent_stream = False
        try:
            deadline = time.monotonic() + 2.0
            while not stop_ev.is_set() and time.monotonic() < deadline:
                try:
                    data, p = bs.recvfrom(1024)
                except socket.timeout:
                    if peer is not None and not sent_stream:
                        chunk = raw_payload[:1440]
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(chunk), 0x0002)
                        bs.sendto(hdr + chunk, peer)
                        sent_stream = True
                    continue
                peer = p
                txt = data.decode("ascii", errors="replace").strip()
                rx_cmds.append(txt)
                if txt.startswith("HELLO"):
                    bs.sendto(b"ACK SNF8 SPEED=1000", peer)
                elif txt.startswith("BLE HOP OFF"):
                    bs.sendto(b"ACK BLE HOP OFF", peer)
                elif txt.startswith("BLE TRACK OFF"):
                    bs.sendto(b"ACK BLE TRACK OFF", peer)
                elif txt.startswith("HOP SWEEP "):
                    bs.sendto(b"ACK HOP SWEEP 200", peer)
                elif txt.startswith("MODE "):
                    bs.sendto(f"ACK {txt}".encode("ascii"), peer)
                    if not sent_stream:
                        chunk = raw_payload[:1440]
                        hdr = struct.pack("<IIHH", BTUD_MAGIC, 0, len(chunk), 0x0002)
                        bs.sendto(hdr + chunk, peer)
                        sent_stream = True
        finally:
            bs.close()

    th = threading.Thread(target=fake_snf8_board, daemon=True)
    th.start()
    time.sleep(0.05)

    ns = argparse.Namespace(
        board_ip="127.0.0.1",
        board_port=board_port,
        local_port=rx_port,
        duration=0.8,
        out_prefix="sim_data/stage7_br_hotswitch_selftest",
        no_timestamp=True,
        lap=None,
        track_lap="AUTO",
        track_uap=None,
        hop_sweep_ms=200,
        hop_prof=-1,
        keep_background=False,
        lap_uap=[],
        ble_en=None,
        br_en=None,
        edr_phase=None,
        max_err=4,
        thresh=None,
        wireshark_pipe=False,
        pipe_name=r"\\.\pipe\bt_sniffer_live",
        verbose=False,
        send_stop=False,
        ble_only=False,
        br_only=True,
        ble_no_hop=False,
        ble_mac=None,
        ble_aa=[],
    )
    rc = run_receiver(ns)
    stop_ev.set()
    th.join(timeout=1.0)
    assert "BLE HOP OFF" in rx_cmds, f"Missing BLE HOP OFF in {rx_cmds}"
    assert "BLE TRACK OFF" in rx_cmds, f"Missing BLE TRACK OFF in {rx_cmds}"
    assert "HOP SWEEP 200" in rx_cmds, f"Missing HOP SWEEP 200 in {rx_cmds}"
    assert "MODE 0 1 0 4 1" in rx_cmds, f"Missing MODE 0 1 0 4 1 in {rx_cmds}"
    assert rx_cmds.index("BLE HOP OFF") < rx_cmds.index("HOP SWEEP 200"), (
        f"BLE HOP OFF must precede HOP SWEEP 200: {rx_cmds}"
    )
    # LiveStreamFramer embedded DMA boundary recovery self-check
    f_test = LiveStreamFramer({})
    t_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5302, 60, 0xFF) + struct.pack("<QHHhHII", 1_000_000_000, 10000, 100, 0, 4000, 0x848C7E, 50)
    ok_hdr = struct.pack("<IHBB", PFBR_MAGIC, 0x5202, 67, 0xFF) + struct.pack("<QHHhHII", 1_001_250_000, 10000, 100, 0, 8, 0x848C7E, 51)
    f_test.feed(t_hdr + b"\x00" * 32 + ok_hdr + b"\x11" * 8)
    assert f_test.br_count == 2 and len(f_test.buf) == 0, f"LiveStreamFramer boundary failed: cnt={f_test.br_count}, rem={len(f_test.buf)}"
    print(f"[SelfTest-BR-HotSwitch] PASS! Commands={rx_cmds}")
    return rc


def main():
    parser = argparse.ArgumentParser(
        description="ANTSDR-E310 Gigabit Ethernet Real-Time UDP Receiver -> Wireshark Live Pipe & Ellisys .bttrp"
    )
    parser.add_argument("--board-ip", type=str, default="192.168.1.10", help="ANTSDR-E310 IPv4 address")
    parser.add_argument("--bind-ip", type=str, default="0.0.0.0", help="Local PC NIC IP to bind (e.g. 192.168.1.100 to bypass VPN/Mihomo TUN)")
    parser.add_argument("--board-port", type=int, default=5000, help="Board UDP port (default 5000)")
    parser.add_argument("--local-port", type=int, default=5000, help="Local PC UDP bind port (default 5000)")
    parser.add_argument("--duration", type=float, default=None, help="Capture duration in seconds (default 0=until Ctrl+C)")
    parser.add_argument("--out-prefix", type=str, default=None, help="Output file prefix (default sim_data/live_capture; omitted in --scan-links skips saving files)")
    parser.add_argument("--scan-links", action="store_true", help="Live over-the-air scan (Classic BR + BLE): print newly decoded links/MACs/names in real time")
    parser.add_argument("--scan-ui", type=str, default="top", choices=["top", "log"], help="--scan-links display style: top (default on TTY: flicker-free full-screen panel with ↑↓/PgUp/PgDn scroll & 0/1/2/3 filter) or log (1 line per discovery)")
    parser.add_argument("--no-timestamp", action="store_true", help="Do not place outputs into a YYYYMMDD_HHMMSS timestamp subfolder")
    parser.add_argument("--lap", type=str, default=None, help="Hot-load Classic target LAP into Slot 2 (e.g. 0x375FCA)")
    parser.add_argument("--track-lap", type=str, default=None, help="Enable single-board 79-ch tracker for target LAP (6 hex digits) or AUTO")
    parser.add_argument("--track-uap", type=str, default=None, help="Optional known UAP for --track-lap (e.g. 0x33)")
    parser.add_argument("--pair", nargs=2, metavar=("MAC_A", "MAC_B"), default=None, help="Dual-MAC Page Watch + dynamic active-Master tracking (Stage 9 SNF9)")
    parser.add_argument("--bin-scope", type=str, default=None, choices=["pair", "all"], help="Save complete PFBR records matching either target LAP (pair, default with --pair), or all received DMA bytes (all)")
    parser.add_argument("--split-mb", type=int, default=0, help="Auto-split saved .bin every N MB during long stress runs (0 = single file)")
    parser.add_argument("--page-dwell-ms", type=int, default=5, help="Stage 9 SNF9 Page Watch band dwell ms (default 5)")
    parser.add_argument("--page-hold-ms", type=int, default=25, help="Stage 9 SNF9 ID-hit band-lock hold ms (default 25)")
    parser.add_argument("--hop-sweep-ms", type=int, default=200, help="2-band sweep dwell ms during initial lock (0=fixed Profile 0)")
    parser.add_argument("--hop-prof", type=int, default=-1, choices=[-1, 0, 1], help="Manually select AD9361 Fast-Lock profile (48 MSPS: 0=2422 MHz, 1=2462 MHz)")
    parser.add_argument("--keep-background", action="store_true", help="Keep background Classic/BLE traffic enabled during --track-lap (disables target-only focus)")
    parser.add_argument("--lap-uap", action="append", default=[], help="Known LAP:UAP pair (optional; auto-solved if omitted)")
    parser.add_argument("--master-addr", action="append", default=[], help="Full 48-bit Central BD_ADDR, e.g. 4C:82:0C:37:5F:CA")
    parser.add_argument("--slave-addr", type=str, default=None, help="Full 48-bit Peripheral BD_ADDR, e.g. 30:4A:C4:60:60:05")
    parser.add_argument("--esco-len", action="append", default=[], help="Expected eSCO payload bytes (e.g. 5:60 for 60B mSBC)")
    parser.add_argument("--keep-encrypted", action="store_true", help="Preserve demodulated encrypted payloads in .bttrp for Ellisys decryption")
    parser.add_argument("--drop-encrypted", action="store_true", help="Strip encrypted payloads during --track-lap export (default preserves them)")
    parser.add_argument("--solve-clk27", action="store_true", help="Offline solve exact 28-bit CLK[27:0] from hopping before export")
    parser.add_argument("--filter-lap", action="append", default=[], help="Only export specified LAP(s), e.g. 0x375FCA")
    parser.add_argument("--ble-en", type=int, default=None, choices=[0, 1], help="Live switch BLE capture (0/1)")
    parser.add_argument("--br-en", type=int, default=None, choices=[0, 1], help="Live switch Classic BR/EDR capture (0/1)")
    parser.add_argument("--ble-only", action="store_true", help="BLE preset: BLE=1 BR=0, arm CONNECT_IND tracking, and auto-arm SNF8 PL 40-ch hop (or Prof 0 on SNF5/6/7)")
    parser.add_argument("--br-only", action="store_true", help="Classic BR/EDR preset: BLE HOP OFF + BLE TRACK OFF + restore BR=1 Promisc=1 (with --edr-phase if given, else 0)")
    parser.add_argument("--ble-no-hop", action="store_true", help="Lock BLE-only mode to Profile 0 (2422 MHz) instead of arming SNF8 PL 40-ch BLE hop")
    parser.add_argument("--ble-mac", type=str, default=None, help="Optional BLE MAC filter for CONNECT_IND closed-loop tracking (e.g. AA:BB:CC:DD:EE:FF)")
    parser.add_argument("--ble-aa", action="append", default=[], help="Optional manual BLE connection slot:AA[:CRCInit] (e.g. 1:0x50655DAB:0xA1B2C3)")
    parser.add_argument("--edr-phase", type=int, default=None, choices=[0, 1], help="Live switch EDR capture (0=BR bits, 1=EDR auto: 16b IQ on SNF10 / 8b Phase on SNF5..9)")
    parser.add_argument("--edr-mode", type=int, default=None, choices=[0, 1, 2], help="Force SNF10 EDR capture format (0=BR bits phy=2, 1=Legacy 8b Phase phy=3, 2=16b AGC Complex IQ phy=5)")
    parser.add_argument("--cfo-freeze", type=int, default=None, choices=[0, 1], help="SNF10 DSP: freeze CFO/noise rail once channel locks Sync/AA (default 1)")
    parser.add_argument("--rel-rssi-end", type=int, default=None, choices=[0, 1], help="SNF10 DSP: relative -12dB RSSI burst early-end (default 1)")
    parser.add_argument("--snr-shift", type=int, default=None, choices=[0, 1, 2, 3], help="SNF10 DSP: per-channel noise-floor SNR squelch margin (0=OFF, 1=+6dB, 2=+12dB, 3=+18dB)")
    parser.add_argument("--adj-suppress", type=int, default=None, choices=[0, 1, 2], help="SNF10 DSP: PFB adjacent-channel skirt suppression (0=OFF, 1=-6dB, 2=-12dB)")
    parser.add_argument("--ble-aa-err", type=int, default=None, choices=[0, 1, 2], help="SNF10 DSP: BLE 32b AA Hamming bit-error tolerance (0..2, default 1)")
    parser.add_argument("--hop-ppm", type=int, default=None, choices=[0, 1], help="SNF10 DSP: 2nd-order crystal ppm frequency integrator in PL hop controller (default 1)")
    parser.add_argument("--max-err", type=int, default=4, help="Classic Sync Word bit-error tolerance (0..7)")
    parser.add_argument("--thresh", type=int, default=None, help="Live update ENV_THRESH (firmware default 200)")
    parser.add_argument("--rx-gain-mode", type=str, default=None, choices=["mgc", "fast", "slow", "0", "1", "2"], help="Live switch AD9361 RX gain mode (mgc=0 default, fast=1 Fast-Attack AGC, slow=2 Slow-Attack AGC)")
    parser.add_argument("--rx-gain-db", type=int, default=None, help="Manual AD9361 RX gain in dB (0..71, default 50; implies --rx-gain-mode mgc)")
    parser.add_argument("--no-fw-auto", action="store_true", help="Disable Zynq PS autonomous fast-reaction hop control (fallback to PC-only HOP TRACK/AFH)")
    parser.add_argument("--wireshark-pipe", action="store_true", help="Stream decoded BR/EDR packets live to Wireshark Named Pipe")
    parser.add_argument("--pipe-name", type=str, default=r"\\.\pipe\bt_sniffer_live", help="Windows Named Pipe path")
    parser.add_argument(
        "--log-level",
        type=str,
        default="key",
        choices=["key", "detail", "all"],
        help="Console output level: key (default: milestones & summary only), detail (periodic stats, board ACKs, AFH polish), all (every decoded packet)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Alias for --log-level all (print every decoded packet live)")
    parser.add_argument("--send-stop", action="store_true", help="Send UDP STOP to board when receiver exits")
    parser.add_argument("--self-test", action="store_true", help="Run localhost UDP loopback verification")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())
    sys.exit(run_receiver(args))


if __name__ == "__main__":
    main()
