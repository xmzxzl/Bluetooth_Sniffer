#!/usr/bin/env python3
"""Extract and decode A2DP audio (AAC-LATM / SBC) from Ellisys plaintext .bttrp exports.

Also prints L2CAP / AVDTP signaling diagnostics to explain why Ellisys's Audio
pane might appear empty (e.g. missed L2CAP Connection Request PSM=0x0019 or AAC codec).
"""

from __future__ import annotations

import argparse
import collections
import io
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import wave
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np

_RE_TIME = re.compile(r"time=(\d+)")
_RE_RAW = re.compile(r'rawdata="([0-9A-Fa-f\s]+)"')
_RE_CLK = re.compile(r"clock=(\d+)")
_RE_RATE = re.compile(r"rate=(\w+)")
_RE_CH = re.compile(r"rfchannel=(\d+)")

L2CAP_SIG_NAMES = {
    0x01: "Command Reject",
    0x02: "Connection Request",
    0x03: "Connection Response",
    0x04: "Configuration Request",
    0x05: "Configuration Response",
    0x06: "Disconnection Request",
    0x07: "Disconnection Response",
    0x0A: "Information Request",
    0x0B: "Information Response",
}

AVDTP_SIG_NAMES = {
    0x01: "Discover",
    0x02: "GetCapabilities",
    0x03: "SetConfiguration",
    0x04: "GetConfiguration",
    0x05: "Reconfigure",
    0x06: "Open",
    0x07: "Start",
    0x08: "Close",
    0x09: "Suspend",
    0x0A: "Abort",
    0x0C: "GetAllCapabilities",
}


@dataclass
class BasebandPkt:
    line_no: int
    t_sec: float
    clock: int
    rate: str
    rf_ch: int
    lt_addr: int
    ptype: int
    seqn: int
    hdr_len: int
    llid: int
    plen: int
    payload: bytes
    crc_input: bytes
    rx_crc: Optional[int]
    exact_len: bool


@dataclass
class L2capSdu:
    t_sec: float
    clock: int
    cid: int
    payload: bytes
    crc_ok: bool


@dataclass
class RtpFrame:
    t_sec: float
    clock: int
    pt: int
    seq: int
    ts: int
    payload: bytes
    crc_ok: bool


def crc16_bt(data: bytes, uap: int) -> int:
    """Compute Bluetooth BR/EDR 16-bit payload CRC (x^16+x^12+x^5+1, init=UAP)."""
    reg = uap & 0xFF
    for byte in data:
        for bit_idx in range(8):
            bit = (byte >> bit_idx) & 1
            fb = ((reg >> 15) & 1) ^ bit
            reg = (reg << 1) & 0xFFFF
            if fb:
                reg ^= 0x1021
    out = 0
    for i in range(16):
        if (reg >> (15 - i)) & 1:
            out |= 1 << i
    return out


def hec_bt(hdr10: int, uap: int) -> int:
    """Compute Bluetooth BR/EDR 8-bit packet header HEC (x^8+x^7+x^5+x^2+x+1, init=UAP)."""
    reg = uap & 0xFF
    for i in range(10):
        bit = (hdr10 >> i) & 1
        fb = ((reg >> 7) & 1) ^ bit
        reg = (reg << 1) & 0xFF
        if fb:
            reg ^= 0xA7
    out = 0
    for i in range(8):
        if (reg >> (7 - i)) & 1:
            out |= 1 << i
    return out


def pack_baseband_hdr(
    lt_addr: int, ptype: int, flow: int, arqn: int, seqn: int, uap: int
) -> bytes:
    """Pack 18-bit Bluetooth baseband header (3 bytes) with valid HEC."""
    hdr10 = (
        (lt_addr & 0x07)
        | ((ptype & 0x0F) << 3)
        | ((flow & 0x01) << 7)
        | ((arqn & 0x01) << 8)
        | ((seqn & 0x01) << 9)
    )
    hec = hec_bt(hdr10, uap)
    return bytes(
        [
            hdr10 & 0xFF,
            ((hdr10 >> 8) & 0x03) | ((hec & 0x3F) << 2),
            (hec >> 6) & 0x03,
        ]
    )


def build_dm1_rawdata(
    lt_addr: int, flow: int, arqn: int, seqn: int, llid: int, payload: bytes, uap: int
) -> bytes:
    """Build complete DM1 baseband frame (3B BB hdr + 1B pay hdr + payload + 2B CRC-16)."""
    bb_hdr = pack_baseband_hdr(lt_addr, 3, flow, arqn, seqn, uap)
    if len(payload) == 0:
        # Per BT Core Spec Vol 2 Part B 6.5.2, 0-length ACL payload carries no CRC
        pay_hdr = ((llid & 0x03) | ((flow & 0x01) << 2)) & 0xFF
        return bb_hdr + bytes([pay_hdr])
    pay_hdr = ((llid & 0x03) | ((1 & 0x01) << 2) | ((len(payload) & 0x1F) << 3)) & 0xFF
    body = bytes([pay_hdr]) + payload
    crc = crc16_bt(body, uap)
    return bb_hdr + body + struct.pack("<H", crc)


def parse_bttrp_packets(path: str) -> Tuple[List[BasebandPkt], int]:
    """Parse all rawdata baseband packets from an Ellisys BrEdr .bttrp file."""
    pkts: List[BasebandPkt] = []
    truncated_cnt = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, ln in enumerate(f, 1):
            if "rawdata=" not in ln:
                continue
            mt = _RE_TIME.search(ln)
            mr = _RE_RAW.search(ln)
            if not (mt and mr):
                continue
            t_sec = int(mt.group(1)) / 1e9
            raw = bytes.fromhex(mr.group(1))
            if len(raw) < 3:
                continue
            mc = _RE_CLK.search(ln)
            mrate = _RE_RATE.search(ln)
            mch = _RE_CH.search(ln)
            clock = int(mc.group(1)) if mc else -1
            rate = mrate.group(1).lower() if mrate else "br"
            rf_ch = int(mch.group(1)) if mch else -1

            lt_addr = raw[0] & 0x07
            ptype = (raw[0] >> 3) & 0x0F
            seqn = (raw[1] >> 1) & 0x01
            if ptype in (0, 1, 2):
                continue

            is_edr = rate == "edr"
            hdr_len = 2 if (is_edr or ptype in (10, 11, 14, 15)) else 1
            if len(raw) < 3 + hdr_len:
                continue

            if hdr_len == 1:
                llid = raw[3] & 0x03
                plen = (raw[3] >> 3) & 0x1F
            else:
                ph = raw[3] | (raw[4] << 8)
                llid = ph & 0x03
                plen = (ph >> 3) & 0x3FF

            avail = len(raw) - 3 - hdr_len - 2
            exact_len = avail == plen
            if not exact_len and not (plen == 0 and len(raw) == 3 + hdr_len):
                truncated_cnt += 1
            pay_end = min(len(raw), 3 + hdr_len + plen)
            payload = raw[3 + hdr_len : pay_end]
            crc_input = raw[3 : 3 + hdr_len + plen] if exact_len else b""
            rx_crc = (
                raw[3 + hdr_len + plen] | (raw[4 + hdr_len + plen] << 8)
                if exact_len
                else None
            )
            pkts.append(
                BasebandPkt(
                    line_no=line_no,
                    t_sec=t_sec,
                    clock=clock,
                    rate=rate,
                    rf_ch=rf_ch,
                    lt_addr=lt_addr,
                    ptype=ptype,
                    seqn=seqn,
                    hdr_len=hdr_len,
                    llid=llid,
                    plen=plen,
                    payload=payload,
                    crc_input=crc_input,
                    rx_crc=rx_crc,
                    exact_len=exact_len,
                )
            )
    return pkts, truncated_cnt


def detect_uap(pkts: List[BasebandPkt], max_samples: int = 50) -> Tuple[int, int, int]:
    """Auto-detect Master UAP (0x00..0xFF) via BT CRC-16 on exact-length LLID=2 packets."""
    samples = [p for p in pkts if p.exact_len and p.llid == 2 and p.plen >= 4]
    if not samples:
        samples = [p for p in pkts if p.exact_len and p.llid in (1, 2, 3) and p.plen >= 2]
    if not samples:
        return 0, 0, 0
    if len(samples) > max_samples:
        step = max(1, len(samples) // max_samples)
        samples = samples[::step][:max_samples]

    best_uap = 0
    best_hits = -1
    for uap in range(256):
        hits = 0
        for p in samples:
            if p.rx_crc == crc16_bt(p.crc_input, uap):
                hits += 1
        if hits > best_hits:
            best_hits = hits
            best_uap = uap
    return best_uap, best_hits, len(samples)


def reassemble_l2cap(pkts: List[BasebandPkt], uap: int) -> Tuple[List[L2capSdu], int, int]:
    """Reassemble single- and multi-fragment L2CAP SDUs from baseband packets."""
    sdus: List[L2capSdu] = []
    crc_ok_cnt = 0
    exact_acl_cnt = 0

    # Key direction by bit 1 of 28-bit clock (Master TX even slot, Slave TX odd slot) when available
    active: Dict[int, dict] = {}
    last_frag: Dict[int, Tuple[int, int, int, bytes]] = {}

    for p in pkts:
        if not p.exact_len or p.llid not in (1, 2):
            continue
        exact_acl_cnt += 1
        crc_ok = p.rx_crc == crc16_bt(p.crc_input, uap)
        if crc_ok:
            crc_ok_cnt += 1

        direction = (p.clock >> 1) & 1 if p.clock >= 0 else 0
        frag_sig = (p.llid, p.seqn, p.plen, p.payload)

        if p.llid == 2:
            if len(p.payload) < 4:
                continue
            l2_len, l2_cid = struct.unpack_from("<HH", p.payload, 0)
            body = p.payload[4:]
            if l2_len == len(body):
                sdus.append(L2capSdu(p.t_sec, p.clock, l2_cid, body, crc_ok))
                active.pop(direction, None)
            elif l2_len > len(body):
                active[direction] = {
                    "t": p.t_sec,
                    "clk": p.clock,
                    "cid": l2_cid,
                    "exp": l2_len,
                    "buf": bytearray(body),
                    "crc_ok": crc_ok,
                }
            last_frag[direction] = frag_sig
        elif p.llid == 1:
            if direction not in active:
                continue
            # Deduplicate identical baseband retransmissions on the same direction
            if last_frag.get(direction) == frag_sig:
                continue
            last_frag[direction] = frag_sig
            st = active[direction]
            st["buf"].extend(p.payload)
            st["crc_ok"] = st["crc_ok"] and crc_ok
            if len(st["buf"]) >= st["exp"]:
                sdus.append(
                    L2capSdu(
                        st["t"],
                        st["clk"],
                        st["cid"],
                        bytes(st["buf"][: st["exp"]]),
                        st["crc_ok"],
                    )
                )
                active.pop(direction, None)

    return sdus, exact_acl_cnt, crc_ok_cnt


def decode_avdtp_aac_config(cap: bytes) -> str:
    """Decode AVDTP MPEG-2,4 AAC codec capability bytes (RFC/A2DP spec)."""
    if len(cap) < 6:
        return f"AAC(raw={cap.hex()})"
    obj = cap[0]
    sr_hi = cap[1]
    sr_lo_ch = cap[2]
    vbr = bool(cap[3] & 0x80)
    bitrate = ((cap[3] & 0x7F) << 16) | (cap[4] << 8) | cap[5]

    sr_map = [
        (sr_hi & 0x80, 8000),
        (sr_hi & 0x40, 11025),
        (sr_hi & 0x20, 12000),
        (sr_hi & 0x10, 16000),
        (sr_hi & 0x08, 22050),
        (sr_hi & 0x04, 24000),
        (sr_hi & 0x02, 32000),
        (sr_hi & 0x01, 44100),
        (sr_lo_ch & 0x80, 48000),
        (sr_lo_ch & 0x40, 64000),
        (sr_lo_ch & 0x20, 88200),
        (sr_lo_ch & 0x10, 96000),
    ]
    srs = [str(hz) for cond, hz in sr_map if cond]
    ch = "Mono" if (sr_lo_ch & 0x08) else ("Stereo" if (sr_lo_ch & 0x04) else "?ch")
    obj_name = "AAC-LC" if (obj & 0x80) else f"obj=0x{obj:02X}"
    return f"{obj_name} {'/'.join(srs) or '?'}Hz {ch} {'VBR' if vbr else 'CBR'} ~{bitrate // 1000}kbps"


def decode_avdtp_sbc_config(cap: bytes) -> str:
    """Decode AVDTP SBC codec capability bytes."""
    if len(cap) < 4:
        return f"SBC(raw={cap.hex()})"
    b0, b1, min_bp, max_bp = cap[0], cap[1], cap[2], cap[3]
    sr_bits = (b0 >> 4) & 0xF
    sr = {8: 16000, 4: 32000, 2: 44100, 1: 48000}.get(sr_bits, sr_bits)
    ch_mode = {8: "Mono", 4: "Dual", 2: "Stereo", 1: "JointStereo"}.get(b0 & 0xF, "?")
    return f"SBC {sr}Hz {ch_mode} bitpool={min_bp}..{max_bp}"


def diagnose_signaling(sdus: List[L2capSdu]) -> Tuple[Optional[str], List[int]]:
    """Inspect CID=0x0001 L2CAP Signaling and AVDTP Signaling, returning codec hint and candidate CIDs."""
    conn_reqs: Dict[int, int] = {}
    conn_rsps: List[Tuple[float, int, int, int]] = []
    avdtp_cids = set()
    all_cids = collections.Counter(s.cid for s in sdus if s.crc_ok)

    print("\n=== L2CAP Signaling Diagnostics (CID=0x0001) ===")
    sig_seen = 0
    for s in sdus:
        if s.cid != 0x0001 or not s.crc_ok or len(s.payload) < 4:
            continue
        pos = 0
        while pos + 4 <= len(s.payload):
            code, ident, slen = struct.unpack_from("<BBH", s.payload, pos)
            pos += 4
            if pos + slen > len(s.payload):
                break
            extra = s.payload[pos : pos + slen]
            pos += slen
            sig_seen += 1
            name = L2CAP_SIG_NAMES.get(code, f"Code=0x{code:02X}")
            if code == 0x02 and len(extra) >= 4:
                psm, scid = struct.unpack_from("<HH", extra, 0)
                conn_reqs[scid] = psm
                print(f"  t={s.t_sec:7.4f}s {name:20s} id={ident:3d} PSM=0x{psm:04X} SCID=0x{scid:04X}")
                if psm == 0x0019:
                    avdtp_cids.add(scid)
            elif code == 0x03 and len(extra) >= 8:
                dcid, scid, res, st = struct.unpack_from("<HHHH", extra, 0)
                psm = conn_reqs.get(scid)
                psm_str = f"PSM=0x{psm:04X}" if psm is not None else "PSM=UNKNOWN(ConnReq missed)"
                print(
                    f"  t={s.t_sec:7.4f}s {name:20s} id={ident:3d} "
                    f"DCID=0x{dcid:04X} SCID=0x{scid:04X} res={res} [{psm_str}]"
                )
                if res == 0:
                    conn_rsps.append((s.t_sec, dcid, scid, psm or -1))
                    if psm == 0x0019:
                        avdtp_cids.add(dcid)
                        avdtp_cids.add(scid)
            elif code in (0x04, 0x05, 0x06, 0x07) and len(extra) >= 4:
                cid0, cid1 = struct.unpack_from("<HH", extra, 0)
                print(f"  t={s.t_sec:7.4f}s {name:20s} id={ident:3d} CID=0x{cid0:04X}/0x{cid1:04X}")

    missing_reqs = [(t, d, s) for t, d, s, psm in conn_rsps if psm == -1]
    if sig_seen == 0:
        print("  (No CRC-OK L2CAP Signaling packets found)")
    for t, dcid, scid in missing_reqs:
        print(
            f"  [!] WARNING: Missing L2CAP ConnReq for DCID=0x{dcid:04X} / SCID=0x{scid:04X} "
            f"(at t={t:.4f}s) -> Ellisys cannot map CIDs to PSM=0x0019 (AVDTP)!"
        )

    # Heuristic AVDTP CID matching if ConnReq was missed (exclude SDP/RFCOMM/AVCTP/BNEP common small frames)
    candidate_sig_cids = set(avdtp_cids)
    if not candidate_sig_cids:
        for _, dcid, scid, _ in conn_rsps:
            candidate_sig_cids.add(dcid)
            candidate_sig_cids.add(scid)

    codec_hint: Optional[str] = None
    print("\n=== AVDTP Signaling Diagnostics ===")
    avdtp_hits = 0
    for s in sdus:
        if s.cid not in candidate_sig_cids or not s.crc_ok or len(s.payload) < 2:
            continue
        hdr = s.payload[0]
        pkt_type = (hdr >> 2) & 0x03
        msg_type = hdr & 0x03
        sig_id = s.payload[1] & 0x3F
        if pkt_type != 0 or sig_id not in AVDTP_SIG_NAMES:
            continue
        # Avoid mistaking SDP or AVCTP if possible: AVDTP Discover is 2 bytes (0x01), SetCfg >= 6 bytes
        if sig_id == 0x01 and msg_type == 0 and len(s.payload) != 2:
            continue
        avdtp_hits += 1
        sname = AVDTP_SIG_NAMES[sig_id]
        mtype_s = {0: "Cmd", 1: "GenRej", 2: "RspAcc", 3: "RspRej"}.get(msg_type, "?")
        detail = ""
        if sig_id == 0x03 and msg_type == 0 and len(s.payload) >= 6:
            acp_seid = (s.payload[2] >> 2) & 0x3F
            int_seid = (s.payload[3] >> 2) & 0x3F
            pos = 4
            caps_desc = []
            while pos + 2 <= len(s.payload):
                cat = s.payload[pos]
                clen = s.payload[pos + 1]
                cdata = s.payload[pos + 2 : pos + 2 + clen]
                pos += 2 + clen
                if cat == 0x07 and len(cdata) >= 2:
                    mtype = (cdata[0] >> 4) & 0xF
                    ctype = cdata[1]
                    if mtype == 0 and ctype == 0x00:
                        codec_hint = "SBC"
                        caps_desc.append(decode_avdtp_sbc_config(cdata[2:]))
                    elif mtype == 0 and ctype == 0x02:
                        codec_hint = "AAC"
                        caps_desc.append(decode_avdtp_aac_config(cdata[2:]))
                    else:
                        caps_desc.append(f"Codec(type=0x{ctype:02X})")
            detail = f"ACP_SEID={acp_seid} INT_SEID={int_seid} {', '.join(caps_desc)}"
        print(f"  t={s.t_sec:7.4f}s CID=0x{s.cid:04X} AVDTP {sname:18s} [{mtype_s:6s}] {detail}")

    if avdtp_hits == 0:
        print("  (No AVDTP signaling frames detected)")
    print("  Top L2CAP CIDs (CRC-OK):", {f"0x{k:04X}": v for k, v in all_cids.most_common(8)})
    return codec_hint, [cid for _, cid in all_cids.most_common()]


def select_media_cid(sdus: List[L2capSdu], explicit_cid: Optional[int]) -> Optional[int]:
    """Select the A2DP Media CID with the largest number of valid RTP v2 packets."""
    if explicit_cid is not None:
        return explicit_cid
    counts: collections.Counter[int] = collections.Counter()
    for s in sdus:
        if s.cid == 0x0001 or not s.crc_ok or len(s.payload) < 16:
            continue
        if ((s.payload[0] >> 6) & 0x03) == 2:
            counts[s.cid] += 1
    if not counts:
        return None
    return counts.most_common(1)[0][0]


def detect_media_codec(frames: List[RtpFrame], hint: Optional[str]) -> str:
    """Detect whether RTP payloads contain AAC-LATM AudioMuxElement or SBC frames."""
    aac_score = 0
    sbc_score = 0
    for f in frames[:30]:
        p = f.payload
        if len(p) >= 5 and p[1] == 0x9C:
            sbc_score += 1
        if len(p) >= 12 and (p[0] & 0x80) == 0 and p[1] == 0xFC:
            aac_score += 1
    if hint in ("AAC", "SBC"):
        if hint == "SBC" and sbc_score >= aac_score:
            return "SBC"
        if hint == "AAC" and aac_score > 0:
            return "AAC"
    if sbc_score > aac_score:
        return "SBC"
    if aac_score > 0:
        return "AAC"
    return hint or "AAC"


def wrap_loas(latm_payload: bytes) -> bytes:
    """Wrap a single RFC 3016 AudioMuxElement (LATM) with 3-byte LOAS sync header."""
    hdr = (0x2B7 << 13) | (len(latm_payload) & 0x1FFF)
    return bytes([(hdr >> 16) & 0xFF, (hdr >> 8) & 0xFF, hdr & 0xFF]) + latm_payload


def build_codec_stream(frames: List[RtpFrame], codec: str) -> bytes:
    """Serialize continuous RTP frames into raw LOAS (.loas) or raw SBC (.sbc)."""
    buf = bytearray()
    for f in frames:
        if codec == "AAC":
            buf.extend(wrap_loas(f.payload))
        else:
            # Strip 1-byte RTP SBC Media Payload Header (RFC 3267/A2DP)
            buf.extend(f.payload[1:] if len(f.payload) > 1 else b"")
    return bytes(buf)


def filter_and_segment_frames(
    sdus: List[L2capSdu], cid: int, include_crc_fail: bool, max_seq_gap: int = 20
) -> Tuple[List[List[RtpFrame]], int, int]:
    """Extract unique RTP frames, drop single-frame corrupt seq outliers, and segment."""
    by_seq: Dict[int, RtpFrame] = {}
    total_cid_sdus = 0
    for s in sdus:
        if s.cid != cid or len(s.payload) < 16:
            continue
        total_cid_sdus += 1
        if not include_crc_fail and not s.crc_ok:
            continue
        if ((s.payload[0] >> 6) & 0x03) != 2:
            continue
        pt = s.payload[1] & 0x7F
        rseq = struct.unpack_from(">H", s.payload, 2)[0]
        rts = struct.unpack_from(">I", s.payload, 4)[0]
        body = s.payload[12:]
        prev = by_seq.get(rseq)
        if prev is None or (s.crc_ok and not prev.crc_ok):
            by_seq[rseq] = RtpFrame(s.t_sec, s.clock, pt, rseq, rts, body, s.crc_ok)

    if not by_seq:
        return [], total_cid_sdus, 0

    # Missing sequence numbers must not stay in one codec stream: a hard splice
    # of SBC/AAC across a hole is a waveform step, heard as a click.
    ordered = sorted(by_seq.values(), key=lambda fr: (fr.t_sec, fr.seq))
    raw_runs: List[List[RtpFrame]] = [[ordered[0]]]
    for fr in ordered[1:]:
        prev = raw_runs[-1][-1]
        if ((fr.seq - prev.seq) & 0xFFFF) == 1:
            raw_runs[-1].append(fr)
        else:
            raw_runs.append([fr])
    del max_seq_gap  # Kept for callers; any missing frame starts a new piece.

    valid_runs = [r for r in raw_runs if len(r) >= 2]
    if not valid_runs:
        valid_runs = raw_runs
    return valid_runs, total_cid_sdus, len(by_seq)


def decode_stream_with_ffmpeg(
    ffmpeg_bin: str, stream_bytes: bytes, codec: str, out_wav: Optional[str] = None
) -> Tuple[bytes, int, int]:
    """Decode LOAS/SBC bytes via single ffmpeg invocation to WAV or raw s16le PCM."""
    in_fmt = "loas" if codec == "AAC" else "sbc"
    if out_wav is not None:
        cmd = [
            ffmpeg_bin,
            "-hide_banner",
            "-loglevel",
            "warning",
            "-y",
            "-f",
            in_fmt,
            "-i",
            "pipe:0",
            "-acodec",
            "pcm_s16le",
            out_wav,
        ]
        res = subprocess.run(cmd, input=stream_bytes, capture_output=True)
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"ffmpeg WAV decode failed (rc={res.returncode}): {err}")
        with wave.open(out_wav, "rb") as w:
            return b"", w.getframerate(), w.getnchannels()

    cmd = [
        ffmpeg_bin,
        "-hide_banner",
        "-loglevel",
        "warning",
        "-f",
        in_fmt,
        "-i",
        "pipe:0",
        "-f",
        "wav",
        "-acodec",
        "pcm_s16le",
        "pipe:1",
    ]
    res = subprocess.run(cmd, input=stream_bytes, capture_output=True)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ffmpeg PCM decode failed (rc={res.returncode}): {err}")
    with wave.open(io.BytesIO(res.stdout), "rb") as w:
        return w.readframes(w.getnframes()), w.getframerate(), w.getnchannels()


def analyze_wav(wav_path: str) -> Tuple[int, int, float, float, float]:
    """Return (sample_rate, channels, duration_sec, peak_norm, rms_dbfs) for a 16-bit WAV."""
    with wave.open(wav_path, "rb") as w:
        sr = w.getframerate()
        ch = w.getnchannels()
        nframes = w.getnframes()
        raw = w.readframes(nframes)
    samples = np.frombuffer(raw, dtype=np.int16).astype(np.float64) / 32768.0
    if samples.size == 0:
        return sr, ch, 0.0, 0.0, -math.inf
    peak = float(np.max(np.abs(samples)))
    rms = float(np.sqrt(np.mean(samples * samples)))
    rms_db = 20.0 * math.log10(rms) if rms > 1e-12 else -120.0
    return sr, ch, nframes / max(1, sr), peak, rms_db


def rtp_step_samples(frames: List[RtpFrame]) -> int:
    """Median RTP timestamp step of sequence-consecutive frames, in samples."""
    steps: List[int] = []
    ordered = sorted(frames, key=lambda fr: (fr.t_sec, fr.seq))
    for prev, nxt in zip(ordered, ordered[1:]):
        if ((nxt.seq - prev.seq) & 0xFFFF) != 1:
            continue
        delta = (nxt.ts - prev.ts) & 0xFFFFFFFF
        if 32 <= delta <= 16384:
            steps.append(delta)
    if not steps:
        return 1024
    steps.sort()
    return steps[len(steps) // 2]


def rtp_gap_samples(
    prev: RtpFrame, nxt: RtpFrame, step: int, sample_rate: int, max_gap_sec: float
) -> int:
    """Silence samples between the end of `prev` and the start of `nxt`."""
    end_ts = (prev.ts + step) & 0xFFFFFFFF
    dts = (nxt.ts - end_ts) & 0xFFFFFFFF
    if 0 < dts < 0x80000000:
        gap = dts
    else:
        gap = max(0, int(round((nxt.t_sec - prev.t_sec) * sample_rate)) - step)
    return max(0, min(int(gap), int(max_gap_sec * sample_rate)))


def fade_pcm_edges(pcm: bytes, channels: int, fade_in: int, fade_out: int) -> bytes:
    """Cosine-free linear fade so a splice against silence is not a step."""
    if not pcm or channels <= 0 or (fade_in <= 0 and fade_out <= 0):
        return pcm
    samples = np.frombuffer(pcm, dtype=np.int16).astype(np.float64)
    n = len(samples) // channels
    if n <= 0:
        return pcm
    fade_in = max(0, min(int(fade_in), n // 2))
    fade_out = max(0, min(int(fade_out), n // 2))
    if fade_in:
        ramp = np.linspace(0.0, 1.0, fade_in, endpoint=False)
        for ch_i in range(channels):
            samples[ch_i : fade_in * channels : channels] *= ramp
    if fade_out:
        ramp = np.linspace(1.0, 0.0, fade_out, endpoint=False)
        base = (n - fade_out) * channels
        for ch_i in range(channels):
            samples[base + ch_i : base + fade_out * channels : channels] *= ramp
    return np.clip(np.round(samples), -32768, 32767).astype(np.int16).tobytes()


def stitch_pcm_runs(
    pcm_runs: List[Tuple[List[RtpFrame], bytes]],
    sample_rate: int,
    channels: int,
    max_silence_gap_sec: float = 10.0,
) -> bytes:
    """Join decoded runs with timestamp-sized silence and a short edge fade."""
    if not pcm_runs:
        return b""
    step = rtp_step_samples([fr for run, _ in pcm_runs for fr in run])
    fade_n = max(1, int(round(0.002 * sample_rate)))
    out = bytearray()
    for idx, (run, pcm) in enumerate(pcm_runs):
        gap = 0
        if idx:
            gap = rtp_gap_samples(pcm_runs[idx - 1][0][-1], run[0], step, sample_rate, max_silence_gap_sec)
        fade_out = 0
        if idx + 1 < len(pcm_runs):
            nxt_gap = rtp_gap_samples(run[-1], pcm_runs[idx + 1][0][0], step, sample_rate, max_silence_gap_sec)
            fade_out = min(fade_n, nxt_gap) if nxt_gap else 0
        fade_in = min(fade_n, gap) if gap else 0
        if fade_in or fade_out:
            pcm = fade_pcm_edges(pcm, channels, fade_in, fade_out)
        if gap:
            out.extend(b"\x00" * (gap * channels * 2))
        out.extend(pcm)
    return bytes(out)


def write_pcm_wav(path: str, pcm: bytes, sample_rate: int, channels: int) -> None:
    with wave.open(path, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(sample_rate)
        w.writeframes(pcm)


def write_full_timeline_wav(
    ffmpeg_bin: str,
    runs: List[List[RtpFrame]],
    codec: str,
    sr: int,
    ch: int,
    out_wav: str,
    max_silence_gap_sec: float = 10.0,
) -> None:
    """Decode each contiguous RTP run and stitch with faded silence at holes."""
    runs_by_time = sorted(runs, key=lambda r: r[0].t_sec)
    decoded: List[Tuple[List[RtpFrame], bytes]] = []
    for run in runs_by_time:
        stream_bytes = build_codec_stream(run, codec)
        pcm, _, _ = decode_stream_with_ffmpeg(ffmpeg_bin, stream_bytes, codec, out_wav=None)
        if pcm:
            decoded.append((run, pcm))
    write_pcm_wav(
        out_wav,
        stitch_pcm_runs(decoded, sr, ch, max_silence_gap_sec),
        sr,
        ch,
    )


def _parse_bttrp_line_info(line: str, uap: int) -> Optional[dict]:
    """Parse detailed fields of a rawdata Item line for Ellisys .bttrp repair."""
    if "rawdata=" not in line:
        return None
    mt = _RE_TIME.search(line)
    mr = _RE_RAW.search(line)
    if not (mt and mr):
        return None
    raw = bytes.fromhex(mr.group(1))
    if len(raw) < 3:
        return None
    mc = _RE_CLK.search(line)
    mrate = _RE_RATE.search(line)
    mch = _RE_CH.search(line)
    mrssi = re.search(r"rssi=(-?\d+)", line)
    mac = re.search(r'accesscode="([^"]+)"', line)

    t_ns = int(mt.group(1))
    clock = int(mc.group(1)) if mc else -1
    rate = mrate.group(1).lower() if mrate else "br"
    rf_ch = int(mch.group(1)) if mch else 0
    rssi = int(mrssi.group(1)) if mrssi else -30
    accesscode = mac.group(1) if mac else "00 00 00"

    lt_addr = raw[0] & 0x07
    ptype = (raw[0] >> 3) & 0x0F
    flow = (raw[0] >> 7) & 0x01
    arqn = raw[1] & 0x01
    seqn = (raw[1] >> 1) & 0x01
    is_edr = rate == "edr"
    hdr_len = 2 if (is_edr or ptype in (10, 11, 14, 15)) else 1

    llid = -1
    plen = -1
    crc_ok = False
    l2_len = -1
    l2_cid = -1
    l2_body = b""
    exact_len = False
    if ptype >= 3 and len(raw) >= 3 + hdr_len:
        if hdr_len == 1:
            llid = raw[3] & 0x03
            plen = (raw[3] >> 3) & 0x1F
        else:
            ph = raw[3] | (raw[4] << 8)
            llid = ph & 0x03
            plen = (ph >> 3) & 0x3FF
        avail = len(raw) - 3 - hdr_len - 2
        exact_len = avail == plen
        if exact_len:
            rx_crc = raw[3 + hdr_len + plen] | (raw[4 + hdr_len + plen] << 8)
            crc_ok = rx_crc == crc16_bt(raw[3 : 3 + hdr_len + plen], uap)
            pay = raw[3 + hdr_len : 3 + hdr_len + plen]
            if llid == 2 and len(pay) >= 4:
                l2_len, l2_cid = struct.unpack_from("<HH", pay, 0)
                if l2_len == len(pay) - 4:
                    l2_body = pay[4:]

    return {
        "t_ns": t_ns,
        "clock": clock,
        "rate": rate,
        "rf_ch": rf_ch,
        "rssi": rssi,
        "accesscode": accesscode,
        "raw": raw,
        "lt_addr": lt_addr,
        "ptype": ptype,
        "flow": flow,
        "arqn": arqn,
        "seqn": seqn,
        "hdr_len": hdr_len,
        "llid": llid,
        "plen": plen,
        "exact_len": exact_len,
        "crc_ok": crc_ok,
        "l2_len": l2_len,
        "l2_cid": l2_cid,
        "l2_body": l2_body,
    }


def _replace_rawdata(line: str, new_raw: bytes, make_br: bool = False) -> str:
    """Replace rawdata hex (and optionally strip rate=edr) in an Item line."""
    hex_str = " ".join(f"{b:02X}" for b in new_raw)
    out = _RE_RAW.sub(f'rawdata="{hex_str}"', line)
    if make_br:
        out = re.sub(r"\s+rate=edr\b", "", out)
    return out


def repair_bttrp_for_ellisys_audio(
    in_bttrp: str, out_bttrp: str, uap: int, clean_media: bool = False
) -> dict:
    """Repair plaintext .bttrp so Ellisys natively decodes AVDTP + A2DP Audio waveform.

    Operations:
    1. Neutralize LMP_start_encryption_req (op=17) and its LMP_accepted (op=3,17) into
       empty 0-length DM1 ACL placeholders so plaintext payloads are not decrypted again
       while strictly preserving per-direction baseband SEQN alternation.
    2. Insert any missing L2CAP Connection Request (PSM=0x0019 AVDTP) for AVDTP
       signaling and A2DP media CIDs into an idle Master TX slot with alternating SEQN.
    3. Repair corrupted/truncated AVDTP handshake frames (SetConfiguration RspAcc,
       Open Cmd, Start RspAcc CRC-16) so Ellisys binds the A2DP stream cleanly.
    4. When `clean_media=True`, drop post-Start corrupt/BR-fallback/CRC-fail media
       bursts, deduplicate retransmitted RTP frames, and normalize alternating SEQN.
    """
    with open(in_bttrp, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    header_lines: List[str] = []
    records: List[Tuple[int, str, Optional[dict]]] = []
    saw_item = False
    for idx, ln in enumerate(lines):
        if not saw_item and not ln.startswith("Item "):
            header_lines.append(ln)
            continue
        saw_item = True
        info = _parse_bttrp_line_info(ln, uap)
        records.append((idx, ln, info))

    stats = {
        "stripped_enc": 0,
        "inserted_conn_req": [],
        "repaired_avdtp": [],
        "fixed_truncated_crc": 0,
        "neutralized_seqn_bridges": 0,
        "dropped_corrupt_media": 0,
        "kept_clean_media": 0,
    }

    # 1. Strip/neutralize encryption activation frames while preserving SEQN slot
    for i, (orig_idx, ln, info) in enumerate(records):
        if not info or info["ptype"] != 3 or info["llid"] != 3 or len(info["raw"]) < 5:
            continue
        op = (info["raw"][4] >> 1) & 0x7F
        is_enc_start = op == 17
        is_enc_acc = op == 3 and len(info["raw"]) >= 6 and (info["raw"][5] & 0x7F) == 17
        if is_enc_start or is_enc_acc:
            empty_dm1 = build_dm1_rawdata(
                info["lt_addr"], info["flow"], info["arqn"], info["seqn"], 1, b"", uap
            )
            new_ln = _replace_rawdata(ln, empty_dm1, make_br=True)
            records[i] = (orig_idx, new_ln, _parse_bttrp_line_info(new_ln, uap))
            stats["stripped_enc"] += 1

    # 2. Discover L2CAP signaling, AVDTP signaling CIDs, and Media RTP CID
    conn_reqs = set()
    conn_rsps: List[Tuple[int, int, int, int, dict]] = []
    rtp_counts: collections.Counter[int] = collections.Counter()
    avdtp_cid_hits: collections.Counter[int] = collections.Counter()

    for rec_pos, (_, _, info) in enumerate(records):
        if not info or not info["crc_ok"] or not info["l2_body"]:
            continue
        cid = info["l2_cid"]
        body = info["l2_body"]
        if cid == 0x0001 and len(body) >= 4:
            code, ident, slen = struct.unpack_from("<BBH", body, 0)
            extra = body[4 : 4 + slen]
            if code == 0x02 and len(extra) >= 4:
                _, scid = struct.unpack_from("<HH", extra, 0)
                conn_reqs.add(scid)
            elif code == 0x03 and len(extra) >= 8:
                dcid, scid, res, _ = struct.unpack_from("<HHHH", extra, 0)
                if res == 0:
                    conn_rsps.append((rec_pos, ident, dcid, scid, info))
        elif cid != 0x0001:
            if len(body) >= 12 and ((body[0] >> 6) & 0x03) == 2:
                rtp_counts[cid] += 1
            elif len(body) >= 2 and ((body[0] >> 2) & 0x03) == 0:
                sig_id = body[1] & 0x3F
                if sig_id in AVDTP_SIG_NAMES and (sig_id != 0x01 or (body[0] & 0x03) != 0 or len(body) == 2):
                    avdtp_cid_hits[cid] += 1

    med_cid = rtp_counts.most_common(1)[0][0] if rtp_counts else None
    sig_cids = set(avdtp_cid_hits.keys())

    # Map AVDTP signaling pair and media pair
    sig_pair: Optional[Tuple[int, int]] = None
    for _, _, dcid, scid, _ in conn_rsps:
        if dcid in sig_cids or scid in sig_cids:
            sig_pair = (dcid, scid)
            sig_cids.update((dcid, scid))
            break

    # Extract SetConfiguration ACP_SEID / tx_label and Open RspAcc tx_label
    setcfg_pos: Optional[int] = None
    setcfg_label: Optional[int] = None
    setcfg_ok = False
    acp_seid = 2
    open_rsp_pos: Optional[int] = None
    open_rsp_label: Optional[int] = None
    open_cmd_ok = False

    for rec_pos, (_, _, info) in enumerate(records):
        if not info or not info["crc_ok"] or not info["l2_body"]:
            continue
        if info["l2_cid"] not in sig_cids or len(info["l2_body"]) < 2:
            continue
        b = info["l2_body"]
        lbl = (b[0] >> 4) & 0xF
        mtype = b[0] & 0x3
        sig_id = b[1] & 0x3F
        if sig_id == 0x03 and mtype == 0:
            setcfg_pos = rec_pos
            setcfg_label = lbl
            if len(b) >= 3:
                acp_seid = (b[2] >> 2) & 0x3F
        elif sig_id == 0x03 and mtype == 2 and setcfg_label == lbl:
            setcfg_ok = True
        elif sig_id == 0x06 and mtype == 0:
            open_cmd_ok = True
            open_rsp_label = lbl
        elif sig_id == 0x06 and mtype == 2:
            open_rsp_pos = rec_pos
            if open_rsp_label is None:
                open_rsp_label = lbl

    # 3. Repair corrupted AVDTP SetConfiguration RspAcc & Open Cmd in place (keeping clock & SEQN)
    if sig_pair and setcfg_pos is not None and setcfg_label is not None and not setcfg_ok:
        sig_dcid, sig_scid = sig_pair
        # Find first corrupted S->M ACL frame right after SetConfiguration Cmd
        for rec_pos in range(setcfg_pos + 1, min(len(records), setcfg_pos + 12)):
            orig_idx, ln, info = records[rec_pos]
            if not info or info["ptype"] < 3 or (info["clock"] & 2) != 2 or info["crc_ok"]:
                continue
            pay = struct.pack("<HH", 2, sig_scid) + bytes([(setcfg_label << 4) | 0x02, 0x03])
            dm1 = build_dm1_rawdata(info["lt_addr"], 1, info["arqn"], info["seqn"], 2, pay, uap)
            new_ln = _replace_rawdata(ln, dm1, make_br=True)
            records[rec_pos] = (orig_idx, new_ln, _parse_bttrp_line_info(new_ln, uap))
            stats["repaired_avdtp"].append(f"SetConfiguration RspAcc at clk={info['clock']}")
            break

    if sig_pair and open_rsp_pos is not None and open_rsp_label is not None and not open_cmd_ok:
        sig_dcid, sig_scid = sig_pair
        # Find corrupted M->S ACL frame right before Open RspAcc
        for rec_pos in range(open_rsp_pos - 1, max(-1, open_rsp_pos - 12), -1):
            orig_idx, ln, info = records[rec_pos]
            if not info or info["ptype"] < 3 or (info["clock"] & 2) != 0 or info["crc_ok"]:
                continue
            pay = struct.pack("<HH", 3, sig_dcid) + bytes(
                [(open_rsp_label << 4) | 0x00, 0x06, (acp_seid << 2) & 0xFF]
            )
            dm1 = build_dm1_rawdata(info["lt_addr"], 1, info["arqn"], info["seqn"], 2, pay, uap)
            new_ln = _replace_rawdata(ln, dm1, make_br=True)
            records[rec_pos] = (orig_idx, new_ln, _parse_bttrp_line_info(new_ln, uap))
            stats["repaired_avdtp"].append(f"Open Cmd at clk={info['clock']}")
            break

    # 4. Fix any 1-byte-truncated-CRC ACL frames on AVDTP signaling CIDs
    for rec_pos, (orig_idx, ln, info) in enumerate(records):
        if not info or info["ptype"] < 3 or info["exact_len"]:
            continue
        raw = info["raw"]
        hdr_len = info["hdr_len"]
        plen = info["plen"]
        if plen >= 6 and len(raw) == 3 + hdr_len + plen + 1 and info["llid"] == 2:
            pay = raw[3 + hdr_len : 3 + hdr_len + plen]
            l2_len, l2_cid = struct.unpack_from("<HH", pay, 0)
            if l2_len == plen - 4 and l2_cid in sig_cids:
                body = raw[3 : 3 + hdr_len + plen]
                crc = crc16_bt(body, uap)
                fixed_raw = raw[: 3 + hdr_len + plen] + struct.pack("<H", crc)
                new_ln = _replace_rawdata(ln, fixed_raw, make_br=False)
                records[rec_pos] = (orig_idx, new_ln, _parse_bttrp_line_info(new_ln, uap))
                stats["fixed_truncated_crc"] += 1

    # 5. Insert missing L2CAP ConnReq (PSM=0x0019 AVDTP) before matching ConnRsp
    inserted_lines: List[Tuple[int, str]] = []
    for rsp_pos, ident, dcid, scid, rsp_info in conn_rsps:
        if scid in conn_reqs:
            continue
        if not (dcid in sig_cids or scid in sig_cids or dcid == med_cid or scid == med_cid):
            continue

        # Collect Master TX (clock & 2 == 0) ACL data packets (ptype >= 3) prior to rsp_pos
        m_acl = [
            (pos, inf)
            for pos, (_, _, inf) in enumerate(records[:rsp_pos])
            if inf and inf["ptype"] >= 3 and (inf["clock"] & 2) == 0
        ]
        # Prefer placing ConnReq right before the earliest M->S CID=0x0001 packet with ident > rsp ident
        anchor_pos = rsp_pos
        for pos, inf in m_acl:
            if inf["l2_cid"] == 0x0001 and len(inf["l2_body"]) >= 2 and inf["l2_body"][1] > ident:
                anchor_pos = pos
                break

        cand_list = [(pos, inf) for pos, inf in m_acl if pos <= anchor_pos]
        if not cand_list:
            cand_list = m_acl
        chosen_slot = None
        for idx in range(len(cand_list) - 1, 0, -1):
            _, inf_prev = cand_list[idx - 1]
            pos_next, inf_next = cand_list[idx]
            # Need >= 1 free Master slot (clk_next - clk_prev >= 8) and non-colliding SEQN
            if inf_next["clock"] - inf_prev["clock"] >= 8 and inf_prev["seqn"] == inf_next["seqn"]:
                ins_seq = inf_next["seqn"] ^ 1
                ins_clk = inf_next["clock"] - 4
                # Place timestamp strictly between neighbors in records
                t_prev_all = records[pos_next - 1][2]["t_ns"] if pos_next > 0 and records[pos_next - 1][2] else inf_prev["t_ns"]
                t_cand = inf_next["t_ns"] - 1250000
                if t_cand <= t_prev_all:
                    # Pick earliest free slot gap inside [pos_prev..pos_next] if needed
                    for p in range(pos_next, max(0, pos_next - 20), -1):
                        cur_i = records[p][2]
                        prv_i = records[p - 1][2] if p > 0 else None
                        if cur_i and prv_i and (cur_i["t_ns"] - prv_i["t_ns"]) >= 1000000:
                            t_cand = (prv_i["t_ns"] + cur_i["t_ns"]) // 2
                            break
                    else:
                        t_cand = max(t_prev_all + 1000, inf_next["t_ns"] - 500000)
                chosen_slot = (t_cand, ins_clk, ins_seq, inf_next)
                break

        if chosen_slot is None and cand_list:
            _, inf_next = cand_list[-1]
            chosen_slot = (
                max(0, inf_next["t_ns"] - 1250000),
                max(0, inf_next["clock"] - 4),
                inf_next["seqn"] ^ 1,
                inf_next,
            )

        if chosen_slot is None:
            continue

        t_ins, clk_ins, seq_ins, ref_inf = chosen_slot
        l2_payload = struct.pack("<HHBBHHH", 8, 0x0001, 0x02, ident, 4, 0x0019, scid)
        dm1 = build_dm1_rawdata(ref_inf["lt_addr"], 1, 1, seq_ins, 2, l2_payload, uap)
        hex_str = " ".join(f"{b:02X}" for b in dm1)
        new_line = (
            f'Item time={t_ins} accesscode="{rsp_info["accesscode"]}" rawencoding=fec_decoded '
            f'rssi={ref_inf["rssi"]} rfchannel={ref_inf["rf_ch"]} clock={clk_ins} rawdata="{hex_str}"\n'
        )
        inserted_lines.append((t_ins, new_line))
        conn_reqs.add(scid)
        stats["inserted_conn_req"].append(f"id=0x{ident:02X} PSM=0x0019 SCID=0x{scid:04X} clk={clk_ins}")

    # Compute signaling window end right after AVDTP Start (or first media RTP packet)
    media_start_t_ns: Optional[int] = None
    last_avdtp_start_ns: Optional[int] = None
    first_med_ns: Optional[int] = None
    conn_ac: Optional[str] = conn_rsps[0][4]["accesscode"] if conn_rsps else None
    if med_cid is not None:
        for _, _, info in records:
            if not info or not info["crc_ok"] or not info["l2_body"]:
                continue
            if info["l2_cid"] in sig_cids and len(info["l2_body"]) >= 2:
                if (info["l2_body"][1] & 0x3F) == 0x07:
                    last_avdtp_start_ns = info["t_ns"]
            elif (
                info["l2_cid"] == med_cid
                and len(info["l2_body"]) >= 16
                and ((info["l2_body"][0] >> 6) & 0x03) == 2
                and first_med_ns is None
            ):
                first_med_ns = info["t_ns"]
                if conn_ac is None:
                    conn_ac = info["accesscode"]
        if last_avdtp_start_ns is not None and first_med_ns is not None:
            media_start_t_ns = min(last_avdtp_start_ns + 1, first_med_ns)
        else:
            media_start_t_ns = first_med_ns

    # 5.5. Neutralize truncated/CRC-fail signaling-window ACL frames into empty 4-byte DM1
    # placeholders so Ellisys advances its per-direction SEQN state across corrupted slots
    # (preventing L2CAP ConnRsp, AVDTP Open RspAcc, and AVDTP Start RspAcc from being dropped).
    if conn_ac is not None:
        sig_window_end_ns = media_start_t_ns if media_start_t_ns is not None else (
            conn_rsps[-1][4]["t_ns"] + 2_000_000_000 if conn_rsps else None
        )
        conn_start_ns = None
        for _, _, info in records:
            if (
                info
                and info["accesscode"] == conn_ac
                and info["clock"] >= 0
                and info["ptype"] >= 3
                and info["exact_len"]
                and info["crc_ok"]
                and info["t_ns"] >= 10_000_000
            ):
                conn_start_ns = info["t_ns"]
                break

        if conn_start_ns is not None and sig_window_end_ns is not None:
            last_kept_seq = {0: None, 2: None}
            filtered_records: List[Tuple[int, str, Optional[dict]]] = []
            for orig_idx, ln, info in records:
                if (
                    not info
                    or info["accesscode"] != conn_ac
                    or info["clock"] < 0
                    or info["t_ns"] < conn_start_ns
                    or info["t_ns"] >= sig_window_end_ns
                    or info["ptype"] < 3
                ):
                    filtered_records.append((orig_idx, ln, info))
                    continue

                side = info["clock"] & 2
                is_empty_dm1 = info["plen"] == 0 and len(info["raw"]) == 3 + info["hdr_len"]
                if (info["exact_len"] and info["crc_ok"]) or is_empty_dm1:
                    filtered_records.append((orig_idx, ln, info))
                    last_kept_seq[side] = info["seqn"]
                    continue

                # Corrupt/truncated packet in signaling window:
                # keep as 4-byte empty DM1 ONLY if its SEQN flips from last_kept_seq[side]
                if last_kept_seq[side] is not None and info["seqn"] != last_kept_seq[side]:
                    empty_dm1 = build_dm1_rawdata(
                        info["lt_addr"], 1, info["arqn"], info["seqn"], 1, b"", uap
                    )
                    new_ln = _replace_rawdata(ln, empty_dm1, make_br=True)
                    new_info = _parse_bttrp_line_info(new_ln, uap)
                    filtered_records.append((orig_idx, new_ln, new_info))
                    last_kept_seq[side] = info["seqn"]
                    stats["neutralized_seqn_bridges"] += 1
                else:
                    stats["dropped_corrupt_media"] += 1
            records = filtered_records

    # 6. Optional clean-media sanitization (drops post-Start garbage & CRC-fail media bursts)
    if clean_media and med_cid is not None:
        if media_start_t_ns is not None:
            # Identify valid continuous RTP sequence runs (>=3 frames within gap <= 20)
            valid_rseqs = []
            for _, _, info in records:
                if (
                    info
                    and info["t_ns"] >= media_start_t_ns
                    and info["exact_len"]
                    and info["crc_ok"]
                    and info["l2_cid"] == med_cid
                    and len(info["l2_body"]) >= 16
                    and ((info["l2_body"][0] >> 6) & 0x03) == 2
                ):
                    rseq = struct.unpack_from(">H", info["l2_body"], 2)[0]
                    valid_rseqs.append(rseq)
            uniq_rseqs = sorted(set(valid_rseqs))
            allowed_seqs = set()
            if uniq_rseqs:
                runs_s: List[List[int]] = [[uniq_rseqs[0]]]
                for rq in uniq_rseqs[1:]:
                    if rq - runs_s[-1][-1] > 20:
                        runs_s.append([rq])
                    else:
                        runs_s[-1].append(rq)
                good_runs = [r for r in runs_s if len(r) >= 3] or runs_s
                for r in good_runs:
                    allowed_seqs.update(r)

            last_master_seq = 1
            for _, _, info in records:
                if info and info["t_ns"] < media_start_t_ns and info["ptype"] >= 3 and (info["clock"] & 2) == 0:
                    last_master_seq = info["seqn"]
            next_media_seq = last_master_seq ^ 1
            seen_rseqs = set()
            sig_keep_cids = {0x0001} | sig_cids

            cleaned_records: List[Tuple[int, str, Optional[dict]]] = []
            for orig_idx, ln, info in records:
                if not info or info["t_ns"] < media_start_t_ns or info["ptype"] in (0, 1, 2):
                    cleaned_records.append((orig_idx, ln, info))
                    continue

                if info["exact_len"] and info["crc_ok"] and info["l2_cid"] in sig_keep_cids:
                    cleaned_records.append((orig_idx, ln, info))
                    if (info["clock"] & 2) == 0:
                        next_media_seq = info["seqn"] ^ 1
                    continue

                is_clean_med = (
                    info["exact_len"]
                    and info["crc_ok"]
                    and info["l2_cid"] == med_cid
                    and len(info["l2_body"]) >= 16
                    and ((info["l2_body"][0] >> 6) & 0x03) == 2
                )
                if is_clean_med:
                    rseq = struct.unpack_from(">H", info["l2_body"], 2)[0]
                    if rseq in allowed_seqs and rseq not in seen_rseqs:
                        seen_rseqs.add(rseq)
                        new_bb = pack_baseband_hdr(
                            info["lt_addr"], info["ptype"], info["flow"], info["arqn"], next_media_seq, uap
                        )
                        next_media_seq ^= 1
                        new_raw = new_bb + info["raw"][3:]
                        new_ln = _replace_rawdata(ln, new_raw, make_br=False)
                        cleaned_records.append((orig_idx, new_ln, _parse_bttrp_line_info(new_ln, uap)))
                        stats["kept_clean_media"] += 1
                        continue

                stats["dropped_corrupt_media"] += 1
            records = cleaned_records

    # Merge, sort strictly by timestamp, and write output
    all_items: List[Tuple[int, int, str]] = []
    cur_t = 0
    for order_idx, (_, ln, info) in enumerate(records):
        if info:
            cur_t = info["t_ns"]
        else:
            mt = _RE_TIME.search(ln)
            if mt:
                cur_t = int(mt.group(1))
        all_items.append((cur_t, order_idx * 2 + 1, ln))
    for k, (t_val, ln) in enumerate(inserted_lines):
        all_items.append((t_val, k * 2, ln))
    all_items.sort(key=lambda x: (x[0], x[1]))

    out_dir = os.path.dirname(os.path.abspath(out_bttrp))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_bttrp, "w", encoding="utf-8") as f:
        for ln in header_lines:
            f.write(ln)
        for _, _, ln in all_items:
            f.write(ln)

    return stats


def run_self_test() -> int:
    """Synthetic verification of BT CRC-16, L2CAP reassembly, LOAS framing, SBC detection, and WAV export."""
    uap = 0xF6
    # 1. BT CRC-16 & L2CAP multi-fragment (LLID=2 + retx + LLID=1) reassembly test
    l2_body = bytes([0x80, 0x01, 0x72, 0x42]) + bytes(range(20))
    full_l2 = struct.pack("<HH", len(l2_body), 0xA040) + l2_body
    frag1 = full_l2[:12]
    frag2 = full_l2[12:]

    def make_edr_line(t_ns: int, clk: int, seqn: int, llid: int, pay: bytes) -> str:
        bb_hdr = bytes([0x04 | (14 << 3), (seqn << 1) | 0x01, 0xAA])
        ph = (llid & 3) | (len(pay) << 3)
        body = struct.pack("<H", ph) + pay
        crc = crc16_bt(body, uap)
        raw = bb_hdr + body + struct.pack("<H", crc)
        return (
            f'Item time={t_ns} accesscode="CA 5F 37" rawencoding=fec_decoded '
            f'rssi=-30 rfchannel=10 clock={clk} rate=edr rawdata="{raw.hex()}"\n'
        )

    bttrp_txt = (
        "FileFormat:Bluetooth version=1.0\n\nItemFormat:BrEdr version=1.0\n"
        + make_edr_line(0, 1000, 0, 2, frag1)
        + make_edr_line(2500000, 1008, 1, 1, frag2)
        + make_edr_line(5000000, 1016, 1, 1, frag2)  # exact retx duplicate
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_bttrp = os.path.join(tmpdir, "test.bttrp")
        with open(tmp_bttrp, "w", encoding="utf-8") as f:
            f.write(bttrp_txt)

        pkts, trunc = parse_bttrp_packets(tmp_bttrp)
        assert len(pkts) == 3 and trunc == 0, f"bad parse: {len(pkts)}, {trunc}"
        det_uap, hits, tot = detect_uap(pkts)
        assert det_uap == uap and hits == tot, f"UAP fail: {det_uap:#x} {hits}/{tot}"
        sdus, exact_cnt, crc_ok_cnt = reassemble_l2cap(pkts, det_uap)
        assert exact_cnt == 3 and crc_ok_cnt == 3
        assert len(sdus) == 1 and sdus[0].cid == 0xA040 and sdus[0].payload == l2_body

        # 2. LOAS sync framing & AAC/SBC codec detection test
        loas = wrap_loas(b"\x47\xFC\x00\x00\xB0\x8C")
        assert len(loas) == 9 and ((loas[0] << 8) | loas[1]) >> 5 == 0x2B7
        assert ((loas[1] & 0x1F) << 8 | loas[2]) == 6
        sbc_frame = RtpFrame(0.0, 0, 96, 1, 0, b"\x04\x9C\x53\x10\xAA\xBB", True)
        assert detect_media_codec([sbc_frame], None) == "SBC"

        # 3. Verify WAV generation + analysis helper
        wav_path = os.path.join(tmpdir, "tone.wav")
        t_arr = np.arange(4800, dtype=np.float64) / 48000.0
        tone = (0.25 * np.sin(2.0 * np.pi * 440.0 * t_arr) * 32767.0).astype(np.int16)
        stereo = np.column_stack([tone, tone]).tobytes()
        with wave.open(wav_path, "wb") as w:
            w.setnchannels(2)
            w.setsampwidth(2)
            w.setframerate(48000)
            w.writeframes(stereo)
        sr, ch, dur, peak, rms_db = analyze_wav(wav_path)
        assert sr == 48000 and ch == 2 and abs(dur - 0.1) < 1e-3 and -16.0 < rms_db < -14.0

        # A missing RTP sequence must become silence with faded edges, not a hard splice.
        def rtp(seq: int, ts: int) -> RtpFrame:
            return RtpFrame(seq / 100.0, 0, 96, seq, ts, b"", True)

        step = rtp_step_samples([rtp(1, 0), rtp(2, 1024), rtp(4, 3072), rtp(5, 4096)])
        assert step == 1024, step
        assert rtp_gap_samples(rtp(2, 1024), rtp(4, 3072), step, 48000, 10.0) == 1024
        loud = np.full(8, 16000, dtype=np.int16).tobytes()
        faded = np.frombuffer(fade_pcm_edges(loud, 1, 2, 2), dtype=np.int16)
        assert faded[0] == 0 and faded[-1] < 16000 and faded[3] == 16000, faded.tolist()
        joined = stitch_pcm_runs(
            [([rtp(2, 1024)], loud), ([rtp(4, 3072)], loud)], 48000, 1, 10.0
        )
        pcm = np.frombuffer(joined, dtype=np.int16)
        assert len(pcm) == 8 + 1024 + 8, len(pcm)
        assert pcm[8] == 0 and pcm[8 + 1023] == 0

        # 4. Verify hec_bt, build_dm1_rawdata, and repair_bttrp_for_ellisys_audio
        def make_br_line(t_ns: int, clk: int, seqn: int, llid: int, pay: bytes) -> str:
            raw = build_dm1_rawdata(1, 1, 1, seqn, llid, pay, uap)
            return (
                f'Item time={t_ns} accesscode="7E 8C 84" rawencoding=fec_decoded '
                f'rssi=-25 rfchannel=10 clock={clk} rawdata="{" ".join(f"{x:02X}" for x in raw)}"\n'
            )

        enc_req = bytes([(17 << 1) | 0]) + bytes(16)
        enc_acc = bytes([(3 << 1) | 0, 17])
        conn_rsp = struct.pack("<HHBBHHHHH", 12, 0x0001, 0x03, 0x83, 8, 0x9040, 0x0040, 0, 0)
        info_req = struct.pack("<HHBBHH", 6, 0x0001, 0x0A, 0x84, 2, 0x0002)
        av_setcfg = struct.pack("<HH", 6, 0x9040) + bytes([0xE0, 0x03, 0x08, 0xDC, 0x01, 0x00])
        av_bad_rsp = make_br_line(205000000, 1026, 0, 2, b"\x02\x00\x40\x00\xFF\xFF")
        av_bad_rsp = re.sub(r'rawdata="([^"]+)"', lambda m: f'rawdata="{m.group(1)[:-2]}00"', av_bad_rsp)
        med_rtp = struct.pack("<HHBBHI", 16, 0xA040, 0x80, 96, 1, 0) + b"\x47\xFC\x00\x00"

        syn_bttrp = (
            "FileFormat:Bluetooth version=1.0\n\nItemFormat:BrEdr version=1.0\n"
            + make_br_line(100000000, 1000, 1, 3, bytes([(16 << 1) | 0, 16]))
            + make_br_line(110000000, 1004, 0, 3, enc_req)
            + make_br_line(112000000, 1006, 1, 3, enc_acc)
            + make_br_line(150000000, 1020, 0, 2, info_req)
            + make_br_line(152000000, 1022, 1, 2, conn_rsp)
            + make_br_line(200000000, 1024, 1, 2, av_setcfg)
            + av_bad_rsp
            + make_br_line(220000000, 1028, 0, 2, med_rtp)
        )
        syn_in = os.path.join(tmpdir, "syn_in.bttrp")
        syn_out = os.path.join(tmpdir, "syn_out.bttrp")
        with open(syn_in, "w", encoding="utf-8") as f:
            f.write(syn_bttrp)
        rep_stats = repair_bttrp_for_ellisys_audio(syn_in, syn_out, uap)
        assert rep_stats["stripped_enc"] == 2, f"unexpected stripped_enc: {rep_stats}"
        assert len(rep_stats["inserted_conn_req"]) == 1, f"missing ConnReq insert: {rep_stats}"
        assert len(rep_stats["repaired_avdtp"]) == 1, f"missing AVDTP repair: {rep_stats}"

        rep_pkts, rep_trunc = parse_bttrp_packets(syn_out)
        rep_sdus, _, _ = reassemble_l2cap(rep_pkts, uap)
        assert rep_trunc == 0, f"unexpected truncated packets: {rep_trunc}"
        assert any(s.cid == 0x0001 and s.crc_ok and s.payload[0] == 0x02 for s in rep_sdus)

        # 5. Verify clean_media=True drops corrupt br_pt14 / CRC-fail media and alternates SEQN
        def make_edr_med(t_ns: int, clk: int, seqn: int, rseq: int, crc_bad: bool = False) -> str:
            pay = (
                struct.pack("<HHBBHII", 16, 0xA040, 0x80, 96, rseq, rseq * 1024, 0)
                + b"\x47\xFC\x00\x00"
            )
            bb_hdr = pack_baseband_hdr(1, 14, 1, 1, seqn, uap)
            ph = (2 & 3) | (len(pay) << 3)
            body = struct.pack("<H", ph) + pay
            crc = crc16_bt(body, uap) ^ (0xFFFF if crc_bad else 0)
            raw = bb_hdr + body + struct.pack("<H", crc)
            return (
                f'Item time={t_ns} accesscode="7E 8C 84" rawencoding=fec_decoded '
                f'rssi=-30 rfchannel=10 clock={clk} rate=edr rawdata="{" ".join(f"{x:02X}" for x in raw)}"\n'
            )

        clean_in = os.path.join(tmpdir, "clean_in.bttrp")
        clean_out = os.path.join(tmpdir, "clean_out.bttrp")
        syn_clean_bttrp = (
            "FileFormat:Bluetooth version=1.0\n\nItemFormat:BrEdr version=1.0\n"
            + make_br_line(150000000, 1020, 0, 2, conn_rsp)
            + make_br_line(200000000, 1024, 1, 2, av_setcfg)
            + make_br_line(205000000, 1026, 0, 2, struct.pack("<HH", 2, 0x9040) + b"\x00\x07")
            + make_edr_med(210000000, 1028, 0, 100, crc_bad=False)
            + make_edr_med(215000000, 1036, 0, 100, crc_bad=False)  # retx dup
            + make_edr_med(220000000, 1044, 1, 101, crc_bad=True)   # corrupt
            + 'Item time=225000000 accesscode="7E 8C 84" rawencoding=fec_decoded rssi=-30 rfchannel=10 clock=1052 rawdata="F1 90 02 10 20"\n'  # br_pt14 garbage
            + make_edr_med(230000000, 1060, 0, 102, crc_bad=False)  # skipped 101 -> seqn would collide without re-seq!
            + make_edr_med(240000000, 1068, 1, 103, crc_bad=False)
        )
        with open(clean_in, "w", encoding="utf-8") as f:
            f.write(syn_clean_bttrp)
        c_stats = repair_bttrp_for_ellisys_audio(clean_in, clean_out, uap, clean_media=True)
        assert c_stats["kept_clean_media"] == 3, f"expected 3 clean media, got {c_stats}"
        assert c_stats["dropped_corrupt_media"] == 3, f"expected 3 dropped, got {c_stats}"
        c_pkts, c_trunc = parse_bttrp_packets(clean_out)
        assert c_trunc == 0, f"unexpected trunc in clean_out: {c_trunc}"
        med_seqns = [p.seqn for p in c_pkts if p.ptype == 14]
        assert med_seqns == [0, 1, 0], f"bad alternating SEQN: {med_seqns}"

        # 6. Verify signaling SEQN-bridge neutralization for truncated S->M seq=0 before seq=1
        trunc_s2m = 'Item time=180000000 accesscode="7E 8C 84" rawencoding=fec_decoded rssi=-30 rfchannel=10 clock=1022 rawdata="99 F1 01 66 08 00"\n'
        sig_bridge_in = os.path.join(tmpdir, "bridge_in.bttrp")
        sig_bridge_out = os.path.join(tmpdir, "bridge_out.bttrp")
        syn_bridge_bttrp = (
            "FileFormat:Bluetooth version=1.0\n\nItemFormat:BrEdr version=1.0\n"
            + make_br_line(150000000, 1020, 0, 2, conn_rsp)
            + make_br_line(170000000, 1018, 1, 2, struct.pack("<HH", 2, 0x0040) + b"\xD2\x02")
            + trunc_s2m
            + make_br_line(190000000, 1026, 1, 2, struct.pack("<HH", 2, 0x0040) + b"\xF2\x06")
            + make_br_line(200000000, 1024, 1, 2, av_setcfg)
            + make_br_line(205000000, 1028, 0, 2, struct.pack("<HH", 2, 0x9040) + b"\x00\x07")
            + make_edr_med(210000000, 1032, 0, 100, crc_bad=False)
        )
        with open(sig_bridge_in, "w", encoding="utf-8") as f:
            f.write(syn_bridge_bttrp)
        b_stats = repair_bttrp_for_ellisys_audio(sig_bridge_in, sig_bridge_out, uap, clean_media=False)
        assert b_stats["neutralized_seqn_bridges"] >= 1, f"expected bridge neutralization: {b_stats}"
        with open(sig_bridge_out, "r", encoding="utf-8") as f:
            b_lines = [l for l in f if "time=180000000 " in l]
        assert len(b_lines) == 1
        b_info = _parse_bttrp_line_info(b_lines[0], uap)
        assert b_info and len(b_info["raw"]) == 4 and b_info["seqn"] == 0 and b_info["plen"] == 0
        hdr10 = b_info["raw"][0] | ((b_info["raw"][1] & 3) << 8)
        rx_hec = ((b_info["raw"][1] >> 2) & 0x3F) | ((b_info["raw"][2] & 3) << 6)
        assert rx_hec == hec_bt(hdr10, uap)

    print("[SelfTest] PASS: BT CRC-16, L2CAP multi-frag reassembly, LOAS/SBC framing, Ellisys repair, WAV verify all OK.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract and decode A2DP audio from Ellisys plaintext .bttrp")
    ap.add_argument("--bttrp", help="Path to Ellisys-exported plaintext .bttrp file")
    ap.add_argument("--out-prefix", help="Output prefix (default: <bttrp_stem>_audio)")
    ap.add_argument("--uap", help="Master UAP in hex (e.g. 0xF6); auto-detected if omitted")
    ap.add_argument("--cid", help="Media L2CAP CID in hex (e.g. 0xA040); auto-selected if omitted")
    ap.add_argument("--include-crc-fail", action="store_true", help="Include CRC-16 failed packets")
    ap.add_argument("--repair-ellisys", help="Write repaired plaintext .bttrp ready for Ellisys Audio pane")
    ap.add_argument(
        "--clean-media",
        action="store_true",
        help="With --repair-ellisys, drop post-Start corrupt/BR-fallback/duplicate media bursts and normalize SEQN",
    )
    ap.add_argument("--self-test", action="store_true", help="Run built-in synthetic tests and exit")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.bttrp:
        ap.error("--bttrp is required unless --self-test is specified")
    if not os.path.isfile(args.bttrp):
        print(f"[ERROR] File not found: {args.bttrp}", file=sys.stderr)
        return 1

    pkts, trunc_cnt = parse_bttrp_packets(args.bttrp)
    print(f"[Parse] {args.bttrp}: {len(pkts)} ACL baseband packets (truncated/non-exact={trunc_cnt})")

    if args.uap:
        uap = int(args.uap, 16)
        print(f"[UAP] Using explicit Master UAP=0x{uap:02X}")
    else:
        uap, hits, total = detect_uap(pkts)
        print(f"[UAP] Auto-detected Master UAP=0x{uap:02X} ({hits}/{total} CRC-16 sample hits)")

    if args.repair_ellisys:
        stats = repair_bttrp_for_ellisys_audio(
            args.bttrp, args.repair_ellisys, uap, clean_media=args.clean_media
        )
        print(f"\n=== Ellisys Audio Repair -> {args.repair_ellisys} ===")
        print(f"  Neutralized encryption frames (op=17 / op=3,17): {stats['stripped_enc']}")
        print(f"  Inserted L2CAP ConnReq (PSM=0x0019): {len(stats['inserted_conn_req'])}")
        for item in stats["inserted_conn_req"]:
            print(f"    + {item}")
        print(f"  Repaired AVDTP frames: {len(stats['repaired_avdtp'])}")
        for item in stats["repaired_avdtp"]:
            print(f"    * {item}")
        print(f"  Fixed 1-byte truncated CRC-16: {stats['fixed_truncated_crc']}")
        print(f"  Neutralized signaling SEQN-bridge corrupt frames: {stats['neutralized_seqn_bridges']}")
        if args.clean_media:
            print(
                f"  Clean-media sanitization: kept={stats['kept_clean_media']} unique AAC/SBC frames, "
                f"dropped={stats['dropped_corrupt_media']} corrupt/dup bursts"
            )
        rep_pkts, rep_trunc = parse_bttrp_packets(args.repair_ellisys)
        rep_sdus, rep_acl, rep_crc = reassemble_l2cap(rep_pkts, uap)
        print(f"  [Verify Repaired] ACL={rep_acl}, CRC-16 PASS={rep_crc}, truncated={rep_trunc}")
        diagnose_signaling(rep_sdus)
        if not args.out_prefix:
            return 0

    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        print("[ERROR] ffmpeg executable not found in PATH.", file=sys.stderr)
        return 1

    out_prefix = args.out_prefix
    if not out_prefix:
        stem, _ = os.path.splitext(args.bttrp)
        out_prefix = f"{stem}_audio"
    out_dir = os.path.dirname(os.path.abspath(out_prefix))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    sdus, exact_acl_cnt, crc_ok_cnt = reassemble_l2cap(pkts, uap)
    pct = 100.0 * crc_ok_cnt / max(1, exact_acl_cnt)
    print(f"[CRC-16] Exact-length ACL={exact_acl_cnt}, CRC-16 PASS={crc_ok_cnt} ({pct:.1f}%), Reassembled L2CAP SDUs={len(sdus)}")

    codec_hint, _ = diagnose_signaling(sdus)
    explicit_cid = int(args.cid, 16) if args.cid else None
    media_cid = select_media_cid(sdus, explicit_cid)
    if media_cid is None:
        print("[ERROR] No L2CAP CID with valid RTP v2 frames found.", file=sys.stderr)
        return 1

    runs, total_cid_sdus, unique_seqs = filter_and_segment_frames(
        sdus, media_cid, include_crc_fail=args.include_crc_fail
    )
    if not runs:
        print(f"[ERROR] No usable RTP frames found on CID=0x{media_cid:04X}.", file=sys.stderr)
        return 1

    sample_frames = [f for r in runs for f in r]
    codec = detect_media_codec(sample_frames, codec_hint)
    ext = "loas" if codec == "AAC" else "sbc"
    main_run = max(runs, key=len)

    print(f"\n=== A2DP Media Extraction (CID=0x{media_cid:04X}, Codec={codec}) ===")
    print(f"  Total Media packets={total_cid_sdus} | Unique clean RTP frames={unique_seqs} | Continuous segments={len(runs)}")
    for idx, r in enumerate(runs, 1):
        span = r[-1].seq - r[0].seq + 1
        rec_pct = 100.0 * len(r) / max(1, span)
        tag = " [MAIN]" if r is main_run else ""
        print(
            f"  Segment {idx}: seq {r[0].seq}..{r[-1].seq} | {len(r)}/{span} frames ({rec_pct:.1f}%) "
            f"| t={r[0].t_sec:.2f}s..{r[-1].t_sec:.2f}s{tag}"
        )

    main_stream = build_codec_stream(main_run, codec)
    main_raw_path = f"{out_prefix}_main.{ext}"
    main_wav_path = f"{out_prefix}_main.wav"
    full_wav_path = f"{out_prefix}_full.wav"

    with open(main_raw_path, "wb") as f:
        f.write(main_stream)
    _, sr, ch, = decode_stream_with_ffmpeg(ffmpeg_bin, main_stream, codec, out_wav=main_wav_path)
    sr, ch, main_dur, main_peak, main_rms = analyze_wav(main_wav_path)

    write_full_timeline_wav(ffmpeg_bin, runs, codec, sr, ch, full_wav_path)
    _, _, full_dur, full_peak, full_rms = analyze_wav(full_wav_path)

    print("\n=== Decoded WAV Output ===")
    print(f"  Raw {codec} ({ext.upper()}): {main_raw_path} ({len(main_stream)} bytes)")
    print(f"  Main WAV: {main_wav_path} | {sr} Hz, {ch} ch, dur={main_dur:.2f}s, peak={main_peak:.3f}, RMS={main_rms:.1f} dBFS")
    print(f"  Full WAV: {full_wav_path} | {sr} Hz, {ch} ch, dur={full_dur:.2f}s, peak={full_peak:.3f}, RMS={full_rms:.1f} dBFS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
