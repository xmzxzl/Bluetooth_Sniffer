#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ANTSDR-E310 Vivado ILA BLE Advertising Capture Analyzer, Plotter & Decoder.

Features:
  1. Loads single Vivado ILA CSV or a folder of 20s auto-captured CSVs
     (sim_data/ila_captures/capture_*.csv).
  2. Auto-detects Vivado Radix row (Hex / Signed / Unsigned / Binary),
     sign-extends 16-bit IQ, and filters `dbg_ch_valid == 1` to extract pure
     2 MSPS baseband IQ for BLE Ch37 (2402 MHz, ch_idx=17).
  3. Performs GFSK frequency-difference demodulation, CFO estimation,
     Access Address (0x8E89BED6) synchronization, BLE Ch37/38/39 de-whitening,
     CRC-24 verification, MAC address (AdvA) extraction, and AD Structure
     decoding (Device Name, Flags, TX Power, Manufacturer ID, Service UUIDs).
  4. Generates a 4-panel figure (Time-domain IQ & Envelope, Frequency-domain
     PSD, GFSK Instantaneous Frequency Discriminator, Decoded BLE Summary)
     and writes a text report `sim_data/ble_decoded_log.txt`.
  5. Includes `--self-test` mode generating a compliant BLE Ch37 ADV_IND packet
     in Vivado ILA CSV format to verify end-to-end decoding & plotting.
"""

import argparse
import csv
import math
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

from bttrp_pcap_exporter import BleAirPacket, write_ellisys_bttrp, write_wireshark_pcap

if os.environ.get("MPLBACKEND") is None and "--no-show" in sys.argv:
    import matplotlib
    matplotlib.use("Agg")
import matplotlib.pyplot as plt

SCRIPT_DIR = Path(__file__).resolve().parent
SIM_DATA_DIR = SCRIPT_DIR / "sim_data"
DEFAULT_CAP_DIR = SIM_DATA_DIR / "ila_captures"

FS_CH = 2.0e6                      # 2 MSPS per PFB channel (2 sps for BLE 1M)
BLE_ADV_AA = 0x8E89BED6            # BLE Advertising Access Address
BLE_CRC_INIT = 0x555555            # BLE Advertising CRC-24 init
BLE_CRC_POLY = 0x00065B            # x^24 + x^10 + x^9 + x^6 + x^4 + x^3 + x + 1

PDU_TYPE_NAMES = {
    0: "ADV_IND",
    1: "ADV_DIRECT_IND",
    2: "ADV_NONCONN_IND",
    3: "SCAN_REQ",
    4: "SCAN_RSP",
    5: "CONNECT_IND",
    6: "ADV_SCAN_IND",
}

COMPANY_IDS = {
    0x004C: "Apple",
    0x0006: "Microsoft",
    0x0075: "Samsung",
    0x00E0: "Google",
    0x027D: "Huawei",
    0x038F: "Xiaomi",
    0x0157: "Anhui Huami",
    0x0059: "Nordic Semi",
    0x000D: "TI",
    0x000F: "Broadcom",
    0x000A: "Qualcomm",
    0x0822: "Shenzhen Goodix",
}


def configure_fonts() -> None:
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["font.monospace"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans Mono"]
    plt.rcParams["axes.unicode_minus"] = False


# =============================================================================
# BLE Core Spec Bit-Level Helpers (Whitening, CRC-24, AD Parser)
# =============================================================================
def bits_to_bytes_lsb(bits: np.ndarray) -> bytes:
    """Pack LSB-first bitstream into bytes."""
    n_bytes = len(bits) // 8
    if n_bytes == 0:
        return b""
    packed = np.zeros(n_bytes, dtype=np.uint8)
    block = np.asarray(bits[: n_bytes * 8])
    for bit in range(8):
        packed |= (block[bit::8].astype(np.uint8) & np.uint8(1)) << np.uint8(bit)
    return packed.tobytes()


def bytes_to_bits_lsb(data: bytes) -> np.ndarray:
    """Unpack bytes into LSB-first bitstream."""
    bits = np.zeros(len(data) * 8, dtype=np.int32)
    for i, byte in enumerate(data):
        for b in range(8):
            bits[i * 8 + b] = (byte >> b) & 1
    return bits


def ble_whitening_seq(n_bits: int, channel_idx: int = 37) -> np.ndarray:
    """
    Generate BLE data whitening bitstream (Core Spec Vol 6, Part B, Sec 3.2).
    LFSR: x^7 + x^4 + 1, initialized with (1, ch[5], ch[4], ch[3], ch[2], ch[1], ch[0]).
    """
    lfsr = [
        1,
        (channel_idx >> 5) & 1,
        (channel_idx >> 4) & 1,
        (channel_idx >> 3) & 1,
        (channel_idx >> 2) & 1,
        (channel_idx >> 1) & 1,
        (channel_idx >> 0) & 1,
    ]
    seq = np.zeros(n_bits, dtype=np.int32)
    for i in range(n_bits):
        out_bit = lfsr[6]
        seq[i] = out_bit
        # Shift right and XOR feedback into position 0 and position 4
        lfsr = [
            out_bit,
            lfsr[0],
            lfsr[1],
            lfsr[2],
            lfsr[3] ^ out_bit,
            lfsr[4],
            lfsr[5],
        ]
    return seq


def ble_dewhiten(bits: np.ndarray, channel_idx: int = 37) -> np.ndarray:
    return np.bitwise_xor(bits.astype(np.int32), ble_whitening_seq(len(bits), channel_idx))


def ble_crc24(pdu_bytes: bytes, crc_init: int = BLE_CRC_INIT) -> bytes:
    """
    Compute 3-byte BLE CRC-24 over unwhitened PDU bytes (LSB-first bit order).
    Returns 3 bytes in over-the-air transmission order.
    """
    state = crc_init & 0xFFFFFF
    for byte in pdu_bytes:
        for b in range(8):
            in_bit = (byte >> b) & 1
            msb = (state >> 23) & 1
            state = (state << 1) & 0xFFFFFF
            if in_bit ^ msb:
                state ^= BLE_CRC_POLY

    # Over-the-air CRC is transmitted MSB of state first (bit 23 -> bit 0)
    crc_bits = np.array([(state >> (23 - i)) & 1 for i in range(24)], dtype=np.int32)
    return bits_to_bytes_lsb(crc_bits)


def parse_ad_structures(adv_data: bytes) -> Dict[str, str]:
    """Decode BLE Advertising Data (AD) Type-Length-Value structures."""
    info = {}
    idx = 0
    names = []
    mfrs = []
    uuids = []

    while idx < len(adv_data):
        length = adv_data[idx]
        if length == 0 or idx + 1 + length > len(adv_data):
            break
        ad_type = adv_data[idx + 1]
        payload = adv_data[idx + 2 : idx + 1 + length]
        idx += 1 + length

        if ad_type == 0x01 and len(payload) >= 1:
            info["flags"] = f"0x{payload[0]:02X}"
        elif ad_type in (0x08, 0x09):
            try:
                names.append(payload.decode("utf-8", errors="replace"))
            except Exception:
                names.append(payload.hex())
        elif ad_type == 0x0A and len(payload) >= 1:
            pwr = payload[0] - 256 if payload[0] >= 128 else payload[0]
            info["tx_power"] = f"{pwr} dBm"
        elif ad_type == 0xFF and len(payload) >= 2:
            cid = payload[0] | (payload[1] << 8)
            cname = COMPANY_IDS.get(cid, f"0x{cid:04X}")
            mfrs.append(f"{cname} ({payload[2:].hex()[:16]})")
        elif ad_type in (0x02, 0x03) and len(payload) >= 2:
            for k in range(0, len(payload) - 1, 2):
                u16 = payload[k] | (payload[k + 1] << 8)
                uuids.append(f"0x{u16:04X}")
        elif ad_type == 0x16 and len(payload) >= 2:
            u16 = payload[0] | (payload[1] << 8)
            uuids.append(f"SvcData:0x{u16:04X}")

    if names:
        info["name"] = " / ".join(names)
    if mfrs:
        info["mfr"] = "; ".join(mfrs)
    if uuids:
        info["uuids"] = ",".join(uuids)
    return info


# =============================================================================
# Vivado ILA CSV Parser
# =============================================================================
def parse_int_by_radix(val_str: str, radix_hint: str, bit_width: int, signed: bool) -> int:
    """Parse a Vivado ILA CSV cell according to its Radix header."""
    s = val_str.strip()
    if not s or "x" in s.lower() or "z" in s.lower():
        return 0
    rh = radix_hint.lower()
    if "hex" in rh:
        v = int(s, 16)
    elif "bin" in rh:
        v = int(s, 2)
    elif "signed" in rh or "dec" in rh or "unsigned" in rh:
        try:
            v = int(s, 10)
        except ValueError:
            v = int(s, 16)
    else:
        # Fallback: detect hex letters
        try:
            v = int(s, 16) if any(c in "abcdefABCDEF" for c in s) else int(s, 10)
        except ValueError:
            v = 0

    if signed and v >= (1 << (bit_width - 1)):
        v -= (1 << bit_width)
    return v


def load_vivado_ila_csv(csv_path: Path) -> Tuple[np.ndarray, np.ndarray, int]:
    """
    Parse a Vivado 2022.2 ILA CSV export and return:
      - iq_2msps: complex128 array of valid Ch37 samples (dbg_ch_valid == 1)
      - env_2msps: float64 array of dbg_ch_env at valid points
      - raw_rows: total number of clock rows in the CSV
    """
    with open(csv_path, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header:
            return np.array([], dtype=np.complex128), np.array([], dtype=np.float64), 0

        # Locate columns by substring
        def find_col(substr: str) -> Optional[int]:
            for idx, name in enumerate(header):
                if substr in name:
                    return idx
            return None

        col_i = find_col("dbg_ch_i")
        col_q = find_col("dbg_ch_q")
        col_env = find_col("dbg_ch_env")
        col_val = find_col("dbg_ch_valid")

        if col_i is None or col_q is None or col_val is None:
            raise ValueError(
                f"CSV {csv_path.name} 缺少 dbg_ch_i / dbg_ch_q / dbg_ch_valid 列! 表头: {header}"
            )

        # Row 2 in Vivado ILA CSV is typically "Radix - ..."
        first_data_row = next(reader, None)
        if first_data_row is None:
            return np.array([], dtype=np.complex128), np.array([], dtype=np.float64), 0

        radices = ["hex"] * len(header)
        rows_to_parse = []
        if any("radix" in cell.lower() for cell in first_data_row):
            radices = first_data_row
        else:
            rows_to_parse.append(first_data_row)

        rows_to_parse.extend(reader)

    raw_rows = len(rows_to_parse)
    iq_list = []
    env_list = []
    for row in rows_to_parse:
        if len(row) <= max(col_i, col_q, col_val):
            continue
        valid_bit = parse_int_by_radix(row[col_val], radices[col_val], 1, signed=False)
        if valid_bit != 1:
            continue
        vi = parse_int_by_radix(row[col_i], radices[col_i], 16, signed=True)
        vq = parse_int_by_radix(row[col_q], radices[col_q], 16, signed=True)
        iq_list.append(complex(vi, vq))
        if col_env is not None and col_env < len(row):
            venv = parse_int_by_radix(row[col_env], radices[col_env], 17, signed=False)
        else:
            venv = abs(vi) + abs(vq)
        env_list.append(float(venv))

    return np.array(iq_list, dtype=np.complex128), np.array(env_list, dtype=np.float64), raw_rows


# =============================================================================
# BLE Demodulator & Packet Extractor
# =============================================================================
def demodulate_and_decode_ble(
    iq_2msps: np.ndarray,
    ble_ch: int = 37,
    source_name: str = "",
) -> Tuple[List[dict], np.ndarray, float]:
    """
    Demodulate a 2 MSPS complex baseband capture and extract all BLE packets
    (or Access Address hits if the capture window is shorter than a full PDU).
    """
    if len(iq_2msps) < 20:
        return [], np.array([]), 0.0

    # Instantaneous frequency via phase difference (Hz)
    prod = iq_2msps[1:] * np.conj(iq_2msps[:-1])
    inst_freq_hz = np.angle(prod) * (FS_CH / (2.0 * np.pi))

    # Estimate CFO using high-energy active samples (top 50% amplitude)
    mag = np.abs(iq_2msps[1:])
    amp_thresh = max(float(np.percentile(mag, 50)), 50.0)
    active_mask = mag >= amp_thresh
    if np.sum(active_mask) > 16:
        # Robust midpoint between positive and negative GFSK peaks
        f_act = inst_freq_hz[active_mask]
        cfo_hz = 0.5 * (float(np.percentile(f_act, 85)) + float(np.percentile(f_act, 15)))
    else:
        cfo_hz = float(np.mean(inst_freq_hz))

    freq_corr = inst_freq_hz - cfo_hz

    aa_bits = bytes_to_bits_lsb(BLE_ADV_AA.to_bytes(4, "little"))
    # Preamble for 0x8E89BED6 (LSB=0) is 0xAA -> 01010101 (LSB-first)
    pre_aa_bits = np.concatenate([np.array([0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int32), aa_bits])

    found_packets: List[dict] = []
    seen_positions = set()

    # Try both 2-sps sampling phases (0 and 1)
    for phase in (0, 1):
        bits = (freq_corr[phase::2] > 0.0).astype(np.int32)
        n_bits = len(bits)
        if n_bits < 32:
            continue

        # Slide correlation window to locate Access Address 0x8E89BED6
        for idx in range(0, n_bits - 32 + 1):
            aa_err = int(np.sum(bits[idx : idx + 32] != aa_bits))
            if aa_err > 1:
                continue

            # Deduplicate nearby detections across phases
            sample_pos = phase + 2 * idx
            if any(abs(sample_pos - p) < 12 for p in seen_positions):
                continue

            # Optional preamble check if 8 bits exist before AA
            pre_err = int(np.sum(bits[idx - 8 : idx] != pre_aa_bits[:8])) if idx >= 8 else -1

            pkt = {
                "source": source_name,
                "phase": phase,
                "bit_idx": idx,
                "sample_pos": sample_pos,
                "aa_hex": f"0x{BLE_ADV_AA:08X}",
                "aa_err": aa_err,
                "pre_err": pre_err,
                "cfo_khz": cfo_hz / 1e3,
                "status": "AA_ONLY",
                "crc_ok": False,
                "pdu_type": "-",
                "mac": "-",
                "length": 0,
                "details": "",
                "raw_pdu_hex": "",
            }

            pdu_start = idx + 32
            rem_bits = n_bits - pdu_start
            if rem_bits >= 16:
                # De-whiten PDU header (2 bytes = 16 bits)
                hdr_bits = ble_dewhiten(bits[pdu_start : pdu_start + 16], ble_ch)
                hdr_bytes = bits_to_bytes_lsb(hdr_bits)
                pdu_type_id = hdr_bytes[0] & 0x0F
                tx_add = (hdr_bytes[0] >> 6) & 1
                pdu_len = hdr_bytes[1] & 0x3F
                pkt["pdu_type"] = PDU_TYPE_NAMES.get(pdu_type_id, f"TYPE_{pdu_type_id}")
                pkt["length"] = pdu_len

                total_pdu_crc_bits = (2 + pdu_len + 3) * 8
                if 6 <= pdu_len <= 37 and rem_bits >= total_pdu_crc_bits:
                    all_dewhitened = ble_dewhiten(
                        bits[pdu_start : pdu_start + total_pdu_crc_bits], ble_ch
                    )
                    all_bytes = bits_to_bytes_lsb(all_dewhitened)
                    pdu_bytes = all_bytes[: 2 + pdu_len]
                    rx_crc = all_bytes[2 + pdu_len : 2 + pdu_len + 3]
                    calc_crc = ble_crc24(pdu_bytes)
                    crc_ok = (rx_crc == calc_crc)

                    adva = pdu_bytes[2:8]
                    mac_str = ":".join(f"{b:02X}" for b in reversed(adva))
                    mac_kind = "Random" if tx_add else "Public"
                    adv_data = pdu_bytes[8:]
                    ad_info = parse_ad_structures(adv_data)

                    detail_parts = []
                    if "name" in ad_info:
                        detail_parts.append(f"Name='{ad_info['name']}'")
                    if "mfr" in ad_info:
                        detail_parts.append(f"Mfr={ad_info['mfr']}")
                    if "uuids" in ad_info:
                        detail_parts.append(f"UUID={ad_info['uuids']}")
                    if "tx_power" in ad_info:
                        detail_parts.append(f"TxPwr={ad_info['tx_power']}")
                    if "flags" in ad_info:
                        detail_parts.append(f"Flags={ad_info['flags']}")

                    pkt["crc_ok"] = crc_ok
                    pkt["status"] = "CRC_PASS" if crc_ok else "CRC_FAIL"
                    pkt["mac"] = f"{mac_str} ({mac_kind})"
                    pkt["details"] = " | ".join(detail_parts) if detail_parts else adv_data.hex()[:24]
                    pkt["raw_pdu_hex"] = pdu_bytes.hex()
                    pkt["pdu_bytes"] = pdu_bytes
                    pkt["crc_bytes"] = rx_crc
                    pkt["ble_channel"] = ble_ch
                    # Estimate packet RSSI (dBm) & noise floor from IQ magnitude
                    s_end = min(len(iq_2msps), sample_pos + 2 * (32 + total_pdu_crc_bits))
                    pkt_rms = float(np.sqrt(np.mean(np.abs(iq_2msps[sample_pos:s_end]) ** 2))) if s_end > sample_pos else 100.0
                    noise_rms = float(np.percentile(np.abs(iq_2msps), 10))
                    pkt["rssi_dbm"] = int(round(20.0 * math.log10(max(pkt_rms, 1.0) / 32768.0) - 20.0))
                    pkt["noise_dbm"] = int(round(20.0 * math.log10(max(noise_rms, 1.0) / 32768.0) - 20.0))
                elif rem_bits < total_pdu_crc_bits:
                    pkt["status"] = f"TRUNCATED ({rem_bits}/{total_pdu_crc_bits}b)"
                    pkt["details"] = "窗口长度不足完整PDU，请开启ILA Capture Control"

            # Prefer CRC_PASS hits; keep AA_ONLY / TRUNCATED for visibility
            seen_positions.add(sample_pos)
            found_packets.append(pkt)

    # Sort best packets first (CRC_PASS first, then lowest aa_err)
    found_packets.sort(key=lambda p: (0 if p["crc_ok"] else 1, p["aa_err"], -p["length"]))
    return found_packets, freq_corr, cfo_hz


# =============================================================================
# Plotting
# =============================================================================
def plot_ble_analysis(
    best_iq: np.ndarray,
    best_env: np.ndarray,
    best_freq_corr: np.ndarray,
    best_cfo_hz: float,
    best_name: str,
    all_packets: List[dict],
    total_files: int,
    show_plot: bool = True,
):
    configure_fonts()
    fig, axes = plt.subplots(2, 2, figsize=(15, 9.5))
    fig.suptitle(
        f"ANTSDR-E310 ILA 实测蓝牙 Ch37 (2402 MHz) 时频分析与广播解调结果 (共分析 {total_files} 个抓包文件)",
        fontsize=13,
        fontweight="bold",
    )

    t_us = np.arange(len(best_iq)) / (FS_CH / 1e6)

    # Panel 1: Time-domain IQ & Envelope
    ax = axes[0, 0]
    ax.plot(t_us, best_iq.real, lw=0.9, label="I 路 (dbg_ch_i)", alpha=0.85)
    ax.plot(t_us, best_iq.imag, lw=0.9, label="Q 路 (dbg_ch_q)", alpha=0.75)
    ax.plot(t_us, best_env, "k--", lw=1.0, alpha=0.65, label="包络 |I|+|Q|")
    ax.set_title(f"图 1: 时域基带波形 ({best_name}, {len(best_iq)} 点 @ 2 MSPS)")
    ax.set_xlabel("时间 (us)")
    ax.set_ylabel("定点幅度 (LSB)")
    ax.grid(True, alpha=0.35)
    ax.legend(fontsize=8, loc="upper right")

    # Panel 2: Frequency-domain PSD (2 MSPS -> -1 ~ +1 MHz)
    ax = axes[0, 1]
    n_fft = max(256, 1 << int(math.ceil(math.log2(max(len(best_iq), 64)))))
    win = np.hanning(len(best_iq))
    spec = np.fft.fftshift(np.fft.fft((best_iq / 32768.0) * win, n=n_fft))
    mag = np.abs(spec) / (np.sum(win) / 2.0 + 1e-12)
    psd_db = 20.0 * np.log10(np.maximum(mag, 1e-8))
    freqs_khz = np.fft.fftshift(np.fft.fftfreq(n_fft, d=1.0 / FS_CH)) / 1e3
    ax.plot(freqs_khz, psd_db, color="#2ca02c", lw=1.2)
    ax.axvline(250.0, color="r", ls="--", lw=0.8, alpha=0.6, label="±250 kHz GFSK 频偏")
    ax.axvline(-250.0, color="r", ls="--", lw=0.8, alpha=0.6)
    ax.set_xlim(-1000.0, 1000.0)
    ax.set_ylim(max(float(np.min(psd_db)) - 5, -110.0), float(np.max(psd_db)) + 6.0)
    ax.set_title(f"图 2: 频域功率谱 (2 MSPS 基带, 估计 CFO = {best_cfo_hz/1e3:+.1f} kHz)")
    ax.set_xlabel("基带频率 (kHz)")
    ax.set_ylabel("归一化幅度 (dB)")
    ax.grid(True, alpha=0.35)
    ax.legend(fontsize=8, loc="upper right")

    # Panel 3: GFSK Frequency Discriminator Waveform
    ax = axes[1, 0]
    if len(best_freq_corr) > 0:
        t_f_us = np.arange(len(best_freq_corr)) / (FS_CH / 1e6)
        disp_n = min(len(best_freq_corr), 260)  # Show first ~130 bits cleanly
        ax.plot(t_f_us[:disp_n], best_freq_corr[:disp_n] / 1e3, "b.-", lw=0.9, ms=2.8)
    ax.axhline(250.0, color="r", ls="--", lw=0.9, alpha=0.7, label="±250 kHz")
    ax.axhline(-250.0, color="r", ls="--", lw=0.9, alpha=0.7)
    ax.axhline(0.0, color="k", ls=":", lw=0.8)
    ax.set_ylim(-550.0, 550.0)
    ax.set_title("图 3: GFSK 瞬时频偏鉴频波形 (已消除 CFO, 2 sps)")
    ax.set_xlabel("时间 (us)")
    ax.set_ylabel("瞬时频偏 (kHz)")
    ax.grid(True, alpha=0.35)
    ax.legend(fontsize=8, loc="upper right")

    # Panel 4: Decoded BLE Advertising Summary
    ax = axes[1, 1]
    ax.axis("off")
    ax.set_title("图 4: 成功解出的 BLE 广播信息摘要", fontweight="bold")

    crc_pass_pkts = [p for p in all_packets if p["crc_ok"]]
    lines = [
        f"扫描文件总数: {total_files}   |   接入地址命中: {len(all_packets)}   |   CRC-24 通过: {len(crc_pass_pkts)}",
        "",
    ]
    display_pkts = (crc_pass_pkts if crc_pass_pkts else all_packets)[:8]
    if not display_pkts:
        lines.append("暂未检测到 BLE 广播接入地址 0x8E89BED6。")
        lines.append("建议排查: 1) 天线接 RX1A; 2) 手机停在蓝牙设置页靠近天线;")
        lines.append("          3) 调低 ILA 触发门限 dbg_ch_env (如 500);")
        lines.append("          4) 开启 ILA Capture Control (仅存 dbg_ch_valid==1)。")
    else:
        for i, p in enumerate(display_pkts, 1):
            lines.append(
                f"[{i}] {p['source']} | {p['status']} | {p['pdu_type']} | CFO={p['cfo_khz']:+.1f}kHz"
            )
            lines.append(f"    MAC: {p['mac']}  |  Len={p['length']}B")
            if p["details"]:
                lines.append(f"    Info: {p['details'][:68]}")

    ax.text(
        0.02,
        0.96,
        "\n".join(lines),
        transform=ax.transAxes,
        va="top",
        ha="left",
        fontsize=9,
        family="monospace",
        bbox=dict(boxstyle="round,pad=0.5", facecolor="#f4f8ff", edgecolor="#4a90e2"),
    )

    plt.tight_layout(rect=[0, 0, 1, 0.95])
    out_png = SIM_DATA_DIR / "ble_ila_analysis.png"
    fig.savefig(out_png, dpi=150)
    print(f"\n[图像] 时域/频域/广播解码分析图已保存至: {out_png}")
    if show_plot and plt.get_backend().lower() != "agg":
        plt.show()
    else:
        plt.close(fig)


# =============================================================================
# Self-Test Generator (Synthesizes Compliant BLE Ch37 Packet in Vivado CSV)
# =============================================================================
def generate_selftest_vivado_csv(out_csv: Path, ble_ch: int = 37) -> Path:
    """Create a realistic Vivado 2022.2 ILA CSV with a full Ch37 ADV_IND packet."""
    # Construct valid ADV_IND PDU:
    # Header: Type=0 (ADV_IND), TxAdd=1 (Random) -> 0x40
    # AdvA (MAC = D4:61:9D:12:34:56 -> LSB-first bytes: 56 34 12 9D 61 D4)
    adva = bytes([0x56, 0x34, 0x12, 0x9D, 0x61, 0xD4])
    ad_flags = bytes([0x02, 0x01, 0x06])
    name_bytes = b"ANTSDR-BLE-TEST"
    ad_name = bytes([1 + len(name_bytes), 0x09]) + name_bytes
    ad_mfr = bytes([0x05, 0xFF, 0x4C, 0x00, 0x10, 0x05])  # Apple Continuity sample
    adv_data = ad_flags + ad_name + ad_mfr
    pdu_body = adva + adv_data
    pdu_hdr = bytes([0x40, len(pdu_body)])
    pdu = pdu_hdr + pdu_body
    crc = ble_crc24(pdu)

    # Whiten PDU + CRC
    pdu_crc_bits = bytes_to_bits_lsb(pdu + crc)
    whitened = ble_dewhiten(pdu_crc_bits, ble_ch)

    preamble = np.array([0, 1, 0, 1, 0, 1, 0, 1], dtype=np.int32)
    aa_bits = bytes_to_bits_lsb(BLE_ADV_AA.to_bytes(4, "little"))
    frame_bits = np.concatenate([preamble, aa_bits, whitened])

    # GFSK modulate at 2 sps (2 MSPS) with +35 kHz CFO + AWGN
    sps = 2
    symbols = 2.0 * frame_bits.astype(np.float64) - 1.0
    nrz = np.repeat(symbols, sps)
    # Mild Gaussian shaping (BT=0.5)
    t_g = np.arange(-4, 5, dtype=np.float64) / sps
    alpha = math.sqrt(math.log(2.0) / 2.0) / 0.5
    g = np.exp(-((np.pi * t_g / alpha) ** 2))
    g /= np.sum(g)
    shaped = np.convolve(nrz, g, mode="same")
    dphi = (np.pi * 0.5 / sps) * shaped
    phase = np.cumsum(dphi)

    n_sig = len(phase)
    cfo_hz = 35.0e3
    bb = np.exp(1j * (phase + 2.0 * np.pi * cfo_hz * np.arange(n_sig) / FS_CH))

    # Prepend 60 noise samples & append 60 noise samples
    rng = np.random.default_rng(42)
    n_pad = 60
    noise = 120.0 * (rng.standard_normal(n_sig + 2 * n_pad) + 1j * rng.standard_normal(n_sig + 2 * n_pad))
    iq = noise.copy()
    iq[n_pad : n_pad + n_sig] += 9000.0 * bb

    iq_i = np.clip(np.round(iq.real), -32768, 32767).astype(np.int32)
    iq_q = np.clip(np.round(iq.imag), -32768, 32767).astype(np.int32)

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(out_csv, "w", encoding="ascii", newline="\n") as f:
        w = csv.writer(f)
        w.writerow([
            "Sample in Buffer",
            "Sample in Window",
            "TRIGGER",
            "i_system_wrapper/system_i/antsdr_pfb_out_pack_0_dbg_ch_i[15:0]",
            "i_system_wrapper/system_i/antsdr_pfb_out_pack_0_dbg_ch_q[15:0]",
            "i_system_wrapper/system_i/antsdr_pfb_out_pack_0_dbg_ch_env[16:0]",
            "i_system_wrapper/system_i/antsdr_pfb_out_pack_0_dbg_ch_valid",
        ])
        w.writerow([
            "Radix - Unsigned",
            "Radix - Unsigned",
            "Radix - Binary",
            "Radix - Hex",
            "Radix - Hex",
            "Radix - Hex",
            "Radix - Binary",
        ])
        for idx in range(len(iq_i)):
            vi = int(iq_i[idx])
            vq = int(iq_q[idx])
            venv = abs(vi) + abs(vq)
            w.writerow([
                idx,
                idx,
                1 if idx == n_pad else 0,
                f"{vi & 0xFFFF:04x}",
                f"{vq & 0xFFFF:04x}",
                f"{venv & 0x1FFFF:05x}",
                1,
            ])
    return out_csv


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Vivado ILA BLE Ch37 CSV captures, plot time/freq spectra, and decode advertising PDUs."
    )
    parser.add_argument("--csv", type=str, default=None, help="Path to a single CSV file or directory of CSV files")
    parser.add_argument("--ble-ch", type=int, default=37, help="BLE advertising channel (37, 38, or 39; default 37)")
    parser.add_argument("--no-show", action="store_true", help="Save plot PNG without opening GUI window")
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-test with synthetic Vivado CSV")
    args = parser.parse_args()

    csv_files: List[Path] = []
    if args.self_test:
        test_csv = SIM_DATA_DIR / "selftest_ila_ble_ch37.csv"
        generate_selftest_vivado_csv(test_csv, ble_ch=args.ble_ch)
        print(f"[自测] 已生成标准 Vivado ILA CSV 测试文件: {test_csv}")
        csv_files = [test_csv]
    elif args.csv:
        p = Path(args.csv)
        if p.is_dir():
            csv_files = sorted(p.glob("*.csv"))
        elif p.is_file():
            csv_files = [p]
        else:
            print(f"[错误] 找不到路径: {p}")
            sys.exit(1)
    else:
        if DEFAULT_CAP_DIR.exists():
            csv_files = sorted(DEFAULT_CAP_DIR.glob("capture_*.csv"))
        if not csv_files and (SIM_DATA_DIR / "ila_ble_ch37.csv").exists():
            csv_files = [SIM_DATA_DIR / "ila_ble_ch37.csv"]

    if not csv_files:
        print(f"[提示] 未在 {DEFAULT_CAP_DIR} 或 {SIM_DATA_DIR / 'ila_ble_ch37.csv'} 找到 ILA CSV 文件。")
        print("       实时 BLE 抓包请使用 bt_live_udp_receiver.py --ble-only。")
        print("       或运行自测验证解码流程: .\\.venv\\Scripts\\python.exe analyze_ble_ila.py --self-test")
        sys.exit(0)

    all_packets: List[dict] = []
    air_packets: List[BleAirPacket] = []
    best_entry = None
    best_score = (-1, -1.0)

    t0_ns = csv_files[0].stat().st_mtime_ns if csv_files else 0
    prev_file_base_ns = -1

    for file_idx, cf in enumerate(csv_files):
        try:
            iq, env, raw_n = load_vivado_ila_csv(cf)
        except Exception as exc:
            print(f"[跳过] 解析 {cf.name} 失败: {exc}")
            continue

        if len(iq) == 0:
            print(f"[跳过] {cf.name} 中未找到 dbg_ch_valid==1 有效样点 (总行数={raw_n})")
            continue

        pkts, freq_corr, cfo_hz = demodulate_and_decode_ble(iq, ble_ch=args.ble_ch, source_name=cf.name)
        all_packets.extend(pkts)

        # Preserve exact intra-capture 500ns/sample spacing (e.g. 150us T_IFS!)
        file_base_ns = max(0, int(cf.stat().st_mtime_ns - t0_ns))
        if file_base_ns <= prev_file_base_ns + 5_000_000:
            file_base_ns = prev_file_base_ns + 5_000_000 if prev_file_base_ns >= 0 else 0
        prev_file_base_ns = file_base_ns

        for p in sorted(pkts, key=lambda x: x["sample_pos"]):
            if "pdu_bytes" in p and "crc_bytes" in p:
                air_packets.append(
                    BleAirPacket(
                        timestamp_ns=file_base_ns + int(p["sample_pos"]) * 500,
                        ble_channel=p["ble_channel"],
                        access_address=BLE_ADV_AA,
                        pdu_bytes=p["pdu_bytes"],
                        crc_bytes=p["crc_bytes"],
                        rssi_dbm=p.get("rssi_dbm", -50),
                        noise_dbm=p.get("noise_dbm", -95),
                        crc_ok=p["crc_ok"],
                        aa_errors=p["aa_err"],
                        phy="1Mbps",
                    )
                )

        n_crc_ok = sum(1 for p in pkts if p["crc_ok"])
        score = (n_crc_ok, len(pkts), float(np.max(env)) if len(env) else 0.0)
        if best_entry is None or score > best_score:
            best_score = score
            best_entry = (iq, env, freq_corr, cfo_hz, cf.name)

    # Print and save decoded report
    log_lines = [
        "================ BLE 广播抓包解码报告 ================",
        f"分析 CSV 数量: {len(csv_files)} | BLE 广播信道: Ch{args.ble_ch}",
        f"命中接入地址 0x8E89BED6 总次数: {len(all_packets)} | CRC-24 校验通过: {sum(1 for p in all_packets if p['crc_ok'])}",
        "------------------------------------------------------",
    ]
    for idx, p in enumerate(all_packets, 1):
        log_lines.append(
            f"#{idx:02d} [{p['source']}] 状态={p['status']} | 类型={p['pdu_type']} | "
            f"MAC={p['mac']} | 长度={p['length']}B | CFO={p['cfo_khz']:+.1f} kHz | AA误码={p['aa_err']}"
        )
        if p["details"]:
            log_lines.append(f"     广播内容: {p['details']}")
        if p["raw_pdu_hex"]:
            log_lines.append(f"     原始 PDU: {p['raw_pdu_hex']}")

    report_text = "\n".join(log_lines)
    print(report_text)

    log_path = SIM_DATA_DIR / "ble_decoded_log.txt"
    log_path.write_text(report_text + "\n", encoding="utf-8")
    print(f"[日志] 解码报告已保存至: {log_path}")

    if air_packets:
        bttrp_path = SIM_DATA_DIR / "ble_capture.bttrp"
        pcap_path = SIM_DATA_DIR / "ble_capture.pcap"
        n_bttrp = write_ellisys_bttrp(air_packets, bttrp_path, include_crc_fail=False)
        n_pcap = write_wireshark_pcap(air_packets, pcap_path, include_crc_fail=True)
        print(f"[Ellisys] 已导出 {n_bttrp} 个 CRC_PASS 空口包 -> {bttrp_path}")
        print(f"          导入方式: Ellisys -> File -> Import -> Bluetooth packets -> 选择上述 .bttrp")
        print(f"[Wireshark] 已导出 {n_pcap} 个空口包 (DLT=256) -> {pcap_path}")

    if best_entry is not None:
        iq_b, env_b, fc_b, cfo_b, name_b = best_entry
        plot_ble_analysis(
            best_iq=iq_b,
            best_env=env_b,
            best_freq_corr=fc_b,
            best_cfo_hz=cfo_b,
            best_name=name_b,
            all_packets=all_packets,
            total_files=len(csv_files),
            show_plot=not args.no_show,
        )


if __name__ == "__main__":
    main()
