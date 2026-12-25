#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Ellisys `.bttrp` (v1.1) and Wireshark `.pcap` (DLT_BLUETOOTH_LE_LL_WITH_PHDR = 256)
Over-the-Air BLE Packet Exporter for ANTSDR-E310 Bluetooth Sniffer (Stage 1+).

References:
  - Ellisys Bluetooth Trace Raw Packets (.bttrp, ItemFormat:LE version=1.1),
    verified against BabbleSim `ext_2G4_phy_v1/dump_post_process/convert_results_to_ellisysv2.sh`.
    Import into Ellisys Bluetooth Analyzer via:
      File -> Import -> Bluetooth packets -> Select `.bttrp` file.
  - Libpcap LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256) for Wireshark live/offline analysis.
"""

import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional


# Libpcap constants
PCAP_MAGIC_NS = 0xA1B23C4D      # Nanosecond-resolution PCAP
DLT_BLUETOOTH_LE_LL_WITH_PHDR = 256

# DLT 256 flags (little-endian uint16)
LE_PHDR_FLAG_DEWHITENED        = 0x0001
LE_PHDR_FLAG_SIG_POWER_VALID   = 0x0002
LE_PHDR_FLAG_NOISE_POWER_VALID = 0x0004
LE_PHDR_FLAG_DECRYPTED         = 0x0008
LE_PHDR_FLAG_REF_AA_VALID      = 0x0010
LE_PHDR_FLAG_AA_OFFENSES_VALID = 0x0020
LE_PHDR_FLAG_CHANNEL_ALIASED   = 0x0040
LE_PHDR_FLAG_CRC_CHECKED       = 0x0400
LE_PHDR_FLAG_CRC_VALID         = 0x0800
LE_PHDR_FLAG_MIC_CHECKED       = 0x1000
LE_PHDR_FLAG_MIC_VALID         = 0x2000
LE_PHDR_FLAG_PHY_1M            = 0x0000
LE_PHDR_FLAG_PHY_2M            = 0x4000
LE_PHDR_FLAG_PHY_CODED         = 0x8000


def ble_logical_to_rf_channel(ble_ch: int) -> int:
    """
    Convert BLE logical channel index (0..39) to physical RF channel index (0..39)
    where physical frequency is `2402 + 2 * rf_channel` MHz:
      - Ch37 (2402 MHz) -> rfchannel = 0
      - Ch0..Ch10 (2404..2424 MHz) -> rfchannel = 1..11
      - Ch38 (2426 MHz) -> rfchannel = 12
      - Ch11..Ch36 (2428..2478 MHz) -> rfchannel = 13..38
      - Ch39 (2480 MHz) -> rfchannel = 39
    """
    if ble_ch == 37:
        return 0
    if ble_ch == 38:
        return 12
    if ble_ch == 39:
        return 39
    if 0 <= ble_ch <= 10:
        return ble_ch + 1
    if 11 <= ble_ch <= 36:
        return ble_ch + 2
    raise ValueError(f"Invalid BLE logical channel: {ble_ch}")


def freq_mhz_to_ble_logical(freq_mhz: int) -> Optional[int]:
    """Convert even RF frequency (2402..2480 MHz) to BLE logical channel (0..39)."""
    if freq_mhz < 2402 or freq_mhz > 2480 or (freq_mhz % 2) != 0:
        return None
    rf_ch = (freq_mhz - 2402) // 2
    if rf_ch == 0:
        return 37
    if rf_ch == 12:
        return 38
    if rf_ch == 39:
        return 39
    if 1 <= rf_ch <= 11:
        return rf_ch - 1
    return rf_ch - 2


@dataclass
class BleAirPacket:
    """Normalized Over-the-Air BLE packet record for Ellisys & Wireshark export."""
    timestamp_ns: int          # Monotonic timestamp in nanoseconds
    ble_channel: int           # Logical BLE channel 0..39 (e.g., 37, 38, 39)
    access_address: int        # 32-bit Access Address (e.g., 0x8E89BED6)
    pdu_bytes: bytes           # De-whitened PDU (Header 2B + Payload)
    crc_bytes: bytes           # De-whitened 3-byte CRC (over-the-air byte order)
    rssi_dbm: int = -50        # Estimated RSSI in dBm (signed int)
    noise_dbm: int = -95       # Estimated noise floor in dBm (signed int)
    crc_ok: bool = True        # True if CRC-24 verified valid
    aa_errors: int = 0         # Number of bit errors in AA sync
    phy: str = "1Mbps"         # "1Mbps", "2Mbps", or "Coded2"/"Coded8"


def write_ellisys_bttrp(
    packets: Iterable[BleAirPacket],
    out_path: Path,
    include_crc_fail: bool = False,
) -> int:
    """
    Write BLE over-the-air packets to an Ellisys `.bttrp` (ItemFormat:LE version=1.1) file.

    Import in Ellisys Bluetooth Analyzer:
      File -> Import -> Bluetooth packets -> Browse `<out_path>`
    """
    pkt_list: List[BleAirPacket] = [
        p for p in packets
        if (include_crc_fail or p.crc_ok) and len(p.pdu_bytes) >= 2 and len(p.crc_bytes) == 3
    ]
    pkt_list.sort(key=lambda p: p.timestamp_ns)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="ascii", newline="\n") as f:
        f.write("FileFormat:Bluetooth\n")
        f.write("version=1.0\n")
        f.write("\n")
        f.write("ItemFormat:LE version=1.1\n")

        last_ts = -1
        for p in pkt_list:
            ts = int(p.timestamp_ns)
            if ts <= last_ts:
                ts = last_ts + 1000  # Guarantee strictly monotonic timestamps (+1 us)
            last_ts = ts

            rf_ch = ble_logical_to_rf_channel(p.ble_channel)
            raw_bytes = p.pdu_bytes + p.crc_bytes
            raw_hex = " ".join(f"{b:02X}" for b in raw_bytes)

            if p.phy == "2Mbps":
                phy_str = "phy=2Mbps"
            elif p.phy == "Coded2":
                phy_str = "phy=Coded coding=Coded2"
            elif p.phy == "Coded8":
                phy_str = "phy=Coded coding=Coded8"
            else:
                phy_str = "phy=1Mbps"

            rssi_clamped = max(-127, min(20, int(p.rssi_dbm)))
            f.write(
                f'Item time={ts} aa=0x{p.access_address:08X} '
                f'rssi={rssi_clamped} rfchannel={rf_ch} {phy_str} '
                f'rawdata="{raw_hex}"\n'
            )

    return len(pkt_list)


def write_wireshark_pcap(
    packets: Iterable[BleAirPacket],
    out_path: Path,
    include_crc_fail: bool = True,
    start_epoch_ns: Optional[int] = None,
) -> int:
    """
    Write BLE over-the-air packets to a nanosecond-resolution libpcap file
    with LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (DLT = 256) for Wireshark
    using absolute Unix wall-clock timestamps.
    """
    pkt_list: List[BleAirPacket] = [
        p for p in packets
        if (include_crc_fail or p.crc_ok) and len(p.pdu_bytes) >= 2 and len(p.crc_bytes) == 3
    ]
    pkt_list.sort(key=lambda p: p.timestamp_ns)
    t0_ns = pkt_list[0].timestamp_ns if pkt_list else 0
    dur_ns = max(0, int(pkt_list[-1].timestamp_ns - t0_ns)) if pkt_list else 0
    base_epoch_ns = (
        int(start_epoch_ns)
        if start_epoch_ns is not None
        else max(0, time.time_ns() - dur_ns)
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        # Global PCAP header (24 bytes, nanosecond magic)
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC_NS, 2, 4, 0, 0, 65535, DLT_BLUETOOTH_LE_LL_WITH_PHDR))

        for p in pkt_list:
            abs_ns = base_epoch_ns + max(0, int(p.timestamp_ns - t0_ns))
            ts_sec = (abs_ns // 1_000_000_000) & 0xFFFFFFFF
            ts_nsec = int(abs_ns % 1_000_000_000)

            rf_ch = ble_logical_to_rf_channel(p.ble_channel)
            sig_pwr = max(-128, min(127, int(p.rssi_dbm)))
            noise_pwr = max(-128, min(127, int(p.noise_dbm)))
            aa_off = max(0, min(255, int(p.aa_errors)))

            flags = (
                LE_PHDR_FLAG_DEWHITENED
                | LE_PHDR_FLAG_SIG_POWER_VALID
                | LE_PHDR_FLAG_NOISE_POWER_VALID
                | LE_PHDR_FLAG_REF_AA_VALID
                | LE_PHDR_FLAG_AA_OFFENSES_VALID
                | LE_PHDR_FLAG_CRC_CHECKED
            )
            if p.crc_ok:
                flags |= LE_PHDR_FLAG_CRC_VALID
            if p.phy == "2Mbps":
                flags |= LE_PHDR_FLAG_PHY_2M
            elif p.phy.startswith("Coded"):
                flags |= LE_PHDR_FLAG_PHY_CODED

            # 10-byte DLT 256 pseudo-header
            phdr = struct.pack("<BbbBIH", rf_ch, sig_pwr, noise_pwr, aa_off, p.access_address, flags)
            # BLE LL over-the-air frame: AA (4B LE) + PDU + CRC (3B)
            ota = struct.pack("<I", p.access_address) + p.pdu_bytes + p.crc_bytes
            frame = phdr + ota

            # Per-packet PCAP record header (16 bytes)
            f.write(struct.pack("<IIII", ts_sec, ts_nsec, len(frame), len(frame)))
            f.write(frame)

    return len(pkt_list)
