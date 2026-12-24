"""Offline BR/EDR integrity diagnostics. Never interpret unverified bytes as L2CAP."""
import csv
from collections import Counter
from pathlib import Path


_ACL = {"DM1", "DH1", "DM3", "DH3", "DM5", "DH5",
        "2-DH1", "3-DH1", "2-DH3", "3-DH3", "2-DH5", "3-DH5"}


def payload_status(p):
    if p.get("is_id_pkt"):
        return "ID"
    if p.get("capture_truncated"):
        return "TRUNCATED"
    if not p["hec_ok"]:
        return "HEADER_ERROR"
    if p.get("header_ambiguous"):
        return "AMBIGUOUS_HEADER"
    if p["pkt_type_id"] in (0, 1):
        return "NO_PAYLOAD"
    if p.get("encrypted_payload_valid"):
        # The decoder can also set this flag for damaged cleartext.
        return "UNVERIFIED"
    if len(p["crc16_bytes"]) != 2:
        return "NO_CRC"
    return "CRC_OK" if p["crc_ok"] else "CRC_FAIL"


def check_l2cap(packets):
    """Return one annotation per time-ordered packet; only count complete, checked PDUs.

    Track lengths, not application data. A clock segment boundary is a conservative
    stop, not proof of a disconnect. An interrupted PDU is not a protocol error.
    """
    rows = []
    pending = {}
    previous = {}
    segments = {}

    def interrupt(key):
        start = pending.pop(key, None)
        if start is not None:
            start["l2cap"] = "INCOMPLETE"
        previous.pop(key, None)

    for i, p in enumerate(packets, 1):
        status = payload_status(p)
        row = dict(record=i, status=status, l2cap="", start_record="", llid="",
                   cid="", expected_bytes="", received_bytes="")
        rows.append(row)
        lap = p["lap"]
        segment = p.get("clock_segment")
        if segments.get(lap) != segment or status in ("HEADER_ERROR", "AMBIGUOUS_HEADER"):
            for key in list(pending.keys() | previous.keys()):
                if key[0] == lap:
                    interrupt(key)
        segments[lap] = segment
        if status in ("ID", "NO_PAYLOAD", "HEADER_ERROR", "AMBIGUOUS_HEADER"):
            continue
        if p["pkt_type"] not in _ACL:
            continue
        # CLK[1] distinguishes the two TDD directions; CLK[0] is a half-slot.
        key = (lap, p["uap"], p["hdr18"] & 7, (p["clock_28"] >> 1) & 1)
        if status != "CRC_OK" or not p.get("clk27_exact"):
            row["l2cap"] = "NOT_CHECKED" if status != "CRC_OK" else "NO_CLOCK_CONTEXT"
            for k in (key, key[:-1] + (1 - key[-1],)):
                interrupt(k)
            continue
        data = p["payload_bytes"]
        size = 1 if p["pkt_type"] in ("DM1", "DH1") else 2
        hdr = int.from_bytes(data[:size], "little")
        length = (hdr >> 3) & (0x1F if size == 1 else 0x3FF)
        if len(data) != size + length:
            interrupt(key)
            row["l2cap"] = "ACL_LENGTH_MISMATCH"
            continue
        llid = row["llid"] = hdr & 3
        if llid == 3:
            row["l2cap"] = "LMP"
            previous.pop(key, None)
            continue
        if llid == 0:
            interrupt(key)
            row["l2cap"] = "RESERVED_LLID"
            continue
        if llid == 1 and not length:
            row["l2cap"] = "EMPTY"
            continue
        signature = ((p["hdr18"] >> 9) & 1, data)
        if previous.get(key) == signature:
            row["l2cap"] = "POSSIBLE_RETRANSMISSION"
            continue
        if llid == 2:
            interrupt(key)
            if length < 4:
                row["l2cap"] = "SHORT_START"
                continue
            cid = int.from_bytes(data[size+2:size+4], "little")
            row.update(start_record=i, cid=f"0x{cid:04X}",
                       expected_bytes=4 + int.from_bytes(data[size:size+2], "little"),
                       received_bytes=length)
            if cid == 0:
                row["l2cap"] = "INVALID_CID"
                continue
            pending[key] = row
        elif key not in pending:
            row["l2cap"] = "MISSING_START"
            continue
        else:
            start = pending[key]
            start["received_bytes"] += length
            row.update(start_record=start["record"], cid=start["cid"], l2cap="CONTINUATION")
        previous[key] = signature
        start = pending[key]
        if start["received_bytes"] >= start["expected_bytes"]:
            start["l2cap"] = ("COMPLETE" if start["received_bytes"] == start["expected_bytes"]
                              else "LENGTH_MISMATCH")
            del pending[key]
    for start in pending.values():
        start["l2cap"] = "INCOMPLETE"
    return rows


def write_diagnostics(packets, prefix: Path, export, **export_kwargs):
    """Export two non-synthetic views and a packet index, including all rejected records."""
    packets = sorted(packets, key=lambda p: p["ts_ns"])
    rows = check_l2cap(packets)
    strict, verified = [], []
    for p, row in zip(packets, rows):
        reason = ""
        if not (p.get("is_id_pkt") or p["hec_ok"]):
            reason = "HEADER_ERROR"
        elif p["pkt_type_id"] == 2 and not p["crc_ok"]:
            reason = "INVALID_FHS"
        if not reason:
            strict.append(p)
            if row["status"] in ("ID", "NO_PAYLOAD", "CRC_OK"):
                verified.append(p)
        row.update(bin_offset=p.get("bin_offset", ""), seq=p["seq"], ts_ns=p["ts_ns"],
                   relative_ns=p["ts_ns"]-packets[0]["ts_ns"], rf_ch=p["rf_ch"],
                   rssi_dbm=p["rssi_dbm"], cfo_khz=round(p["cfo_khz"], 3),
                   pkt_type=p["pkt_type"], hec_ok=int(p["hec_ok"]), crc_ok=int(p["crc_ok"]),
                   clock_segment=p.get("clock_segment", ""), clock_source=p.get("clock_source", ""),
                   clk27_exact=int(p["clk27_exact"]), strict_item="" if reason else len(strict),
                   strict_skip=reason, verified_item="", verified_skip=reason or row["status"])
        if verified and verified[-1] is p:
            row.update(verified_item=len(verified), verified_skip="")

    for name, selected in (("strict", strict), ("verified", verified)):
        path = prefix.with_name(f"{prefix.name}_{name}_bredr.bttrp")
        count = export(selected, path, strict_raw=True, **export_kwargs)
        if count != len(selected):
            raise ValueError(f"{name} export changed the packet count: {count} != {len(selected)}")
    csv_path = prefix.with_name(f"{prefix.name}_diagnostics.csv")
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        if rows:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
    return dict(strict=len(strict), verified=len(verified),
                status=dict(Counter(r["status"] for r in rows)),
                l2cap=dict(Counter(r["l2cap"] for r in rows if r["l2cap"])))
