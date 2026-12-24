"""Synthetic integrity, export and fragmentation regressions; no capture required."""
import csv
import tempfile
import unittest
from pathlib import Path

import bt_bredr_decoder as d
from bt_l2cap_validator import check_l2cap, write_diagnostics
from test_bt_bredr_decoder import A, B, SLOT, decode, export, fhs, frame, poll


def acl(body, llid=2, seqn=0, direction=0, lt=1, **kwargs):
    data = bytes([(len(body) << 3) | llid]) + body
    p = dict(lap=A[2], uap=A[1], hdr18=lt | (seqn << 9), clock_28=direction << 1,
             clk27_exact=True, clock_segment="A:1", hec_ok=True, crc_ok=True, pkt_type_id=3,
             pkt_type="DM1", payload_bytes=data, crc16_bytes=b"\x00\x00")
    p.update(kwargs)
    return p


class DiagnosticsTests(unittest.TestCase):
    def test_complete_and_fragmented(self):
        start = acl(b"\x04\x00\x40\x00ab")
        rows = check_l2cap([start, start, acl(b"cd", 1, 1)])
        self.assertEqual([r["l2cap"] for r in rows],
                         ["COMPLETE", "POSSIBLE_RETRANSMISSION", "CONTINUATION"])
        self.assertEqual((rows[0]["received_bytes"], rows[2]["start_record"]), (8, 1))
        edr = acl(b"", pkt_type="2-DH1", payload_bytes=b"\x22\x00\x00\x00\x01\x00")
        self.assertEqual(check_l2cap([edr])[0]["l2cap"], "COMPLETE")

    def test_unverified_data_is_never_parsed_or_bridged(self):
        for flags in (dict(crc_ok=False, encrypted_payload_valid=True), dict(crc_ok=False),
                      dict(capture_truncated=True), dict(hec_ok=False), dict(clk27_exact=False)):
            rows = check_l2cap([acl(b"\x04\x00\x40\x00ab"), acl(b"\x20\x52\xc2\xfe", **flags),
                                acl(b"cd", 1, 1)])
            self.assertEqual(rows[1]["cid"], "")
            self.assertEqual(rows[1]["expected_bytes"], "")
            self.assertEqual(rows[0]["l2cap"], "INCOMPLETE")
            self.assertEqual(rows[2]["l2cap"], "MISSING_START")

    def test_direction_address_and_segment_isolation(self):
        for change in (dict(direction=1), dict(lt=2), dict(clock_segment="A:2"), dict(lap=B[2])):
            rows = check_l2cap([acl(b"\x04\x00\x40\x00ab"), acl(b"cd", 1, 1, **change)])
            self.assertEqual([r["l2cap"] for r in rows], ["INCOMPLETE", "MISSING_START"])

    def test_llid_and_length_checks(self):
        rows = check_l2cap([acl(b"x", 3), acl(b"", 1), acl(b"ab"), acl(b"\0"*4),
                            acl(b"\x01\x00\x40\x00ab"), acl(b"", payload_bytes=b"\x22")])
        self.assertEqual([r["l2cap"] for r in rows],
                         ["LMP", "EMPTY", "SHORT_START", "INVALID_CID",
                          "LENGTH_MISMATCH", "ACL_LENGTH_MISMATCH"])

    def test_strict_ignores_address_completion_and_preserves_duplicates(self):
        pkts = decode(poll(A, 0, 4) + frame(B, SLOT) + fhs(2*SLOT, 6) + poll(A, 4*SLOT, 8))
        pkts.append(pkts[-1])
        n, lines = export(pkts, pair_addrs=(A, B), strict_raw=True, ota_mac_complete=True)
        self.assertEqual(n, len(pkts))
        self.assertEqual(n, sum(l.startswith("Item ") for l in lines))
        self.assertEqual(lines, export(pkts, pair_addrs=(A, B), raw_ota=True)[1])

    def test_views_and_csv_mapping(self):
        pkts = decode(poll(A, 0, 4), clk27_by_lap={A[2]: (A[1], 4, 0)})
        p = dict(pkts[0], pkt_type="DM1", pkt_type_id=3, payload_bytes=b"\x0a\xff",
                 crc16_bytes=b"\xab\xcd", hdr18=25)
        pkts.extend([dict(p, hec_ok=False), dict(p, encrypted_payload_valid=True), p])
        with tempfile.TemporaryDirectory() as tmp:
            stats = write_diagnostics(pkts, Path(tmp)/"x", d.write_ellisys_bredr_bttrp)
            self.assertEqual((stats["strict"], stats["verified"]), (3, 1))
            with (Path(tmp)/"x_diagnostics.csv").open(encoding="utf-8-sig") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual([r["strict_item"] for r in rows], ["1", "", "2", "3"])
            self.assertEqual([r["verified_skip"] for r in rows], ["", "HEADER_ERROR", "UNVERIFIED", "CRC_FAIL"])
            self.assertEqual((Path(tmp)/"x_strict_bredr.bttrp").read_text().count("0A FF AB CD"), 2)
            self.assertNotIn("0A FF AB CD", (Path(tmp)/"x_verified_bredr.bttrp").read_text())

    def test_clock_log_and_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"log.txt"
            path.write_text("command: HOP TRACK 789abc 56 10 0\ncommand: HOP TRACK 789abc 56 11 625000\n")
            history = d.read_clock_log(path)
            self.assertEqual(history[A[2]], [(A[1], 16, 0), (A[1], 17, SLOT)])
            path.write_text("command: HOP TRACK broken\n")
            with self.assertRaises(ValueError):
                d.read_clock_log(path)
        data = poll(A, 0, 16) + frame(A, SLOT, b"x"*16)[:-8]
        p, q = decode(data, clock_history=history)
        self.assertEqual((p["clock_source"], q["bin_offset"]), ("LOG", 40))
        self.assertNotEqual(p["clock_segment"], q["clock_segment"])
        self.assertTrue(q["capture_truncated"])


if __name__ == "__main__":
    unittest.main()
