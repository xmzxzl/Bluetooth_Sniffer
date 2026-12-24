"""Offline SNF10 regressions. No board or existing capture is required."""
import struct
import tempfile
import unittest
from pathlib import Path

import numpy as np

import bt_bredr_decoder as d


A = (0x1234, 0x56, 0x789ABC)
B = (0x9876, 0x54, 0x321ABC)
SLOT = 625_000


def frame(addr, ts, data=b"", seq=1, phy=None):
    if phy is None:
        phy = 2 if data else 4
    hdr = struct.pack("<IHBBQHHhHII", d.PFBR_MAGIC, 0x5000 | (phy << 8), 12, 0xFF,
                      ts, 12000, 80, 0, len(data), addr[2], seq)
    return hdr + data + bytes(-len(data) % 8)


def air(header, clk, payload=b""):
    bits = np.concatenate((d.bytes_to_bits_lsb(header)[:18], d.bytes_to_bits_lsb(payload)))
    w = d.bt_whiten(bits, clk)
    return d.bits_to_bytes_lsb(np.concatenate((
        [1, 0, 1, 0], d.fec13_encode(w[:18]),
        d.fec23_encode(w[18:]) if payload else [], [0] * 6,
    )).astype(np.int32))


def poll(addr, ts, clk, lt=1):
    return frame(addr, ts, air(d.build_br_hdr3(lt, 1, 1, 1, 0, addr[1]), clk))


def fhs(ts, clk, bad_bch=False, flip_crc=False):
    raw = bytearray(d.build_fhs_rawdata(A[2], A[1], B[1], 1, clk >> 1, master_nap=A[0]))
    if bad_bch:
        raw[3] ^= 0x15
        raw[-2:] = d.bits_to_bytes_lsb(d.bt_crc16(d.bytes_to_bits_lsb(raw[3:21]), B[1]))
    if flip_crc:
        raw[-1] ^= 1
    return frame(B, ts, air(raw[:3], 46, raw[3:]))


def decode(data, **kwargs):
    return d.parse_dualmode_stream(data, {A[2]: A[1], B[2]: B[1]}, **kwargs)[0]


def export(packets, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "test.bttrp"
        count = d.write_ellisys_bredr_bttrp(packets, path, **kwargs)
        return count, path.read_text(encoding="ascii").splitlines() if path.exists() else []


class DecoderTests(unittest.TestCase):
    def test_ellisys_declare_uses_import_byte_order(self):
        self.assertEqual(
            d.ellisys_declare_bdaddr(0xE00A, 0xF6, 0x848C7E),
            "Declare bdaddr='0A:E0:F6:7E:8C:84'",
        )
        self.assertEqual(
            d.ellisys_declare_bdaddr(0x648F, 0xDB, 0xADE9FC),
            "Declare bdaddr='8F:64:DB:FC:E9:AD'",
        )

    def test_fhs_parity_before_learning_even_after_crc_repair(self):
        for flip in (False, True):
            for bad in (False, True):
                with self.subTest(bad=bad, flip=flip):
                    known = {B[2]: B[1]}
                    # The same header has a DM1 alias at seed 17. Pin seed 46
                    # to exercise FHS rejection instead of selecting that alias.
                    pkts, _ = d.parse_dualmode_stream(
                        fhs(0, 1000, bad, flip), known, clk27_by_lap={B[2]: (B[1], 46, 0)}
                    )
                    self.assertEqual(pkts[0]["pkt_type_id"], 2)
                    self.assertEqual(pkts[0]["crc_ok"], not bad)
                    self.assertEqual(A[2] in known, not bad)
                    self.assertEqual(export(pkts, raw_ota=True)[0], int(not bad))

    def test_real_capture_crc_collision(self):
        bits = d.bytes_to_bits_lsb(bytes.fromhex("8775DE7FCE8C5162E2ADAC91CB7568610379E5C3"))
        self.assertTrue(np.array_equal(d.bt_crc16(bits[:144], 0xF6), bits[144:]))
        self.assertFalse(d._valid_fhs_parity(bits[:144]))

    def test_two_fhs_and_later_live_anchor(self):
        data = (fhs(0, 1000) + poll(A, 4*SLOT, 1004)
                + fhs(10*SLOT, 2468) + poll(A, 14*SLOT, 2472)
                + poll(A, 25*SLOT, 11))
        pkts = decode(data, clk27_by_lap={A[2]: (A[1], 11, 25*SLOT), B[2]: (B[1], 500, 0)})
        self.assertFalse(pkts[0]["clk27_exact"])
        self.assertEqual([p["clock_28"] for p in pkts if p["pkt_type"] == "POLL"], [2008, 4944, 22])

    def test_delayed_fhs_anchor_auto_aligns_two_slots(self):
        # Simulate a retransmitted/pre-latched Page FHS whose CLK[27:2] lags the true
        # air clock by -2 slots (and +0.25 slot jitter) before the new connection begins.
        data = fhs(0, 1000) + b"".join(
            poll(A, (2 + 2 * k) * SLOT + SLOT // 4, 1004 + 2 * k) for k in range(8)
        )
        pkts = decode(data)
        polls = [p for p in pkts if p["lap"] == A[2]]
        self.assertEqual(len(polls), 8)
        self.assertTrue(all(p["hec_ok"] and p["clk27_exact"] for p in polls))
        self.assertEqual([p["clock_28"] for p in polls], [(1004 + 2 * k) * 2 for k in range(8)])

    def test_live_history_unsorted_and_wrap(self):
        first, second = 0x7FFFFFF, 0x12345
        history = {A[2]: [(A[1], second, 10*SLOT), (A[1], first, 0)]}
        pkts = decode(poll(A, SLOT, 0) + poll(A, 10*SLOT, second), clock_history=history)
        self.assertTrue(all(p["hec_ok"] and p["clk27_exact"] for p in pkts))
        self.assertEqual([p["clock_28"] for p in pkts], [0, second * 2])

    def test_earlier_disconnected_clock_does_not_inherit_high_bits(self):
        old = b"".join(poll(A, i*SLOT, 4+i) for i in range(12))
        pkts = decode(old + poll(A, 2_000_000_000, 1010),
                      clk27_by_lap={A[2]: (A[1], 1010, 2_000_000_000)})
        self.assertTrue(all(p["hec_ok"] and not p["clk27_exact"] for p in pkts[:-1]))
        self.assertTrue(pkts[-1]["clk27_exact"])

    def test_id_after_truncated_payload(self):
        prev = bytearray(frame(A, 1, b"x"*32))
        struct.pack_into("<H", prev, 22, 160)
        raw = prev + frame(B, 2, seq=2)
        self.assertEqual(d.find_embedded_frame_boundary(raw, 0, len(raw), d.PFBR_MAGIC, 1, 1), 64)
        self.assertTrue(decode(raw)[-1]["is_id_pkt"])
        for magic, vf in [(d.PFBS_MAGIC, 0x5400), (d.PFBR_MAGIC, 0x5500)]:
            struct.pack_into("<IH", raw, 64, magic, vf)
            self.assertIsNone(d.find_embedded_frame_boundary(raw, 0, len(raw), d.PFBR_MAGIC, 1, 1))

    def test_id_and_poll_not_crc(self):
        pkts = decode(frame(B, 0) + poll(A, SLOT, 63) + fhs(2*SLOT, 64))
        self.assertFalse(pkts[0]["hec_ok"] or pkts[0]["crc_ok"])
        self.assertEqual(pkts[1]["pkt_type"], "POLL")
        self.assertFalse(pkts[1]["crc_ok"])
        pkts.append(dict(pkts[-1], pkt_type_id=3, encrypted_payload_valid=True, crc_ok=False))
        self.assertEqual(d.br_check_stats(pkts), dict(id=1, headers=3, hec_pass=3, crc_checked=1, crc_pass=1))

    def test_raw_ota_no_dedup_bootstrap_or_failed_header_ids(self):
        pkts = decode(frame(B, 0) + poll(A, SLOT, 4))
        bad = dict(pkts[1], hec_ok=False)
        count, lines = export(pkts + [pkts[1], bad], pair_addrs=(A, B), raw_ota=True,
                              include_hec_fail=True)
        items = [line for line in lines if line.startswith("Item ")]
        self.assertEqual((count, len(items)), (3, 3))
        self.assertEqual(sum("rawdata=" in line for line in items), 2)

    def test_raw_ota_mac_complete_binds_peripheral_nap(self):
        pkts = decode(poll(A, 0, 4) + poll(A, 8*SLOT, 12),
                      clk27_by_lap={A[2]: (A[1], 4, 0)})
        _, plain = export(pkts, pair_addrs=(A, B), raw_ota=True)
        self.assertIn(d.ellisys_declare_bdaddr(*B), plain)
        self.assertFalse(any(line.startswith("Item ") and "98:76:54:32:1A:BC" in line for line in plain))
        _, lines = export(pkts, pair_addrs=(A, B), raw_ota=True, ota_mac_complete=True)
        self.assertIn(d.ellisys_declare_bdaddr(*A), lines)
        self.assertIn(d.ellisys_declare_bdaddr(*B), lines)
        found = False
        for line in lines:
            raw = line.partition('rawdata="')[2].partition('"')[0]
            if not raw:
                continue
            blob = bytes.fromhex(raw)
            if len(blob) == 23 and ((blob[0] >> 3) & 0xF) == 2:
                info = d.decode_fhs_payload(d.bytes_to_bits_lsb(blob[3:21]))
                found = found or info["bd_addr"] == "98:76:54:32:1A:BC"
        self.assertTrue(found)

    def test_raw_ota_mac_complete_real_fhs_after_periph_sniff(self):
        # Early central connection -> 4s peripheral-as-master sniff stretch -> 15ms gap
        # -> Page ID train -> real Central->Peripheral FHS -> new Central POLL.
        # Must anchor a Role-Switch right before the new Central POLL so Ellisys does
        # not fall back to xx:xx:UAP:LAP on the bare real FHS.
        chunks = [
            poll(A, 0, 4),
            poll(A, 8 * SLOT, 12),
        ]
        for k in range(12):
            t_s = 1_000_000_000 + k * 64_000_000
            chunks.append(poll(B, t_s, (100 + k * 204) & 0x0FFFFFFC))
        t_page = 1_000_000_000 + 11 * 64_000_000 + 15_000_000
        for k in range(8):
            chunks.append(frame(B, t_page + k * 1_250_000, seq=10 + k))
        t_fhs = t_page + 8 * 1_250_000
        t_new = t_fhs + 2 * SLOT
        chunks.append(fhs(t_fhs, 2000))
        chunks.append(poll(A, t_new, 2004))
        pkts = decode(
            b"".join(chunks),
            clk27_by_lap={A[2]: (A[1], 2004, t_new), B[2]: (B[1], 100, 1_000_000_000)},
        )
        _, lines = export(pkts, pair_addrs=(A, B), raw_ota=True, ota_mac_complete=True)
        items = [l for l in lines if l.startswith("Item ")]
        fhs_entries = []
        for ln in items:
            raw = ln.partition('rawdata="')[2].partition('"')[0]
            if not raw:
                continue
            blob = bytes.fromhex(raw)
            if len(blob) == 23 and ((blob[0] >> 3) & 0xF) == 2:
                t_i = int(ln.split("time=")[1].split()[0])
                info = d.decode_fhs_payload(d.bytes_to_bits_lsb(blob[3:21]))
                fhs_entries.append((t_i, blob[0], info["bd_addr"]))
        # No bare NAP-less real FHS (hdr0 == 0x10) should remain; Role-Switch must cover t_new.
        self.assertFalse(any(h0 == 0x10 for _, h0, _ in fhs_entries), fhs_entries)
        periph_fhs_times = [t_i for t_i, _, addr in fhs_entries if addr == "98:76:54:32:1A:BC"]
        self.assertTrue(
            any(t_new - 12_000_000 <= t_p < t_new for t_p in periph_fhs_times),
            f"Expected Role-Switch Peripheral FHS before t_new={t_new}, got {fhs_entries}",
        )

    def test_reverse_pair_order_and_tws(self):
        pkts = decode(poll(A, 0, 7, lt=7) + poll(B, SLOT, 6),
                      clk27_by_lap={A[2]: (A[1], 7, 0), B[2]: (B[1], 6, SLOT)})
        self.assertEqual(pkts[0]["hdr18"] & 7, 7)
        _, lines = export(pkts, pair_addrs=(A, B))
        self.assertEqual(lines, export(pkts, pair_addrs=(B, A))[1])
        self.assertIn(d.ellisys_declare_bdaddr(*B), lines)
        self.assertFalse(any("clock=66 " in line for line in export(pkts[:1], pair_addrs=(A, B))[1]))

    def test_ambiguous_tws_alias_does_not_invent_second_central(self):
        pkts = decode(poll(A, 0, 7, lt=7) + poll(B, SLOT, 6),
                      clk27_by_lap={B[2]: (B[1], 6, SLOT)})
        self.assertTrue(pkts[0]["header_ambiguous"])
        self.assertIn(d.ellisys_declare_bdaddr(*B), export(pkts, pair_addrs=(A, B))[1])

    def test_lt7_does_not_hide_less_frequent_connection(self):
        data = b"".join(poll(B, i*SLOT, i, lt=7) for i in range(12)) + poll(B, 12*SLOT, 12)
        pkts = decode(data, clk27_by_lap={B[2]: (B[1], 0, 0)})
        self.assertIn(d.ellisys_declare_bdaddr(*B), export(pkts, pair_addrs=(A, B))[1])

    def test_two_active_directions(self):
        pkts = decode(poll(A, 0, 4) + poll(B, 8*SLOT, 6),
                      clk27_by_lap={A[2]: (A[1], 4, 0), B[2]: (B[1], 6, 8*SLOT)})
        _, lines = export(pkts, pair_addrs=(A, B))
        self.assertEqual(lines, export(pkts, pair_addrs=(B, A))[1])
        self.assertEqual(sum("rfchannel=37 clock=66 " in line for line in lines), 2)

    def test_pair_role_switch_preserved_with_transient_peripheral_master(self):
        # Dominant central A (20 POLLs) plus brief pre-Role-Switch master burst on B (2 POLLs).
        # Full Hybrid export must keep Role-Switch bootstrap (no dummy 00:00:7D:21:38:CD).
        data = (
            b"".join(poll(A, i * 2 * SLOT, 4 + i * 2) for i in range(20))
            + poll(B, 50 * SLOT, 100)
            + poll(B, 52 * SLOT, 102)
        )
        pkts = decode(data, clk27_by_lap={A[2]: (A[1], 4, 0), B[2]: (B[1], 100, 50 * SLOT)})
        _, lines = export(pkts, pair_addrs=(A, B))
        self.assertEqual(lines, export(pkts, pair_addrs=(B, A))[1])
        self.assertEqual(sum("rfchannel=37 clock=66 " in line for line in lines), 1)
        self.assertFalse(any("CD 38 21" in line for line in lines))
        self.assertIn(d.ellisys_declare_bdaddr(*A), lines)
        self.assertIn(d.ellisys_declare_bdaddr(*B), lines)


if __name__ == "__main__":
    unittest.main()
