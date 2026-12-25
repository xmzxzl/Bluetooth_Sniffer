"""Offline SNF10 regressions: synthetic PFBR frames only, no files or board."""
import struct
import unittest
from unittest.mock import patch

import numpy as np

from bt_bredr_decoder import (
    bt_crc16, bt_whiten, build_br_hdr3, build_fhs_rawdata, bytes_to_bits_lsb,
    fec13_encode, fec23_encode,
)
from bt_classic_hop_tracker import (
    BT_SLOT_NS, CLK27_MASK, FULL_AFH_MAP, ClassicHopTrackSession, _u27, bt_hop_connection,
)


A, B = 0x123456, 0xABCDEF
UA, UB = 0x41, 0x92
PAIR = (0x112241123456, 0x334492ABCDEF)
T0 = 1_000_000_000
OLD, NEW = (1 << 27) - 20, 0x03564A0
SW = 40  # old clock wraps before the instant (CLK[27:1] == 20)


def frame(lap, slot, *, lt=1, lmp=None, fhs=None, bad_hec=False, clk=None):
    """Use the real header, whitening, HEC, CRC and FEC paths."""
    uap = UA if lap == A else UB
    if clk is None:
        clk = ((OLD if lap == A else NEW) + slot) & CLK27_MASK
    if fhs:
        header, payload = fhs[:3], bytes_to_bits_lsb(fhs[3:])
    else:
        header = build_br_hdr3(lt, 3 if lmp else 1, 1, 1, 0, uap)
        payload = np.array([], dtype=np.int32)
        if lmp:
            bits = bytes_to_bits_lsb(bytes([7 | (len(lmp) << 3)]) + lmp)
            payload = np.concatenate([bits, bt_crc16(bits, uap)])
    header_bits = bytes_to_bits_lsb(header)[:18].copy()
    if bad_hec:
        header_bits[10] ^= 1
    white = bt_whiten(np.concatenate([header_bits, payload]), clk & 63)
    raw = np.concatenate([[1, 0, 1, 0], fec13_encode(white[:18]), fec23_encode(white[18:])])
    return dict(ver_flags=0x5200, lap=lap, ts_ns=T0 + slot * BT_SLOT_NS, seq=slot,
                rf_ch=bt_hop_connection(((uap & 15) << 24) | lap, clk),
                cfo_raw=0, noise_raw=100, rssi_raw=1000,
                pay_bytes=np.packbits(raw, bitorder="little").tobytes())


def request(slot=2, instant=20):
    return frame(A, slot, lmp=bytes([38 | (slot & 1)]) + struct.pack("<I", instant))


def role_fhs(slot=SW):
    return frame(A, slot, fhs=build_fhs_rawdata(
        B, UB, UA, 2, (NEW + slot) >> 1, master_nap=0x3344, hdr_lt_addr=1))


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.s = ClassicHopTrackSession(None, pair_addrs=PAIR, wall_throttle=False)
        self.feed = self.s.feed_pfbr_frame
        self.s._lock_basic("FHS", A, UA, OLD, T0)

    def accept(self):
        self.feed(request())
        self.feed(frame(A, 3, lmp=bytes([6, 19])))
        self.assertTrue(self.s._pending_switch.accepted)

    def test_negative_slot_offset_wraps_on_numpy2(self):
        blk = np.array([0, 0x10, 0x07FFFFFE], dtype=np.uint32)
        got = (blk + _u27(-3)) & np.uint32(0x07FFFFFF)
        expect = np.array([(int(v) - 3) & 0x07FFFFFF for v in blk], dtype=np.uint32)
        self.assertTrue(np.array_equal(got, expect))

    def test_unconfirmed_rejected_and_mismatched(self):
        self.s.peer_clkn_map[B] = (NEW, T0)
        for instant in (19, 1 << 27, OLD):
            self.feed(request(instant=instant))
            self.assertIsNone(self.s._pending_switch)
        self.feed(request())
        self.feed(frame(A, 3, lmp=bytes([7, 19])))  # wrong TID
        self.feed(frame(A, 5, lmp=bytes([6, 19]), lt=2))
        self.feed(frame(A, 7, lmp=bytes([6, 18])))
        self.assertFalse(self.s._pending_switch.accepted)
        self.feed(frame(A, 9, lmp=bytes([8, 19, 0x28])))
        self.assertIsNone(self.s._pending_switch)
        self.feed(request(10))
        self.assertEqual(self.feed(role_fhs()), [])
        self.assertIsNone(self.s._pending_switch)
        self.assertEqual(self.feed(frame(B, SW + 2)), [])
        self.assertNotIn(B, self.s.clock_history)

    def test_wrapped_instant_and_validated_new_channel(self):
        self.s.peer_clkn_map[B] = (NEW, T0)
        self.accept()
        self.feed(request(4))  # duplicate must not revoke acceptance
        self.assertEqual(self.feed(frame(B, SW - 2)), [])
        early = frame(B, SW)
        early["ts_ns"] -= 1
        self.assertEqual(self.feed(early), [])
        self.assertEqual(self.feed(frame(B, SW + 2, lt=7)), [])
        self.assertEqual(self.feed(frame(B, SW + 4, bad_hec=True)), [])
        self.assertEqual(self.feed(dict(frame(B, SW + 6), rf_ch=79)), [])
        self.assertNotIn(B, self.s.clock_history)
        self.assertEqual(self.s.target_lap, A)
        self.s.lock["afh_en"] = True
        self.assertEqual(len(self.feed(frame(B, SW + 8))), 1)
        self.assertEqual(self.s.lock["method"], "RSWITCH")
        self.assertFalse(self.s.lock["afh_en"])
        self.assertEqual(self.s.lock["afh_map"], FULL_AFH_MAP)
        self.assertEqual(self.s.target_lap, B)
        self.assertIsNone(self.s._pending_switch)
        self.assertFalse(self.s.hit_window)
        self.assertEqual(self.s._pc_drift_samples, 0)
        self.feed(frame(B, SW + 10))
        self.assertEqual(self.s.clock_history[B], [(UB, NEW + SW + 8, T0 + (SW + 8) * BT_SLOT_NS)])

    def test_role_fhs_provisional_then_peer_confirmed(self):
        self.feed(request(3))
        self.feed(frame(A, 4, lmp=bytes([7, 19])))
        self.assertEqual(self.feed(role_fhs(SW - 2)), [])
        self.assertIsNone(self.s._pending_switch.fhs)
        self.assertEqual(self.feed(role_fhs()), [])
        self.assertNotIn(B, self.s.peer_clkn_map)
        self.assertNotIn(B, self.s.clock_history)
        self.assertEqual(self.feed(frame(B, SW + 2, lt=1)), [])  # wrong new LT_ADDR
        self.assertEqual(len(self.feed(frame(B, SW + 4, lt=2))), 1)
        self.assertEqual(self.s.lock["clk27_1"], NEW + SW + 4)

    def test_timeout_and_cleanup(self):
        self.accept()
        self.s.peer_clkn_map[B] = (NEW, T0)
        self.assertEqual(self.feed(frame(B, SW + 64)), [])
        self.assertIsNone(self.s._pending_switch)
        self.feed(request(110, 140))
        self.assertIsNotNone(self.s._pending_switch)
        self.s._trigger_rescan()
        self.assertIsNone(self.s._pending_switch)

    def test_role_fhs_timeout_drops_provisional_clock(self):
        self.accept()
        self.feed(role_fhs())
        self.assertIsNotNone(self.s._pending_switch.fhs)
        self.assertEqual(self.feed(frame(B, SW + 36, lt=2)), [])
        self.assertIsNone(self.s._pending_switch)
        self.assertNotIn(B, self.s.clock_history)
        self.assertNotIn(B, self.s.peer_clkn_map)

    def test_offset_is_page_only(self):
        self.feed(frame(A, 1, lmp=b"\x0c\x34\x12"))
        self.assertNotIn(B, self.s.peer_clkn_map)
        self.assertNotIn(B, self.s.clock_history)
        fields = self.s.build_page_watch_cmd(T0 + BT_SLOT_NS).split()
        estimate = (OLD + 1 + (0x1234 << 1)) & 0xFFFF
        self.assertEqual(fields[6:8], ["1", str(estimate >> 11)])
        self.assertEqual(int(fields[-1]), estimate & 2047)
        self.accept()
        self.assertEqual(self.feed(frame(B, SW + 2, clk=(estimate + SW + 1) & 0xFFFF)), [])
        self.assertEqual(self.s.target_lap, A)

    def test_bad_hec_cannot_resume_or_move_timing(self):
        self.feed(frame(A, 2))
        self.s.awaiting_reconnect = True
        self.s.lock["afh_en"] = True
        before = (self.s.last_target_pkt_ts_ns, self.s.last_target_pkt_wall_t,
                  dict(self.s.peer_clkn_map), self.s.track_hits, self.s.track_misses,
                  list(self.s.hit_window), self.s._pc_drift_samples)
        self.assertEqual(self.feed(frame(A, 8000, bad_hec=True)), [])
        self.assertTrue(self.s.awaiting_reconnect)
        self.assertTrue(self.s.lock["afh_en"])
        self.assertEqual(before, (self.s.last_target_pkt_ts_ns, self.s.last_target_pkt_wall_t,
                                  self.s.peer_clkn_map, self.s.track_hits, self.s.track_misses,
                                  list(self.s.hit_window), self.s._pc_drift_samples))

    def test_page_shortcut_requires_hec_seed_channel_and_lt(self):
        self.accept()
        self.s.check_silence_reconnect(self.s.last_target_pkt_wall_t + 3)
        self.assertIsNone(self.s._pending_switch)
        self.assertEqual(self.feed(frame(A, 8000, bad_hec=True)), [])
        self.assertEqual(self.feed(frame(A, 8002, lt=7)), [])
        self.assertEqual(self.feed(dict(frame(A, 8004), rf_ch=79)), [])
        self.assertEqual(self.feed(dict(frame(A, 8006), ts_ns=T0 + 8005 * BT_SLOT_NS,
                                       rf_ch=frame(A, 8005)["rf_ch"])), [])
        self.assertTrue(self.s.awaiting_reconnect)
        self.assertEqual(len(self.feed(frame(A, 8008))), 1)
        self.assertFalse(self.s.awaiting_reconnect)
        self.assertEqual(len(self.s.clock_history[A]), 2)

    def test_resume_history_waits_for_first_confirmed_hit(self):
        self.feed(dict(frame(A, 8000), rf_ch=79))
        self.assertEqual(len(self.s.clock_history[A]), 1)
        self.feed(frame(A, 8002))
        self.feed(frame(A, 8004))
        self.assertEqual(self.s.clock_history[A], [
            (UA, OLD, T0), (UA, (OLD + 8002) & CLK27_MASK, T0 + 8002 * BT_SLOT_NS)])

    def test_page_rescan_preserves_time_and_independent_phases(self):
        self.s.peer_clkn_map[A] = (2046, T0)
        self.s.peer_clkn_map[B] = (0xFFFD, T0 + BT_SLOT_NS)
        self.s.last_target_pkt_ts_ns = T0 + 3 * BT_SLOT_NS
        self.s.last_target_pkt_wall_t = 100.0
        with patch("bt_classic_hop_tracker.time.monotonic", return_value=100.0):
            self.assertEqual(self.s._trigger_rescan(), ["HOP PAGE 1123456 2ABCDEF 1 1 1 31 5 25 1 2047"])
        self.assertEqual(self.s.build_page_watch_cmd(T0).split()[-2:], ["2046", "0"])

    def test_page_fhs_requires_full_sender_and_does_not_mutate_uap(self):
        self.s._trigger_rescan()
        for nap, uap in ((0x3345, UB), (0x3344, UB ^ 1)):
            raw = build_fhs_rawdata(B, uap, UA, 1, NEW >> 1, master_nap=nap)
            self.assertEqual(self.feed(frame(A, 20, fhs=raw)), [])
            self.assertEqual(self.s.uap_by_lap[B], UB)
            self.assertNotIn(B, self.s.clock_history)
        self.assertEqual(self.feed(role_fhs()), [])
        good = build_fhs_rawdata(B, UB, UA, 1, NEW >> 1, master_nap=0x3344)
        self.assertEqual(len(self.feed(frame(A, 44, fhs=good))), 1)
        self.assertEqual(self.s.clock_history[B], [(UB, NEW, T0 + 44 * BT_SLOT_NS)])

    def test_pending_lmp_set_afh_waits_for_instant_and_guards_blind_refine(self):
        # LMP_set_AFH scheduled 200 slots ahead must keep Basic-79 active until instant,
        # never miscount Basic-79 packets as misses, and switch cleanly at instant.
        inst = (OLD + 200) & CLK27_MASK
        afh_map = (1 << 50) - 1  # 50-ch AFH map
        map_bytes = bytes((afh_map >> (8 * i)) & 0xFF for i in range(10))
        lmp_body = bytes([(60 << 1) | 0]) + struct.pack("<I", inst) + bytes([1]) + map_bytes
        cmds = self.feed(frame(A, 2, lmp=lmp_body))
        self.assertEqual(len(cmds), 1)
        self.assertTrue(cmds[0].startswith("HOP AFH 1 ") and cmds[0].endswith(f" {inst:07X}"))
        self.assertFalse(self.s.lock["afh_en"])
        self.assertIsNotNone(self.s._pending_afh)
        # 40 Basic-79 frames before instant must stay 100% hits and emit zero blind AFH overwrites
        for k in range(4, 164, 4):
            self.assertEqual(self.feed(frame(A, k)), [])
        self.assertFalse(self.s.lock["afh_en"])
        # Crossing afh_instant activates the exact AFH map
        self.assertEqual(self.feed(frame(A, 200)), [])
        self.assertTrue(self.s.lock["afh_en"])
        self.assertEqual(self.s.lock["afh_map"], afh_map)
        self.assertIsNone(self.s._pending_afh)

    def test_page_watch_fast_basic79_locks_short_handshake_without_fhs(self):
        # Fresh connection on B with missed FHS: Basic-79 packets in ~250 ms on a single band
        # must lock cleanly in PAGE_WATCH without waiting 1.2 s for dual-band sweep.
        s = ClassicHopTrackSession(
            None, pair_addrs=((0x1122 << 32) | (UA << 24) | A, (0x3344 << 32) | (UB << 24) | B),
            pair_only=True, wall_throttle=False, async_solve=False, verbose=False,
        )
        self.assertEqual(s.state, "PAGE_WATCH")
        locked = []
        for k in range(0, 520, 2):
            fr = frame(B, k)
            # Only feed low-band channels (simulating stuck on Profile 0, where normal_ready never fires)
            if fr["rf_ch"] <= 41:
                locked.extend(s.feed_pfbr_frame(fr))
                if s.state == "TRACKING":
                    break
        self.assertEqual(s.state, "TRACKING")
        self.assertEqual(s.lock["method"], "BASIC79")
        self.assertTrue(any(c.startswith(f"HOP TRACK {B:06X} ") for c in locked))

    def test_role_switch_fhs_fallback_locks_without_switch_req_and_lt7(self):
        # Case 1: In TRACKING on A, LMP_switch_req was missed, then Role-Switch FHS for B
        # (with Apple-style LT_ADDR=7) arrives followed by a confirmed Basic-79 packet on B.
        fhs_b_lt7 = build_fhs_rawdata(B, UB, UA, 7, (NEW + SW) >> 1, master_nap=0x3344, hdr_lt_addr=1)
        self.assertEqual(self.feed(frame(A, SW, fhs=fhs_b_lt7)), [])  # waits for confirmed B packet
        cmds = self.feed(frame(B, SW + 20, lt=7))
        self.assertEqual(len(cmds), 1)
        self.assertTrue(cmds[0].startswith(f"HOP TRACK {B:06X} "))
        self.assertEqual(self.s.lock["method"], "RSWITCH")

        # Case 2: In PAGE_WATCH (prior Page FHS missed), Role-Switch FHS for A arrives
        # followed by a confirmed Basic-79 packet on A -> locks A immediately.
        self.s._trigger_rescan()
        self.assertEqual(self.s.state, "PAGE_WATCH")
        fhs_a = build_fhs_rawdata(A, UA, UB, 2, ((OLD + 100) & CLK27_MASK) >> 1, master_nap=0x1122, hdr_lt_addr=1)
        self.assertEqual(self.feed(frame(B, 100, fhs=fhs_a)), [])
        cmds2 = self.feed(frame(A, 120, lt=2))
        self.assertEqual(len(cmds2), 1)
        self.assertTrue(cmds2[0].startswith(f"HOP TRACK {A:06X} "))


if __name__ == "__main__":
    unittest.main()
