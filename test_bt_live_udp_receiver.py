"""Synthetic BTUD regressions: no board, real sockets, or persistent captures."""

import argparse
import io
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import bt_live_udp_receiver as rx


A, B = 0x112233, 0x445566
PAIR = ["02:00:01:11:22:33", "02:00:02:44:55:66"]


def frame(lap, seq, payload=b"", ble=False):
    magic = rx.PFBS_MAGIC if ble else rx.PFBR_MAGIC
    flags = 0x1102 if ble else (0x5202 if payload else 0x5402)
    header = struct.pack(
        "<IHBBQHHhHII", magic, flags, 8, 8 if ble else 255,
        1_000_000_000 + seq * 625000, 12000, 80, -17, len(payload), lap, seq,
    )
    return header + payload + b"\xa7" * (-len(payload) % 8)


def datagram(seq, data):
    return struct.pack("<IIHH", rx.BTUD_MAGIC, seq, len(data), 0) + data


class ReorderTests(unittest.TestCase):
    def setUp(self):
        self.out = []
        self.queue = rx.BtudReorderBuffer(lambda p, gap: self.out.append((p, gap)), capacity=4, timeout=0.1)

    def test_startup_reorder_wrap_and_duplicates(self):
        for n in (0, 0xFFFFFFFE, 0xFFFFFFFF, 0, 1, 0xFFFFFFFF, 3, 3, 2):
            self.queue.feed(n, n, 1.0)
        self.queue.flush()
        self.assertEqual(self.out, [(n, 0) for n in (0xFFFFFFFE, 0xFFFFFFFF, 0, 1, 2, 3)])
        self.assertEqual(self.queue.lost, 0)
        self.assertEqual(self.queue.duplicate_or_late, 3)

    def test_timeout_wrap_loss_late_arrival_and_exit(self):
        self.queue.feed(0xFFFFFFFD, b"a", 0)
        self.queue.flush(0.2)
        self.queue.feed(1, b"b", 0.3)
        self.queue.flush(0.35)
        self.assertEqual(self.queue.lost, 0)
        self.queue.flush(0.41)
        self.assertEqual(self.queue.lost, 3)
        self.queue.feed(0, b"late", 0.42)
        self.queue.feed(7, b"d", 0.43)
        self.queue.feed(3, b"c", 0.44)
        self.queue.flush()
        self.assertEqual(self.out, [(b"a", 0), (b"b", 3), (b"c", 1), (b"d", 3)])
        self.assertEqual(self.queue.lost, 7)
        self.assertEqual(self.queue.duplicate_or_late, 1)

    def test_capacity_without_timer_progress(self):
        for n in (100, 102, 103, 105, 106, 107, 108, 109):
            self.queue.feed(n, n, 0)
            self.assertLess(len(self.queue.pending), 4)
        self.assertEqual(self.queue.lost, 2)
        self.assertEqual(self.queue.delivered, 8)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name) / "capture"

    def test_live_id_has_no_header_or_crc_result(self):
        pipe = rx.WindowsNamedPipePcap()
        pipe.connected = True
        pipe._write_raw = Mock()
        output = io.StringIO()
        d = rx.bt_bredr_decoder
        stats = dict(id=1, headers=0, hec_pass=0, crc_checked=0, crc_pass=0)
        with patch.object(d, "br_check_stats", return_value=stats, create=True), redirect_stdout(output):
            rx.LiveStreamFramer({}, pipe=pipe).feed(frame(A, 1), verbose=True)
        self.assertIn("RFCh08 ID", output.getvalue())
        self.assertNotIn("_PASS", output.getvalue())
        record = pipe._write_raw.call_args.args[0]
        self.assertEqual(len(record), 16 + 22)
        flags = struct.unpack_from("<H", record, 16 + 20)[0]
        checks = (d.BREDR_FLAG_HEC_CHECKED | d.BREDR_FLAG_HEC_VALID | d.BREDR_FLAG_BR_HEADER_VALID
                  | d.BREDR_FLAG_CRC_CHECKED | d.BREDR_FLAG_CRC_VALID)
        self.assertEqual(flags & checks, 0)

    def test_gap_disconnects_partial_frame_in_live_and_automatic_decode(self):
        first, last = frame(A, 1), frame(B, 3)
        broken = frame(A, 2, b"q" * 41)
        before, after = first + broken[:39], broken[-11:] + last
        for laps in (None, {A, B}):
            with self.subTest(laps=laps):
                writer = rx.RotatingBinWriter(self.base, split_bytes_override=32)
                framer = rx.LiveStreamFramer({}, pair_laps=laps, bin_writer=writer)
                framer.feed(before)
                framer.feed(after[:15], gap=1)
                framer.feed(after[15:])
                writer.close()
                self.assertEqual(framer.br_count, 2)
                self.assertEqual(writer.read_for_decode(), first + last)
                parts = [path.read_bytes() for path in writer.part_paths]
                self.assertEqual(b"".join(parts), first + last if laps else before + after)
                if laps:
                    self.assertEqual(parts, [first, last])

    def capture(self, packets, firmware="SNF10", **options):
        options.setdefault("no_timestamp", True)
        args = argparse.Namespace(
            board_ip="127.0.0.1", board_port=5000, local_port=0, duration=0,
            out_prefix=str(self.base), lap=None, lap_uap=[], max_err=4,
            ble_en=None, br_en=None, edr_phase=None, thresh=None, wireshark_pipe=False,
            verbose=False, send_stop=False, **options,
        )
        sock = Mock()
        peer = (args.board_ip, args.board_port)
        sock.getsockname.return_value = peer
        ack = (f"ACK {firmware} SPEED=1000".encode(), peer)
        sock.recvfrom.side_effect = [ack, ack, *((p, peer) for p in packets), KeyboardInterrupt()]
        log = io.StringIO()
        with patch.object(rx.socket, "socket", return_value=sock), redirect_stdout(log):
            rc = rx.run_receiver(args)
        self.assertEqual(rc, 0, log.getvalue())
        cmds = [call.args[0].decode() for call in sock.sendto.call_args_list]
        return cmds, log.getvalue()

    def test_gap_on_exit_does_not_write_spliced_target(self):
        first, last = frame(B, 1), frame(B, 3)
        broken = frame(A, 2, b"x" * 12)
        packets = [datagram(0xFFFFFFFF, first + broken[:36]), datagram(1, b"x" * 12 + last)]
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            _, log = self.capture(packets, pair=PAIR)
        self.assertIn("UDP pkts=2, lost=1", log)
        self.assertEqual(self.base.with_suffix(".bin").read_bytes(), first + last)

    def test_pair_scope_and_legacy_cleanup(self):
        a = frame(A | 0xAA000000, 1, b"x" * 11)
        b = frame(B, 4)
        mixed = a + frame(0x123456, 2, b"x" * 9) + frame(A, 3, b"bledata", ble=True) + b + a[:35]
        chunks = [mixed[:15], mixed[15:45], mixed[45:80], mixed[80:]]
        packets = [datagram(n, chunks[n]) for n in (0, 2, 2, 1, 3)]
        for scope in (None, "pair", "all"):
            with self.subTest(scope=scope), patch.object(rx, "parse_dualmode_stream", return_value=([], b"")) as decode:
                cmds, log = self.capture(packets, pair=PAIR, bin_scope=scope)
                expected = mixed if scope == "all" else a + b
                self.assertEqual(self.base.with_suffix(".bin").read_bytes(), expected)
                self.assertEqual(decode.call_args.args[0], expected)
                self.assertEqual(decode.call_args.kwargs["filter_laps"], None if scope == "all" else {A, B})
                self.assertIn("UDP pkts=4, lost=0, dup/late=1", log)
                self.assertEqual(cmds.count("PAIR 0"), 2)
                mode = next(i for i, c in enumerate(cmds) if c.startswith("MODE "))
                self.assertLess(cmds.index("PAIR 0"), mode)
                self.assertLess(mode, cmds.index(f"PAIR {int(scope != 'all')} 112233 445566"))
                self.assertEqual(cmds[-2:], ["HOP STOP", "PAIR 0"])

    def test_nonpair_startup_and_pre_pair_firmware(self):
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            for fw in ("SNF9", "SNF10", "SNF8"):
                cmds, _ = self.capture([datagram(12, frame(A, 1))], firmware=fw, ble_only=True)
                if fw == "SNF8":
                    self.assertNotIn("PAIR 0", cmds)
                else:
                    self.assertEqual(cmds.count("PAIR 0"), 1)
                    self.assertLess(cmds.index("PAIR 0"), cmds.index("MODE 1 0 0 4 0"))

    def test_export_direction_history_and_raw_flags(self):
        history = {A: [(1, 42, 100), (1, 77, 200)]}
        session = Mock(target_lap=None, lock=None, peer_clkn_map={}, clock_history=history)
        session.build_page_watch_cmd.return_value = None
        session.feed_pfbr_frame.return_value = []
        session.poll_pending_cmds.return_value = []
        session.check_silence_reconnect.return_value = []
        pkts = [
            dict(lap=A, ts_ns=i * 625000, rf_ch=1, rate_code=0, hec_ok=True,
                 crc_ok=True, pkt_type_id=3, payload_bytes=bytes([3, op << 1]) + bytes(16))
            for i, op in enumerate((11, 12, 17), 1)
        ]
        stats = dict(id=0, headers=3, hec_pass=3, crc_checked=3, crc_pass=3)
        for opts in (dict(pair=PAIR), dict(master_addr=PAIR[:1], slave_addr=PAIR[1])):
            with (
                patch.object(rx, "ClassicHopTrackSession", return_value=session),
                patch.object(rx, "parse_dualmode_stream", return_value=(pkts, b"")) as decode,
                patch.object(rx.bt_bredr_decoder, "br_check_stats", return_value=stats, create=True),
                patch.object(rx, "write_wireshark_bredr_pcap", return_value=3),
                patch.object(rx, "write_ellisys_bredr_bttrp", return_value=3) as export,
            ):
                self.capture([datagram(1, frame(A, 1))], **opts)
                self.assertEqual(decode.call_args.kwargs["clock_history"], history)
                hybrid, raw, conn = export.call_args_list
                for call in (hybrid, conn):
                    if "pair" in opts:
                        self.assertEqual(call.kwargs["pair_addrs"], ((0x200, 1, A), (0x200, 2, B)))
                    else:
                        self.assertNotIn("pair_addrs", call.kwargs)
                        self.assertEqual(call.kwargs["slave_addr"], (0x200, 2, B))
                self.assertTrue(raw.kwargs["raw_ota"])
                self.assertFalse(raw.kwargs["ota_mac_complete"])
                self.assertFalse(raw.kwargs["bootstrap_piconet"])
                self.assertFalse(raw.kwargs["infer_missing_lmp_enc_reqs"])
                if "pair" in opts:
                    self.assertEqual(raw.kwargs["pair_addrs"], ((0x200, 1, A), (0x200, 2, B)))
                else:
                    self.assertNotIn("pair_addrs", raw.kwargs)
                    self.assertEqual(raw.kwargs["slave_addr"], (0x200, 2, B))

    def test_log_level_key_vs_detail(self):
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")) as decode:
            _, key_log = self.capture([datagram(1, frame(A, 1))], pair=PAIR)
            self.assertFalse(decode.call_args.kwargs["verbose"])
            self.assertIn("Detected PL SNF10", key_log)
            self.assertIn("Saved raw stream", key_log)
            self.assertNotIn("Board (127.0.0.1:5000): ACK SNF10", key_log)
            self.assertNotIn("hot-switch guard", key_log)

            _, detail_log = self.capture([datagram(1, frame(A, 1))], pair=PAIR, log_level="detail")
            self.assertTrue(decode.call_args.kwargs["verbose"])
            self.assertIn("Board (127.0.0.1:5000): ACK SNF10", detail_log)
            self.assertIn("hot-switch guard", detail_log)

    def test_live_handshake_detects_dm1_during_page_watch_with_stale_lock(self):
        # Even if hop_session is in PAGE_WATCH holding a stale lock shifted by -4 slots,
        # _check_live_lmp_handshake must fall back to full 64-seed DM1 scan and catch LMP_au_rand.
        d = rx.bt_bredr_decoder
        uap = 0x56
        lap = A
        true_clk = 20
        lmp = bytes([(11 << 1) | 0]) + bytes(range(16))  # LMP_au_rand
        pay_hdr = bytes([0x03 | (1 << 2) | (len(lmp) << 3)]) + lmp
        crc = d.bits_to_bytes_lsb(d.bt_crc16(d.bytes_to_bits_lsb(pay_hdr), uap))
        hdr3 = d.build_br_hdr3(1, 3, 1, 1, 0, uap)
        bits = d.bytes_to_bits_lsb(hdr3)[:18]
        pbits = d.bytes_to_bits_lsb(pay_hdr + crc)
        import numpy as np
        w = d.bt_whiten(np.concatenate((bits, pbits)), true_clk)
        air_bytes = d.bits_to_bytes_lsb(np.concatenate((
            [1, 0, 1, 0], d.fec13_encode(w[:18]), d.fec23_encode(w[18:]), [0] * 6,
        )).astype(np.int32))
        stale_sess = Mock(
            target_lap=lap, known_uap=uap, state="PAGE_WATCH",
            lock={"uap": uap, "clk27_1": true_clk - 4, "ts_anchor_ns": 1_000_000_000},
        )
        stale_sess.effective_ts_anchor_ns.return_value = 1_000_000_000
        framer = rx.LiveStreamFramer({lap: uap}, hop_session=stale_sess, show_detail=False)
        fr = dict(
            ver_flags=0x5200, phy=2, rf_ch=20, ts_ns=1_000_000_000,
            rssi_raw=12000, noise_raw=80, cfo_raw=0, lap=lap, seq=1, pay_bytes=air_bytes,
        )
        out = io.StringIO()
        with redirect_stdout(out):
            framer._check_live_lmp_handshake(fr)
        self.assertIn("LMP_au_rand CAUGHT!", out.getvalue())

    def test_output_prefix_appends_timestamp_by_default(self):
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            with patch("bt_bredr_decoder.time.strftime", return_value="20261224_164853"):
                _, log = self.capture([datagram(1, frame(A, 1))], pair=PAIR, no_timestamp=False)
        expected = self.base.parent / f"{self.base.name}_20261224_164853.bin"
        self.assertTrue(expected.exists(), log)
        self.assertIn(expected.name, log)
        # Idempotent if prefix already ends with _YYYYMMDD_HHMMSS
        self.assertEqual(
            rx.append_timestamp_suffix(self.base.parent / "br_test_20261224_164853"),
            self.base.parent / "br_test_20261224_164853",
        )


if __name__ == "__main__":
    unittest.main()
