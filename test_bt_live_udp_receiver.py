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
        options.setdefault("out_prefix", str(self.base))
        options.setdefault("duration", 0)
        options.setdefault("thresh", None)
        args = argparse.Namespace(
            board_ip="127.0.0.1", board_port=5000, local_port=0,
            lap=None, lap_uap=[], max_err=4,
            ble_en=None, br_en=None, edr_phase=None, wireshark_pipe=False,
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
                self.assertLess(mode, cmds.index(f"PAIR {int(scope != 'all')} 112233 445566 01 02"))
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
            lock={"lap": lap, "uap": uap, "clk27_1": true_clk - 4, "ts_anchor_ns": 1_000_000_000},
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

        # Also verify a cross-peer lock (lock["lap"] == B with different UAP) never clobbers A's UAP.
        cross_sess = Mock(
            target_lap=lap, known_uap=uap, state="TRACKING",
            lock={"lap": B, "uap": uap ^ 0xAA, "clk27_1": true_clk, "ts_anchor_ns": 1_000_000_000},
        )
        cross_sess.effective_ts_anchor_ns.return_value = 1_000_000_000
        framer2 = rx.LiveStreamFramer({lap: uap, B: uap ^ 0xAA}, hop_session=cross_sess, show_detail=False)
        out2 = io.StringIO()
        with redirect_stdout(out2):
            framer2._check_live_lmp_handshake(fr)
        self.assertIn("LMP_au_rand CAUGHT!", out2.getvalue())

    def test_output_prefix_uses_timestamp_folder_by_default(self):
        import time as _time
        t_start = _time.strptime("20261224_170044", "%Y%m%d_%H%M%S")
        t_end = _time.strptime("20261224_170215", "%Y%m%d_%H%M%S")
        t_next = _time.strptime("20261225_000112", "%Y%m%d_%H%M%S")
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            with patch("bt_live_udp_receiver.time.localtime", side_effect=[t_start, t_end]):
                _, log = self.capture([datagram(1, frame(A, 1))], pair=PAIR, no_timestamp=False)
        expected = self.base.parent / "20261224_170044-170215" / f"{self.base.name}.bin"
        self.assertTrue(expected.exists(), log)
        self.assertFalse((self.base.parent / "20261224_170044").exists())
        self.assertIn(str(expected), log)
        # Cross-midnight format includes end date; already-ranged parent folder is idempotent
        self.assertEqual(
            rx.apply_timestamp_dir(self.base, t_start, t_next),
            self.base.parent / "20261224_170044-20261225_000112" / self.base.name,
        )
        nested = self.base.parent / "20261224_170044-170215" / "br_test"
        self.assertEqual(rx.apply_timestamp_dir(nested, t_start, t_end), nested)

    def test_live_sc_handshake_warns_on_single_au_rand_and_passes_on_two(self):
        import numpy as np
        d = rx.bt_bredr_decoder
        uap, lap, clk = 0x56, A, 16

        def mk_dm1(lmp_body, ts_ns):
            pay_hdr = bytes([0x03 | (1 << 2) | (len(lmp_body) << 3)]) + lmp_body
            crc = d.bits_to_bytes_lsb(d.bt_crc16(d.bytes_to_bits_lsb(pay_hdr), uap))
            hdr3 = d.build_br_hdr3(1, 3, 1, 1, 0, uap)
            w = d.bt_whiten(np.concatenate((d.bytes_to_bits_lsb(hdr3)[:18], d.bytes_to_bits_lsb(pay_hdr + crc))), clk)
            air_b = d.bits_to_bytes_lsb(np.concatenate((
                [1, 0, 1, 0], d.fec13_encode(w[:18]), d.fec23_encode(w[18:]), [0] * 6,
            )).astype(np.int32))
            return dict(ver_flags=0x5200, phy=2, rf_ch=10, ts_ns=ts_ns, rssi_raw=12000,
                        noise_raw=80, cfo_raw=0, lap=lap, seq=1, pay_bytes=air_b)

        # Case 1: SC (2 distinct SRES) but only 1 AU_RAND -> must warn INCOMPLETE (SC 1/2)
        framer = rx.LiveStreamFramer({lap: uap}, show_detail=False)
        out1 = io.StringIO()
        with redirect_stdout(out1):
            framer._check_live_lmp_handshake(mk_dm1(bytes([(11 << 1)]) + b"\x11" * 16, 1_000_000_000))
            framer._check_live_lmp_handshake(mk_dm1(bytes([(12 << 1)]) + b"\xaa\xbb\xcc\xdd", 1_005_000_000))
            framer._check_live_lmp_handshake(mk_dm1(bytes([(12 << 1)]) + b"\x11\x22\x33\x44", 1_007_000_000))
            framer._check_live_lmp_handshake(mk_dm1(bytes([(17 << 1)]) + b"\x99" * 16, 1_015_000_000))
        self.assertIn("2nd LMP_au_rand (SC 1/2)", out1.getvalue())
        self.assertNotIn("COMPLETE 3/3 HANDSHAKE", out1.getvalue())

        # Case 2: SC with 2 distinct AU_RAND + SRES + START_ENC -> COMPLETE [SC 2/2 AU_RAND]
        framer2 = rx.LiveStreamFramer({lap: uap}, show_detail=False)
        out2 = io.StringIO()
        with redirect_stdout(out2):
            framer2._check_live_lmp_handshake(mk_dm1(bytes([(11 << 1)]) + b"\x11" * 16, 1_000_000_000))
            framer2._check_live_lmp_handshake(mk_dm1(bytes([(11 << 1)]) + b"\x22" * 16, 1_002_000_000))
            framer2._check_live_lmp_handshake(mk_dm1(bytes([(12 << 1)]) + b"\xaa\xbb\xcc\xdd", 1_005_000_000))
            framer2._check_live_lmp_handshake(mk_dm1(bytes([(17 << 1)]) + b"\x99" * 16, 1_015_000_000))
        self.assertIn("COMPLETE 3/3 HANDSHAKE #1 CAUGHT", out2.getvalue())
        self.assertIn("[SC 2/2 AU_RAND]", out2.getvalue())

        # Case 3: One-sided Host SC (req page 1=0x0B, res page 1=0x03) + Page 2 SAM bit 3 (0x1F) -> E0 (1 AU_RAND passes)
        framer3 = rx.LiveStreamFramer({lap: uap}, show_detail=False)
        out3 = io.StringIO()
        with redirect_stdout(out3):
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(127 << 1), 3, 1, 2, 0x0B]) + b"\x00" * 7, 1_000_000_000))
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(127 << 1), 4, 1, 2, 0x03]) + b"\x00" * 7, 1_001_000_000))
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(127 << 1), 4, 2, 2, 0x1F, 0x03]) + b"\x00" * 6, 1_002_000_000))
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(11 << 1)]) + b"\x33" * 16, 1_005_000_000))
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(12 << 1)]) + b"\x12\x34\x56\x78", 1_008_000_000))
            framer3._check_live_lmp_handshake(mk_dm1(bytes([(17 << 1)]) + b"\x77" * 16, 1_015_000_000))
        self.assertIn("COMPLETE 3/3 HANDSHAKE #1 CAUGHT", out3.getvalue())
        self.assertNotIn("SC 1/2", out3.getvalue())

        # Case 4: Both Hosts support SC (req & res page 1 bit 3 = 1) -> single AU_RAND must warn SC 1/2
        framer4 = rx.LiveStreamFramer({lap: uap}, show_detail=False)
        out4 = io.StringIO()
        with redirect_stdout(out4):
            framer4._check_live_lmp_handshake(mk_dm1(bytes([(127 << 1), 3, 1, 2, 0x0B]) + b"\x00" * 7, 1_000_000_000))
            framer4._check_live_lmp_handshake(mk_dm1(bytes([(127 << 1), 4, 1, 2, 0x0B]) + b"\x00" * 7, 1_001_000_000))
            framer4._check_live_lmp_handshake(mk_dm1(bytes([(11 << 1)]) + b"\x44" * 16, 1_005_000_000))
            framer4._check_live_lmp_handshake(mk_dm1(bytes([(12 << 1)]) + b"\x12\x34\x56\x78", 1_008_000_000))
            framer4._check_live_lmp_handshake(mk_dm1(bytes([(17 << 1)]) + b"\x88" * 16, 1_015_000_000))
        self.assertIn("2nd LMP_au_rand (SC 1/2)", out4.getvalue())
        self.assertNotIn("COMPLETE 3/3 HANDSHAKE", out4.getvalue())

    def test_air_link_scanner_classic_fhs_lmp_names_and_ble(self):
        from analyze_ble_ila import BLE_ADV_AA, BLE_CRC_INIT, ble_crc24
        from ble_sniffer_stage3_host import build_pfbs_frame
        from bt_air_link_scanner import analyze_air_links, format_air_links_report

        d = rx.bt_bredr_decoder
        # FHS payloads: A (11:22:41:12:34:56) pages B (33:44:92:AB:CD:EF), then B role-switches on A
        fhs_a_pay = d.build_fhs_rawdata(A, 0x41, 0x92, 1, 0x00100, master_nap=0x1122)[3:21]
        fhs_b_pay = d.build_fhs_rawdata(B, 0x92, 0x41, 1, 0x00200, master_nap=0x3344)[3:21]
        fhs_inq_arr = bytearray(d.build_fhs_rawdata(0x778899, 0x55, 0x00, 0, 0x00300, master_nap=0xAA55)[3:21])
        fhs_inq_arr[7] |= (1 << 2)  # FHS bit 58 = EIR=1
        fhs_inq_pay = bytes(fhs_inq_arr)

        def lmp_name_pkt(lap, uap, ts_ns, tid, off, total_len, frag):
            body = bytes([(2 << 1) | (tid & 1), off, total_len]) + frag
            pay = bytes([0x03 | (len(body) << 3)]) + body
            return dict(lap=lap, uap=uap, rf_ch=10, ts_ns=ts_ns, rssi_dbm=-30,
                        hec_ok=True, crc_ok=True, pkt_type_id=0x3, rate_code=0, payload_bytes=pay)

        eir_name = b"InqSpeaker"
        eir_ad = bytes([1 + len(eir_name), 0x09]) + eir_name
        eir_pay = bytes([0x03 | (len(eir_ad) << 3)]) + eir_ad

        br_pkts = [
            # Page FHS from A on B's DAC + Role Switch FHS from B on A's CAC
            dict(lap=B, uap=0x92, rf_ch=12, ts_ns=1_000_000_000, rssi_dbm=-28, hec_ok=True, crc_ok=True, pkt_type_id=0x2, payload_bytes=fhs_a_pay),
            dict(lap=A, uap=0x41, rf_ch=20, ts_ns=1_010_000_000, rssi_dbm=-26, hec_ok=True, crc_ok=True, pkt_type_id=0x2, payload_bytes=fhs_b_pay),
            # Multi-fragment Peripheral name (tid=0 on Master A) + Central name (tid=1 on Master A)
            lmp_name_pkt(A, 0x41, 1_020_000_000, 0, 0, 18, b"PhonePeer_Long"),
            lmp_name_pkt(A, 0x41, 1_022_000_000, 0, 14, 18, b"Name"),
            lmp_name_pkt(A, 0x41, 1_025_000_000, 1, 0, 7, b"MyBuds1"),
            # Solo active Classic link (no FHS)
            *[dict(lap=0x554433, uap=0x77, rf_ch=5 + i, ts_ns=1_030_000_000 + i * 1_000_000,
                   rssi_dbm=-45, hec_ok=True, crc_ok=False, pkt_type_id=0x1, payload_bytes=b"") for i in range(4)],
            # Noise LAP (only 1 packet -> filtered out)
            dict(lap=0x999999, uap=0x11, rf_ch=1, ts_ns=1_040_000_000, rssi_dbm=-80, hec_ok=True, crc_ok=False, pkt_type_id=0x1, payload_bytes=b""),
            # Inquiry FHS + EIR on GIAC
            dict(lap=d.BT_GIAC_LAP, uap=0x00, rf_ch=30, ts_ns=1_050_000_000, rssi_dbm=-40, hec_ok=True, crc_ok=True, pkt_type_id=0x2, payload_bytes=fhs_inq_pay),
            dict(lap=d.BT_GIAC_LAP, uap=0x00, rf_ch=31, ts_ns=1_051_000_000, rssi_dbm=-40, hec_ok=True, crc_ok=True, pkt_type_id=0x3, payload_bytes=eir_pay),
        ]

        # BLE ADV_IND (named) + CONNECT_IND + BLE Data
        adv_addr = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        init_addr = bytes([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA])
        ble_name = b"Mi Band 9"
        ad_payload = adv_addr + bytes([1 + len(ble_name), 0x09]) + ble_name
        adv_pdu = bytes([0x00, len(ad_payload)]) + ad_payload
        adv_crc = ble_crc24(adv_pdu, crc_init=BLE_CRC_INIT)
        conn_aa = 0x50655DAB
        ll_data = struct.pack("<I", conn_aa) + b"\x11\x22\x33" + struct.pack("<BHHHH", 2, 0, 24, 0, 100) + b"\xFF\xFF\xFF\xFF\x1F" + bytes([0x07])
        conn_pdu = bytes([0x45, 34]) + init_addr + adv_addr + ll_data
        conn_crc = ble_crc24(conn_pdu, crc_init=BLE_CRC_INIT)
        ble_raw = (
            build_pfbs_frame(1, 0, 37, 1_100_000_000, BLE_ADV_AA, adv_pdu, BLE_CRC_INIT)
            + build_pfbs_frame(2, 0, 37, 1_110_000_000, BLE_ADV_AA, conn_pdu, BLE_CRC_INIT)
            + build_pfbs_frame(3, 1, 0, 1_120_000_000, conn_aa, b"\x01\x00", 0x332211)
        )

        rep = analyze_air_links(br_pkts, ble_raw)
        self.assertEqual(len(rep["classic_links"]), 2)
        paired = rep["classic_links"][0]
        self.assertTrue(paired["both_full_mac"])
        self.assertEqual({paired["a_mac"], paired["b_mac"]}, {"11:22:41:11:22:33", "33:44:92:44:55:66"})
        self.assertEqual({paired["a_name"], paired["b_name"]}, {"MyBuds1", "PhonePeer_LongName"})
        self.assertEqual(rep["classic_links"][1]["a_mac"], "??:??:77:55:44:33")
        self.assertEqual(len(rep["classic_inquiry"]), 1)
        self.assertEqual(rep["classic_inquiry"][0]["name"], "InqSpeaker")
        self.assertEqual(len(rep["ble_links"]), 1)
        self.assertEqual(rep["ble_links"][0]["adv_name"], "Mi Band 9")
        txt = format_air_links_report(rep)
        self.assertIn("--pair ", txt)
        self.assertIn("PhonePeer_LongName", txt)
        self.assertIn("Mi Band 9", txt)

    def test_scan_links_live_loopback_no_files_created(self):
        from analyze_ble_ila import BLE_ADV_AA, BLE_CRC_INIT
        from ble_sniffer_stage3_host import build_pfbs_frame

        adv_addr = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        ble_name = b"LiveTag"
        ad_payload = adv_addr + bytes([1 + len(ble_name), 0x09]) + ble_name
        adv_pdu = bytes([0x00, len(ad_payload)]) + ad_payload
        pfbs_bytes = build_pfbs_frame(1, 0, 37, 1_100_000_000, BLE_ADV_AA, adv_pdu, BLE_CRC_INIT)

        pkts = [datagram(0, pfbs_bytes)] + [datagram(i, b"") for i in range(1, 65)]
        cmds, log = self.capture(
            pkts,
            scan_links=True,
            out_prefix=None,
            duration=0.35,
        )
        self.assertIn("MODE 1 1 0 4 1", cmds)
        self.assertIn("HOP SWEEP 200", cmds)
        self.assertIn("BLE TRACK ON", cmds)
        self.assertIn("HOP STOP", cmds)
        # Non-scrolling default log mode prints 1 concise discovery line live + clean final summary
        self.assertIn("[BLE 具名广播]", log)
        self.assertIn("LiveTag", log)
        self.assertIn("空口活跃链路扫描结果", log)
        self.assertEqual(list(self.base.parent.glob("*")), [])

    def test_rx_gain_and_thresh_cli_commands(self):
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            cmds, _ = self.capture(
                [datagram(0, frame(A, 1))],
                rx_gain_mode="mgc",
                rx_gain_db=52,
                thresh=180,
            )
            cmds_fast, _ = self.capture(
                [datagram(0, frame(A, 1))],
                rx_gain_mode="fast",
            )
        self.assertIn("THRESH 180", cmds)
        self.assertIn("GAIN 0 52", cmds)
        self.assertIn("GAIN 1", cmds_fast)

    def test_wireshark_pcap_uses_absolute_timestamps(self):
        import struct, time as _time
        from bttrp_pcap_exporter import BleAirPacket, write_wireshark_pcap
        d = rx.bt_bredr_decoder
        # 1) infer_capture_start_epoch_ns parses YYYYMMDD_HHMMSS folder name accurately
        folder_bin = self.base.parent / "20261225_141658-141933" / "classic_live.bin"
        inferred_ns = d.infer_capture_start_epoch_ns(folder_bin, duration_ns=155_000_000_000)
        expected_sec = int(_time.mktime(_time.strptime("20261225_141658", "%Y%m%d_%H%M%S")))
        self.assertEqual(inferred_ns // 1_000_000_000, expected_sec)

        # 2) Classic DLT=255 PCAP writes absolute Unix epoch seconds + nanoseconds
        br_pcap = self.base.parent / "abs_bredr.pcap"
        base_ns = expected_sec * 1_000_000_000 + 250_000_000
        pkts = [
            dict(ts_ns=10_000_000_000, rf_ch=10, rssi_dbm=-35, noise_dbm=-85, ac_err=0,
                 rate_code=0, pkt_type_id=1, corr_hdr_bits=0, corr_pay_bits=0,
                 lap=A, uap=0x56, hdr18=0x0001, is_id_pkt=False, hec_ok=True,
                 crc_ok=False, payload_bytes=b""),
            dict(ts_ns=11_500_000_000, rf_ch=12, rssi_dbm=-36, noise_dbm=-85, ac_err=0,
                 rate_code=0, pkt_type_id=1, corr_hdr_bits=0, corr_pay_bits=0,
                 lap=A, uap=0x56, hdr18=0x0001, is_id_pkt=False, hec_ok=True,
                 crc_ok=False, payload_bytes=b""),
        ]
        self.assertEqual(d.write_wireshark_bredr_pcap(pkts, br_pcap, start_epoch_ns=base_ns), 2)
        raw_br = br_pcap.read_bytes()
        s0, ns0, incl0, _ = struct.unpack("<IIII", raw_br[24:40])
        s1, ns1, _, _ = struct.unpack("<IIII", raw_br[40 + incl0 : 56 + incl0])
        self.assertEqual((s0, ns0), (expected_sec, 250_000_000))
        self.assertEqual((s1, ns1), (expected_sec + 1, 750_000_000))

        # 3) BLE DLT=256 PCAP writes absolute Unix epoch seconds + nanoseconds
        ble_pcap = self.base.parent / "abs_ble.pcap"
        ble_pkts = [
            BleAirPacket(timestamp_ns=5_000_000_000, ble_channel=37, access_address=0x8E89BED6,
                         pdu_bytes=b"\x00\x06\x11\x22\x33\x44\x55\x66", crc_bytes=b"\xaa\xbb\xcc",
                         crc_ok=True, rssi_dbm=-40, noise_dbm=-90),
            BleAirPacket(timestamp_ns=7_125_000_000, ble_channel=38, access_address=0x8E89BED6,
                         pdu_bytes=b"\x00\x06\x11\x22\x33\x44\x55\x66", crc_bytes=b"\xaa\xbb\xcc",
                         crc_ok=True, rssi_dbm=-40, noise_dbm=-90),
        ]
        self.assertEqual(write_wireshark_pcap(ble_pkts, ble_pcap, start_epoch_ns=base_ns), 2)
        raw_ble = ble_pcap.read_bytes()
        bs0, bns0, bincl0, _ = struct.unpack("<IIII", raw_ble[24:40])
        bs1, bns1, _, _ = struct.unpack("<IIII", raw_ble[40 + bincl0 : 56 + bincl0])
        self.assertEqual((bs0, bns0), (expected_sec, 250_000_000))
        self.assertEqual((bs1, bns1), (expected_sec + 2, 375_000_000))

    def test_pair_sends_uaps_and_hop_auto_toggle(self):
        with patch.object(rx, "parse_dualmode_stream", return_value=([], b"")):
            cmds_on, _ = self.capture([datagram(0, frame(A, 1))], pair=PAIR)
            cmds_off, _ = self.capture([datagram(0, frame(A, 1))], pair=PAIR, no_fw_auto=True)
        self.assertIn(f"PAIR 1 {A:06X} {B:06X} 01 02", cmds_on)
        self.assertIn("HOP AUTO 1", cmds_on)
        self.assertIn("HOP AUTO 0", cmds_off)


if __name__ == "__main__":
    unittest.main()
