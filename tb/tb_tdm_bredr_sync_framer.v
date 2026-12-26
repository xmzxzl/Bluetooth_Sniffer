`timescale 1ns / 1ps

module tb_tdm_bredr_sync_framer;
    localparam integer NUM_CH = 48;
    localparam integer CH_W   = 6;
    localparam [23:0]  LAP_T  = 24'h375FCA;
    localparam [7:0]   UAP_T  = 8'h0C;
    localparam [63:0]  SW_T   = 64'hB0DD7F2972E67218;
    localparam [5:0]   CLK6_T = 6'h2A;

    reg clk = 1'b0;
    always #4 clk = ~clk; // 125 MHz

    reg               rst_n = 1'b0;
    reg               cfg_capture_en = 1'b1;
    reg               cfg_edr_phase_en = 1'b1;
    reg               cfg_edr_iq_en = 1'b1;
    reg               cfg_rel_rssi_end_en = 1'b1;
    reg               cfg_promisc_en = 1'b0;
    reg [2:0]         cfg_max_err = 3'd4;
    reg [15:0]        cfg_lo_mhz = 16'd2422;
    reg [16:0]        cfg_env_thresh = 17'd200;
    reg [NUM_CH-1:0]  cfg_ch_enable = {NUM_CH{1'b1}};
    reg [3:0]         cfg_slot_enable = 4'b0100; // Slot 2 enabled
    reg [63:0]        cfg_sw0 = 64'd0, cfg_sw1 = 64'd0, cfg_sw2 = SW_T, cfg_sw3 = 64'd0;
    reg [23:0]        cfg_lap0 = 24'd0, cfg_lap1 = 24'd0, cfg_lap2 = LAP_T, cfg_lap3 = 24'd0;
    reg               hop_blanking = 1'b0;
    reg               cfg_target_only = 1'b0;
    reg [23:0]        cfg_target_lap = LAP_T;
    reg               cfg_pair_only = 1'b1;
    reg               cfg_id_fast_end_en = 1'b1;
    reg               hop_locked = 1'b1;
    reg [5:0]         hop_cur_clk6 = CLK6_T;
    reg [7:0]         hop_uap = UAP_T;

    wire              br_target_capturing;
    wire              br_target_ac_pulse;
    wire [6:0]        br_target_rf_ch;
    wire              br_pair_candidate;
    wire              br_pair_ac_pulse;
    wire              br_pair_hit_is_b;
    wire [6:0]        br_pair_rf_ch;
    wire [NUM_CH-1:0] ch_capturing_mask;

    reg [63:0]        shared_timestamp_ns = 64'd0;
    reg               in_valid = 1'b0;
    reg [CH_W-1:0]    in_ch_idx = 6'd0;
    reg               in_bit = 1'b0;
    reg signed [15:0] in_cfo = 16'sd0;
    reg [16:0]        in_env = 17'd100;
    reg [16:0]        in_noise = 17'd20;
    reg signed [15:0] in_phi = 16'sd0;
    reg signed [15:0] in_i = 16'sd0;
    reg signed [15:0] in_q = 16'sd0;
    reg               in_snr_ok = 1'b1;
    reg               in_adj_ok = 1'b1;

    wire              dma_req, dma_busy;
    wire              dma_fifo_wr_en;
    wire [63:0]       dma_fifo_wr_din;
    wire              dma_fifo_wr_sync;
    wire [31:0]       stat_pkt_cnt, stat_drop_cnt;
    wire [7:0]        stat_pool_peak, stat_adj_suppressed_cnt;

    tdm_bredr_sync_framer #(
        .NUM_CH    (NUM_CH),
        .CH_W      (CH_W),
        .MEM_DEPTH (64)
    ) dut (
        .clk                     (clk),
        .rst_n                   (rst_n),
        .cfg_capture_en          (cfg_capture_en),
        .cfg_edr_phase_en        (cfg_edr_phase_en),
        .cfg_edr_iq_en           (cfg_edr_iq_en),
        .cfg_rel_rssi_end_en     (cfg_rel_rssi_end_en),
        .cfg_promisc_en          (cfg_promisc_en),
        .cfg_max_err             (cfg_max_err),
        .cfg_lo_mhz              (cfg_lo_mhz),
        .cfg_env_thresh          (cfg_env_thresh),
        .cfg_ch_enable           (cfg_ch_enable),
        .cfg_slot_enable         (cfg_slot_enable),
        .cfg_sw0                 (cfg_sw0),
        .cfg_sw1                 (cfg_sw1),
        .cfg_sw2                 (cfg_sw2),
        .cfg_sw3                 (cfg_sw3),
        .cfg_lap0                (cfg_lap0),
        .cfg_lap1                (cfg_lap1),
        .cfg_lap2                (cfg_lap2),
        .cfg_lap3                (cfg_lap3),
        .hop_blanking            (hop_blanking),
        .cfg_target_only         (cfg_target_only),
        .cfg_target_lap          (cfg_target_lap),
        .cfg_pair_only           (cfg_pair_only),
        .cfg_id_fast_end_en      (cfg_id_fast_end_en),
        .hop_locked              (hop_locked),
        .hop_cur_clk6            (hop_cur_clk6),
        .hop_uap                 (hop_uap),
        .br_target_capturing     (br_target_capturing),
        .br_target_ac_pulse      (br_target_ac_pulse),
        .br_target_rf_ch         (br_target_rf_ch),
        .br_pair_candidate       (br_pair_candidate),
        .br_pair_ac_pulse        (br_pair_ac_pulse),
        .br_pair_hit_is_b        (br_pair_hit_is_b),
        .br_pair_rf_ch           (br_pair_rf_ch),
        .ch_capturing_mask       (ch_capturing_mask),
        .shared_timestamp_ns     (shared_timestamp_ns),
        .in_valid                (in_valid),
        .in_ch_idx               (in_ch_idx),
        .in_bit                  (in_bit),
        .in_cfo                  (in_cfo),
        .in_env                  (in_env),
        .in_noise                (in_noise),
        .in_phi                  (in_phi),
        .in_i                    (in_i),
        .in_q                    (in_q),
        .in_snr_ok               (in_snr_ok),
        .in_adj_ok               (in_adj_ok),
        .dma_gnt                 (1'b1),
        .dma_req                 (dma_req),
        .dma_busy                (dma_busy),
        .dma_fifo_wr_en          (dma_fifo_wr_en),
        .dma_fifo_wr_din         (dma_fifo_wr_din),
        .dma_fifo_wr_sync        (dma_fifo_wr_sync),
        .stat_pkt_cnt            (stat_pkt_cnt),
        .stat_drop_cnt           (stat_drop_cnt),
        .stat_pool_peak          (stat_pool_peak),
        .stat_adj_suppressed_cnt (stat_adj_suppressed_cnt)
    );

    // Track completed packets from DMA header words
    integer pkt_seen = 0;
    integer last_pkt_len = -1;
    integer pair_id_pulses = 0;
    reg [2:0] dma_hdr_idx = 3'd0;
    always @(posedge clk) begin
        shared_timestamp_ns <= shared_timestamp_ns + 64'd8;
        if (br_pair_ac_pulse)
            pair_id_pulses <= pair_id_pulses + 1;
        if (dma_fifo_wr_en) begin
            if (dma_fifo_wr_sync) begin
                dma_hdr_idx <= 3'd1;
            end else if (dma_hdr_idx == 3'd1) begin
                dma_hdr_idx <= 3'd2;
            end else if (dma_hdr_idx == 3'd2) begin
                last_pkt_len <= dma_fifo_wr_din[61:48];
                pkt_seen     <= pkt_seen + 1;
                dma_hdr_idx  <= 3'd3;
            end
        end
    end

    // Reference BT whitening + HEC for test stimulus generation
    function [17:0] ref_whiten18;
        input [5:0] clk6;
        reg [6:0] st, ns;
        reg ob;
        integer i;
        begin
            st = {1'b1, clk6};
            for (i = 0; i < 18; i = i + 1) begin
                ob = st[6];
                ref_whiten18[i] = ob;
                ns = {st[5:0], ob};
                if (ob) ns[4] = ~ns[4];
                st = ns;
            end
        end
    endfunction

    function [7:0] ref_hec8;
        input [9:0] hdr10;
        input [7:0] uap;
        reg [7:0] r;
        reg fb;
        integer i;
        begin
            r = uap;
            for (i = 0; i < 10; i = i + 1) begin
                fb = r[7] ^ hdr10[i];
                r = {r[6:0], 1'b0};
                if (fb) r = r ^ 8'hA7;
            end
            for (i = 0; i < 8; i = i + 1)
                ref_hec8[i] = r[7 - i];
        end
    endfunction

    // Feed 1 sample (0.5 us) on ch_idx with TDM spacing (>= 48 cycles)
    task send_sample;
        input [CH_W-1:0] ch;
        input            b;
        input [16:0]     env;
        begin
            @(posedge clk);
            in_valid  <= 1'b1;
            in_ch_idx <= ch;
            in_bit    <= b;
            in_env    <= env;
            in_i      <= env[15:0];
            in_q      <= 16'sd0;
            @(posedge clk);
            in_valid  <= 1'b0;
            repeat (48) @(posedge clk);
        end
    endtask

    // Feed 1 symbol (1 us = 2 samples @ 2 MSPS)
    task send_sym;
        input [CH_W-1:0] ch;
        input            b;
        input [16:0]     env;
        begin
            send_sample(ch, b, env);
            send_sample(ch, b, env);
        end
    endtask

    // Send Preamble (4b) + 64-bit SW
    task send_ac;
        input [CH_W-1:0] ch;
        input [63:0]     sw;
        input [16:0]     env;
        integer i;
        reg [3:0] pre;
        begin
            // Preamble transmitted LSB-first: 0,1,0,1 if sw[0]==0 else 1,0,1,0
            pre = sw[0] ? 4'b0101 : 4'b1010;
            for (i = 0; i < 4; i = i + 1)
                send_sym(ch, pre[i], env);
            for (i = 0; i < 64; i = i + 1)
                send_sym(ch, sw[i], env);
        end
    endtask

    // Send Trailer(4b) + 54-bit FEC-1/3 Whitened Header + 6 pad bits (= 64 bits = 8 bytes)
    task send_hdr;
        input [CH_W-1:0] ch;
        input [2:0]      lt;
        input [3:0]      ptype;
        input [5:0]      clk6;
        input [7:0]      uap;
        input [16:0]     env;
        reg [9:0]  hdr10;
        reg [17:0] hdr18_u, hdr18_w;
        reg [3:0]  tr;
        integer i;
        begin
            hdr10   = {3'b011, ptype, lt}; // SEQN=0, ARQN=1, FLOW=1
            hdr18_u = {ref_hec8(hdr10, uap), hdr10};
            hdr18_w = hdr18_u ^ ref_whiten18(clk6);
            tr      = 4'b1010;
            for (i = 0; i < 4; i = i + 1)
                send_sym(ch, tr[i], env);
            for (i = 0; i < 18; i = i + 1) begin
                send_sym(ch, hdr18_w[i], env);
                send_sym(ch, hdr18_w[i], env);
                send_sym(ch, hdr18_w[i], env);
            end
            for (i = 0; i < 6; i = i + 1)
                send_sym(ch, 1'b0, env);
        end
    endtask

    integer fail_cnt = 0;
    integer k, p_before;

    initial begin
        rst_n = 1'b0;
        repeat (20) @(posedge clk);
        rst_n = 1'b1;
        repeat (10) @(posedge clk);

        // =====================================================================
        // Case 1: Locked POLL (TYPE=1) + 200 us full-scale Wi-Fi interference
        // =====================================================================
        p_before = pkt_seen;
        hop_locked   = 1'b1;
        hop_cur_clk6 = CLK6_T;
        hop_uap      = UAP_T;
        send_ac(6'd4, SW_T, 17'd5000);
        send_hdr(6'd4, 3'd4, 4'd1, CLK6_T, UAP_T, 17'd5000); // LT=4, POLL
        // Immediately blast 200 samples (100 us) of FULL-SCALE co-channel Wi-Fi!
        for (k = 0; k < 200; k = k + 1)
            send_sample(6'd4, 1'b0, 17'd12000);
        repeat (200) @(posedge clk);
        if (pkt_seen != p_before + 1 || last_pkt_len != 8 || br_target_capturing !== 1'b0) begin
            $display("FAIL Case 1 (Locked POLL under Wi-Fi): pkt_seen=%0d len=%0d cap=%0d",
                     pkt_seen - p_before, last_pkt_len, br_target_capturing);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS Case 1 (Locked POLL under full-scale Wi-Fi): fast-ended at len=%0dB, cap=%0d",
                     last_pkt_len, br_target_capturing);
        end

        // =====================================================================
        // Case 2: Locked NULL (TYPE=0) + co-channel interference + same-channel
        //         Slave DM1 (TYPE=3) right after (exact #2 Ch14 reproduction!)
        // =====================================================================
        p_before = pkt_seen;
        hop_cur_clk6 = 6'h10;
        send_ac(6'd14, SW_T, 17'd5000);
        send_hdr(6'd14, 3'd1, 4'd0, 6'h10, UAP_T, 17'd5000); // LT=1, NULL
        // Continuous co-channel interference (100 us) that would swallow Slave if NULL ran away
        for (k = 0; k < 200; k = k + 1)
            send_sample(6'd14, 1'b0, 17'd4500);
        // Now Slave DM1 arrives on the EXACT SAME Ch 14!
        hop_cur_clk6 = 6'h11;
        send_ac(6'd14, SW_T, 17'd3000);
        send_hdr(6'd14, 3'd1, 4'd3, 6'h11, UAP_T, 17'd3000); // LT=1, DM1
        for (k = 0; k < 200; k = k + 1) // 100 us DM1 payload
            send_sample(6'd14, k[0], 17'd3000);
        for (k = 0; k < 64; k = k + 1)  // 32 us clean silence
            send_sample(6'd14, 1'b0, 17'd50);
        repeat (400) @(posedge clk);
        if (pkt_seen != p_before + 2 || last_pkt_len < 400) begin
            $display("FAIL Case 2 (NULL + same-ch Slave DM1): pkts=%0d last_len=%0d",
                     pkt_seen - p_before, last_pkt_len);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS Case 2 (NULL + same-ch Slave DM1): both captured! pkts=%0d slave_dm1_len=%0dB",
                     pkt_seen - p_before, last_pkt_len);
        end

        // =====================================================================
        // Case 3: DM1 tail with intermittent Wi-Fi spikes (leaky -2 + -8.5 dB)
        //         Old hard-reset detector ran to 12008B; leaky must end < 800B!
        // =====================================================================
        p_before = pkt_seen;
        hop_cur_clk6 = 6'h22;
        send_ac(6'd10, SW_T, 17'd5000);
        send_hdr(6'd10, 3'd1, 4'd3, 6'h22, UAP_T, 17'd5000); // DM1 (ref_env=5000, rel_thr=1875)
        for (k = 0; k < 200; k = k + 1) // 100 us real payload (400B IQ)
            send_sample(6'd10, k[0], 17'd5000);
        // Noisy Wi-Fi tail: 9 samples at 1400 (<1875), 1 spike at 2600 (>1875), repeated 150 us
        for (k = 0; k < 300; k = k + 1)
            send_sample(6'd10, 1'b0, ((k % 10) == 5) ? 17'd2600 : 17'd1400);
        repeat (400) @(posedge clk);
        if (pkt_seen != p_before + 1 || last_pkt_len < 400 || last_pkt_len > 700 || br_target_capturing !== 1'b0) begin
            $display("FAIL Case 3 (Leaky DM1 burst-end under Wi-Fi spikes): pkts=%0d len=%0d cap=%0d",
                     pkt_seen - p_before, last_pkt_len, br_target_capturing);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS Case 3 (Leaky DM1 burst-end under Wi-Fi spikes): cleanly stopped at len=%0dB",
                     last_pkt_len);
        end

        // =====================================================================
        // Case 4: 68 us ID burst still triggers id_fast_end & br_pair_ac_pulse
        // =====================================================================
        p_before = pkt_seen;
        hop_locked = 1'b0;
        send_ac(6'd2, SW_T, 17'd4000);
        for (k = 0; k < 50; k = k + 1) // 25 us silence immediately after AC
            send_sample(6'd2, 1'b0, 17'd50);
        repeat (300) @(posedge clk);
        if (pkt_seen != p_before + 1 || last_pkt_len != 0 || pair_id_pulses < 1) begin
            $display("FAIL Case 4 (68 us ID fast-end): pkts=%0d len=%0d id_pulses=%0d",
                     pkt_seen - p_before, last_pkt_len, pair_id_pulses);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS Case 4 (68 us ID fast-end): len=%0dB, id_pulses=%0d",
                     last_pkt_len, pair_id_pulses);
        end

        // =====================================================================
        // Case 5: Noisy Wi-Fi channel (in_noise=120 -> dynamic 2x=240 > base=50)
        //         68 us ID burst with ambient env=180 (>50, <240) must still fast-end!
        // =====================================================================
        p_before = pkt_seen;
        hop_locked = 1'b0;
        in_noise   = 17'd120;
        send_ac(6'd5, SW_T, 17'd4000);
        for (k = 0; k < 50; k = k + 1) // 25 us noisy Wi-Fi floor env=180 (> base 50, < 2x noise 240)
            send_sample(6'd5, 1'b0, 17'd180);
        in_noise   = 17'd20;
        repeat (300) @(posedge clk);
        if (pkt_seen != p_before + 1 || last_pkt_len != 0) begin
            $display("FAIL Case 5 (Dynamic 2x noise ID fast-end): pkts=%0d len=%0d",
                     pkt_seen - p_before, last_pkt_len);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS Case 5 (Dynamic 2x noise ID fast-end): cleanly fast-ended at len=%0dB under env=180/noise=120",
                     last_pkt_len);
        end

        if (fail_cnt == 0)
            $display("=== ALL 5 CASES PASS ===");
        else
            $display("=== FAILED %0d CASES ===", fail_cnt);
        $finish;
    end
endmodule
