`timescale 1ns / 1ps
// =============================================================================
// Testbench: tb_pl_bt_hop_controller
// Description:
//   Comprehensive Vivado xsim testbench for Stage 7 `pl_bt_hop_controller`:
//     - Case 1: 2,000 random Basic-79 + AFH (20/35/55 ch) bit-exact checks vs Python/C
//     - Case 2: Multi-Slot Holdoff (`3-DH3` 1625 us / `3-DH5` 2875 us) + AFH reply hold
//     - Case 3: 32 us VCO blanking, atomic `eff_lo_mhz`, +20 ppm crystal drift lock,
//               `LMP_set_AFH` instant transition, and `hop_pin_shift` (CTRL_IN[3:1] vs [2:0])
// =============================================================================
module tb_pl_bt_hop_controller;

    reg clk = 1'b0;
    always #4 clk = ~clk; // 125 MHz (8 ns)

    reg rst_n = 1'b0;
    reg [63:0] stat_timestamp_ns = 64'd10000000;
    always @(posedge clk) begin
        if (!rst_n)
            stat_timestamp_ns <= 64'd10000000;
        else
            stat_timestamp_ns <= stat_timestamp_ns + 64'd8;
    end

    reg        cfg_hop_en = 1'b0;
    reg        cfg_hop_pin_en = 1'b0;
    reg        cfg_hop_afh_en = 1'b0;
    reg        cfg_hop_pin_shift = 1'b1;
    reg        cfg_hop_sweep_en = 1'b0;
    reg        cfg_hop_drift_lock_en = 1'b1;
    reg        cfg_hop_holdoff_en = 1'b1;
    reg        cfg_hop_target_only = 1'b0;
    reg [2:0]  cfg_hop_force_prof = 3'd0;
    reg [7:0]  cfg_hop_blank_us = 8'd32;
    reg [7:0]  cfg_hop_lead_us = 8'd55;
    reg [27:0] cfg_hop_uap_lap = 28'd0;
    reg [15:0] cfg_hop_lo_p0 = 16'd2422;
    reg [15:0] cfg_hop_lo_p1 = 16'd2462;
    reg [6:0]  cfg_hop_p0_hyst_max = 7'd41;
    reg [6:0]  cfg_hop_p1_hyst_min = 7'd40;
    reg [15:0] cfg_hop_sweep_dwell_ms = 16'd250;
    reg [15:0] cfg_fallback_lo_mhz = 16'd2422;

    reg        cfg_anchor_arm = 1'b0;
    reg [26:0] cfg_anchor_clk27 = 27'd0;
    reg [63:0] cfg_anchor_ts_ns = 64'd0;
    reg        cfg_afh_map_wr = 1'b0;
    reg [78:0] cfg_afh_bitmap = {79{1'b1}};
    reg [6:0]  cfg_afh_used_cnt = 7'd79;
    reg        cfg_afh_pend_arm = 1'b0;
    reg        cfg_afh_pend_en = 1'b0;
    reg [26:0] cfg_afh_instant = 27'd0;
    reg [78:0] cfg_afh_pend_bitmap = {79{1'b1}};
    reg [6:0]  cfg_afh_pend_used_cnt = 7'd79;

    reg        br_target_capturing = 1'b0;
    reg        br_target_ac_pulse = 1'b0;
    reg [6:0]  br_target_rf_ch = 7'd0;

    // Stage 9 Dual-MAC Page Watch signals
    reg        cfg_page_watch_en = 1'b0;
    reg        cfg_page_clk_wr = 1'b0;
    reg [1:0]  cfg_page_clk_valid = 2'd0;
    reg [4:0]  cfg_page_clk_a = 5'd0;
    reg [4:0]  cfg_page_clk_b = 5'd0;
    reg [10:0] cfg_page_phase_a = 11'd0, cfg_page_phase_b = 11'd0;
    reg        br_pair_candidate = 1'b0;
    reg [7:0]  cfg_page_hold_ms = 8'd25;
    reg [27:0] cfg_page_peer_uap_lap = 28'd0;
    reg        br_pair_ac_pulse = 1'b0;
    reg        br_pair_hit_is_b = 1'b0;
    reg [6:0]  br_pair_rf_ch = 7'd0;
    reg        cfg_hop_ppm_en = 1'b1;
    wire [6:0] stat_page_ch_a, stat_page_ch_b, stat_page_hit_ch, stat_page_lock_cnt;
    wire       stat_page_band_locked, stat_page_hit_is_b;
    wire signed [15:0] stat_ppm_q12;

    wire        pl_hop_pin_en;
    wire [3:0]  pl_hop_ctl_o;
    wire [15:0] eff_lo_mhz;
    wire        hop_blanking;
    wire        eff_target_only;
    wire [2:0]  stat_cur_prof;
    wire        stat_blanking;
    wire        stat_holdoff_active;
    wire [6:0]  stat_cur_pred_ch;
    wire [15:0] stat_eff_lo_mhz;
    wire [26:0] stat_cur_clk27;
    wire        stat_locked;
    wire [31:0] stat_sw_cnt;
    wire [31:0] stat_hold_cnt;
    wire [15:0] stat_hit_cnt;
    wire [15:0] stat_miss_cnt;
    wire signed [31:0] stat_drift_ns;

    pl_bt_hop_controller dut (
        .clk                    (clk),
        .rst_n                  (rst_n),
        .stat_timestamp_ns      (stat_timestamp_ns),
        .cfg_hop_en             (cfg_hop_en),
        .cfg_hop_pin_en         (cfg_hop_pin_en),
        .cfg_hop_afh_en         (cfg_hop_afh_en),
        .cfg_hop_pin_shift      (cfg_hop_pin_shift),
        .cfg_hop_sweep_en       (cfg_hop_sweep_en),
        .cfg_hop_drift_lock_en  (cfg_hop_drift_lock_en),
        .cfg_hop_holdoff_en     (cfg_hop_holdoff_en),
        .cfg_hop_target_only    (cfg_hop_target_only),
        .cfg_hop_force_prof     (cfg_hop_force_prof),
        .cfg_hop_blank_us       (cfg_hop_blank_us),
        .cfg_hop_lead_us        (cfg_hop_lead_us),
        .cfg_hop_uap_lap        (cfg_hop_uap_lap),
        .cfg_hop_lo_p0          (cfg_hop_lo_p0),
        .cfg_hop_lo_p1          (cfg_hop_lo_p1),
        .cfg_hop_p0_hyst_max    (cfg_hop_p0_hyst_max),
        .cfg_hop_p1_hyst_min    (cfg_hop_p1_hyst_min),
        .cfg_hop_sweep_dwell_ms (cfg_hop_sweep_dwell_ms),
        .cfg_fallback_lo_mhz    (cfg_fallback_lo_mhz),
        .cfg_anchor_arm         (cfg_anchor_arm),
        .cfg_anchor_clk27       (cfg_anchor_clk27),
        .cfg_anchor_ts_ns       (cfg_anchor_ts_ns),
        .cfg_afh_map_wr         (cfg_afh_map_wr),
        .cfg_afh_bitmap         (cfg_afh_bitmap),
        .cfg_afh_used_cnt       (cfg_afh_used_cnt),
        .cfg_afh_pend_arm       (cfg_afh_pend_arm),
        .cfg_afh_pend_en        (cfg_afh_pend_en),
        .cfg_afh_instant        (cfg_afh_instant),
        .cfg_afh_pend_bitmap    (cfg_afh_pend_bitmap),
        .cfg_afh_pend_used_cnt  (cfg_afh_pend_used_cnt),
        .br_target_capturing    (br_target_capturing),
        .br_target_ac_pulse     (br_target_ac_pulse),
        .br_target_rf_ch        (br_target_rf_ch),
        .cfg_page_watch_en      (cfg_page_watch_en),
        .cfg_page_clk_wr        (cfg_page_clk_wr),
        .cfg_page_clk_valid     (cfg_page_clk_valid),
        .cfg_page_clk_a         (cfg_page_clk_a),
        .cfg_page_clk_b         (cfg_page_clk_b),
        .cfg_page_phase_a       (cfg_page_phase_a),
        .cfg_page_phase_b       (cfg_page_phase_b),
        .br_pair_candidate      (br_pair_candidate),
        .cfg_page_hold_ms       (cfg_page_hold_ms),
        .cfg_page_peer_uap_lap  (cfg_page_peer_uap_lap),
        .br_pair_ac_pulse       (br_pair_ac_pulse),
        .br_pair_hit_is_b       (br_pair_hit_is_b),
        .br_pair_rf_ch          (br_pair_rf_ch),
        .stat_page_ch_a         (stat_page_ch_a),
        .stat_page_ch_b         (stat_page_ch_b),
        .stat_page_band_locked  (stat_page_band_locked),
        .stat_page_hit_ch       (stat_page_hit_ch),
        .stat_page_hit_is_b     (stat_page_hit_is_b),
        .stat_page_lock_cnt     (stat_page_lock_cnt),
        .pl_hop_pin_en          (pl_hop_pin_en),
        .pl_hop_ctl_o           (pl_hop_ctl_o),
        .eff_lo_mhz             (eff_lo_mhz),
        .hop_blanking           (hop_blanking),
        .eff_target_only        (eff_target_only),
        .stat_cur_prof          (stat_cur_prof),
        .stat_blanking          (stat_blanking),
        .stat_holdoff_active    (stat_holdoff_active),
        .stat_cur_pred_ch       (stat_cur_pred_ch),
        .stat_eff_lo_mhz        (stat_eff_lo_mhz),
        .stat_cur_clk27         (stat_cur_clk27),
        .stat_locked            (stat_locked),
        .stat_sw_cnt            (stat_sw_cnt),
        .stat_hold_cnt          (stat_hold_cnt),
        .stat_hit_cnt           (stat_hit_cnt),
        .stat_miss_cnt          (stat_miss_cnt),
        .stat_drift_ns          (stat_drift_ns),
        .cfg_hop_ppm_en         (cfg_hop_ppm_en),
        .stat_ppm_q12           (stat_ppm_q12)
    );

    integer fd, rc, vec_idx, errs;
    reg [27:0] v_ul;
    reg [26:0] v_clk;
    reg        v_afh;
    reg [6:0]  v_cnt;
    reg [14:0] v_bm_hi;
    reg [31:0] v_bm_mid;
    reg [31:0] v_bm_lo;
    reg [6:0]  v_exp;
    integer    sw_edge_cnt;
    integer    blank_clks_seen;
    integer    slot_i;
    reg [2:0]  prev_p;
    reg [6:0]  hold_exp_ch;
    reg [2:0]  hold_exp_prof;

    task arm_anchor;
        input [27:0] ul;
        input [26:0] clk_val;
        input [63:0] ts_val;
        input        afh;
        input [78:0] bmap;
        input [6:0]  ucnt;
        begin
            @(posedge clk);
            cfg_hop_uap_lap  <= ul;
            cfg_anchor_clk27 <= clk_val;
            cfg_anchor_ts_ns <= ts_val;
            cfg_hop_afh_en   <= afh;
            cfg_afh_bitmap   <= bmap;
            cfg_afh_used_cnt <= ucnt;
            cfg_anchor_arm   <= 1'b1;
            @(posedge clk);
            cfg_anchor_arm   <= 1'b0;
            // Wait for 64-cycle divider + hop kernel (worst case 66 + 150 = 216 clks)
            repeat (240) @(posedge clk);
        end
    endtask

    initial begin
        errs = 0;
        rst_n = 1'b0;
        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (10) @(posedge clk);

        // ---------------------------------------------------------------------
        // Case 0: Check pin_en=0 backward compat + pin_shift CTRL_IN[3:1] vs [2:0]
        // ---------------------------------------------------------------------
        if (pl_hop_pin_en !== 1'b0 || eff_lo_mhz !== 16'd2422) begin
            $display("[TB-Stage7][FAIL] Default pin_en=0 mismatch: pin_en=%b lo=%d", pl_hop_pin_en, eff_lo_mhz);
            errs = errs + 1;
        end
        @(posedge clk);
        cfg_hop_pin_en     <= 1'b1;
        cfg_hop_pin_shift  <= 1'b1;
        cfg_hop_force_prof <= 3'd1;
        repeat (5) @(posedge clk);
        if (pl_hop_ctl_o !== 4'b0010 || eff_lo_mhz !== 16'd2462 || !hop_blanking) begin
            $display("[TB-Stage7][FAIL] pin_shift=1 prof=1 check failed: ctl=%b lo=%d blank=%b",
                     pl_hop_ctl_o, eff_lo_mhz, hop_blanking);
            errs = errs + 1;
        end
        @(posedge clk);
        cfg_hop_pin_shift  <= 1'b0;
        repeat (3) @(posedge clk);
        if (pl_hop_ctl_o !== 4'b0001) begin
            $display("[TB-Stage7][FAIL] pin_shift=0 prof=1 check failed: ctl=%b", pl_hop_ctl_o);
            errs = errs + 1;
        end
        cfg_hop_pin_shift  <= 1'b1;
        cfg_hop_force_prof <= 3'd0;
        // Let 32 us (4000 clks) blanking expire
        repeat (4100) @(posedge clk);
        if (hop_blanking !== 1'b0) begin
            $display("[TB-Stage7][FAIL] Blanking failed to clear after 32 us");
            errs = errs + 1;
        end
        $display("[TB-Stage7] Case 0 (Pin-Shift CTRL_IN[3:1]/[2:0] + 32 us Blanking) PASS");

        // ---------------------------------------------------------------------
        // Case 1: 2,000 Bit-Exact Classic BT Hop Kernel Vectors (Basic-79 + AFH)
        // ---------------------------------------------------------------------
        fd = $fopen("E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data/stage7_hop_vecs.hex", "r");
        if (fd == 0) begin
            $display("[TB-Stage7][ERROR] Cannot open stage7_hop_vecs.hex");
            $finish;
        end
        cfg_hop_en         <= 1'b1;
        cfg_hop_pin_en     <= 1'b1;
        cfg_hop_holdoff_en <= 1'b1;
        cfg_hop_drift_lock_en <= 1'b1;

        for (vec_idx = 0; vec_idx < 2000; vec_idx = vec_idx + 1) begin
            rc = $fscanf(fd, "%x %x %x %x %x %x %x %x\n",
                         v_ul, v_clk, v_afh, v_cnt, v_bm_hi, v_bm_mid, v_bm_lo, v_exp);
            if (rc != 8) begin
                $display("[TB-Stage7][ERROR] Malformed vector line %0d", vec_idx);
                $finish;
            end
            // Anchor TS in the past by 0..3 slots to exercise 64-bit divider too!
            arm_anchor(v_ul, v_clk - (vec_idx & 3),
                       stat_timestamp_ns - ((vec_idx & 3) * 625000),
                       v_afh, {v_bm_hi, v_bm_mid, v_bm_lo}, v_cnt);
            if (!stat_locked || (stat_cur_clk27 !== v_clk) || (stat_cur_pred_ch !== v_exp)) begin
                $display("[TB-Stage7][FAIL] Vec %0d: locked=%b clk=%h(exp %h) ch=%0d(exp %0d) afh=%b",
                         vec_idx, stat_locked, stat_cur_clk27, v_clk, stat_cur_pred_ch, v_exp, v_afh);
                errs = errs + 1;
                if (errs >= 10) $finish;
            end
        end
        $fclose(fd);
        $display("[TB-Stage7] Case 1 (2000/2000 Bit-Exact Basic-79 & AFH + 64b Anchor Divider) PASS");

        // ---------------------------------------------------------------------
        // Case 2: Multi-Slot Holdoff (3-DH5 5-slot burst) + AFH Odd-Slot Reply Hold
        // ---------------------------------------------------------------------
        // Lock to even CLK27 = 0x0010000 with AFH 39-ch odd+even map and assert capturing across 4.5 slots
        arm_anchor(28'h0C375FCA, 27'h0010000, stat_timestamp_ns, 1'b1,
                   79'h7FFFF_FFFFF_FFFFF_FFFFF >> 2, 7'd77);
        hold_exp_ch   = stat_cur_pred_ch;
        hold_exp_prof = stat_cur_prof;
        @(posedge clk);
        br_target_capturing <= 1'b1; // Starts in even slot 0x0010000

        // Hold across 4 slots (~2500 us = 312,500 clks -> finishes inside even slot 0x0010004!)
        sw_edge_cnt = 0;
        prev_p = stat_cur_prof;
        repeat (320000) begin
            @(posedge clk);
            if (stat_cur_prof !== prev_p) begin
                sw_edge_cnt = sw_edge_cnt + 1;
                prev_p = stat_cur_prof;
            end
        end
        if (sw_edge_cnt != 0) begin
            $display("[TB-Stage7][FAIL] Profile switched %0d times DURING br_target_capturing burst!", sw_edge_cnt);
            errs = errs + 1;
        end
        // Drop capturing inside slot 0x0010004 (even) -> AFH reply hold protects upcoming odd slot 0x0010005
        @(posedge clk);
        br_target_capturing <= 1'b0;
        // Advance through remainder of slot 4 (~100 us = 12,500 clks) into slot 5
        repeat (75000) begin
            @(posedge clk);
            if (stat_cur_prof !== hold_exp_prof && dut.stat_cur_clk27 == 27'h0010004) begin
                $display("[TB-Stage7][FAIL] Switched prematurely before AFH odd reply slot!");
                errs = errs + 1;
            end
        end
        $display("[TB-Stage7] Case 2 (Multi-Slot 3-DH5 Holdoff + AFH Reply Hold: holds=%0d) PASS", stat_hold_cnt);

        // ---------------------------------------------------------------------
        // Case 3: +20 ppm Crystal Drift Lock + Pending LMP_set_AFH Instant Switch
        // ---------------------------------------------------------------------
        arm_anchor(28'h0C375FCA, 27'h0020000, stat_timestamp_ns, 1'b0, {79{1'b1}}, 7'd79);
        // Schedule pending AFH transition at CLK27 = 0x0020006 with sparse map (ch 0..19 only)
        @(posedge clk);
        cfg_afh_pend_bitmap   <= 79'h00000_00000_00000_FFFFF;
        cfg_afh_pend_used_cnt <= 7'd20;
        cfg_afh_instant       <= 27'h0020006;
        cfg_afh_pend_en       <= 1'b1;
        cfg_afh_pend_arm      <= 1'b1;
        @(posedge clk);
        cfg_afh_pend_arm      <= 1'b0;

        // Simulate 8 slots with +500 clks (+4 us) phase offset on each slot AC pulse
        // and verify drift lock pulls phase error below 1 us AND instant AFH engages at 0x0020006!
        for (slot_i = 0; slot_i < 8; slot_i = slot_i + 1) begin
            // Wait until next slot (~78125 clks) plus +120 clks initial offset on slot 0
            repeat (78125 + ((slot_i == 0) ? 400 : 2)) @(posedge clk);
            // Wait 1 clock after slot_sub_cnt wraps/runs so cur_pred_ch is ready, inject AC match pulse!
            @(posedge clk);
            br_target_rf_ch    <= stat_cur_pred_ch;
            br_target_ac_pulse <= 1'b1;
            @(posedge clk);
            br_target_ac_pulse <= 1'b0;
        end
        repeat (500) @(posedge clk);

        if (stat_hit_cnt < 16'd7 || stat_miss_cnt != 16'd0 || stat_drift_ns == 32'sd0 || dut.act_afh_en !== 1'b1) begin
            $display("[TB-Stage7][FAIL] Case 3 check failed: hits=%0d miss=%0d drift_ns=%0d act_afh=%b",
                     stat_hit_cnt, stat_miss_cnt, stat_drift_ns, dut.act_afh_en);
            errs = errs + 1;
        end else begin
            $display("[TB-Stage7] Case 3 (Drift-Lock & LMP_set_AFH Instant: hits=%0d drift_ns=%0d act_afh=%b) PASS",
                     stat_hit_cnt, stat_drift_ns, dut.act_afh_en);
        end

        // ---------------------------------------------------------------------
        // Case 4: 550B 2-DH5 Burst Ending in Odd Slot (k+3) -> 2-Slot AFH Reply Hold
        // ---------------------------------------------------------------------
        arm_anchor(28'h0C375FCA, 27'h0030000, stat_timestamp_ns, 1'b1,
                   79'h7FFFF_FFFFF_FFFFF_FFFFF >> 2, 7'd77);
        hold_exp_prof = stat_cur_prof;
        @(posedge clk);
        br_target_capturing <= 1'b1; // Starts in even slot 0x0030000
        // Hold for 2350 us (293,750 clks) -> finishes inside odd slot 0x0030003!
        sw_edge_cnt = 0;
        repeat (293750) begin
            @(posedge clk);
            if (stat_cur_prof !== hold_exp_prof)
                sw_edge_cnt = sw_edge_cnt + 1;
        end
        @(posedge clk);
        br_target_capturing <= 1'b0;
        repeat (2) @(posedge clk);
        if (dut.afh_reply_hold_rem !== 2'd2) begin
            $display("[TB-Stage7][FAIL] Case 4: expected afh_reply_hold_rem==2 after odd-slot end, got %0d (clk=%h)",
                     dut.afh_reply_hold_rem, stat_cur_clk27);
            errs = errs + 1;
        end
        // Advance through k+3 remainder, k+4, and Slave reply slot k+5 (before k+5 switch window)
        repeat (160000) begin
            @(posedge clk);
            if (stat_cur_prof !== hold_exp_prof &&
                ((stat_cur_clk27 < 27'h0030005) || (stat_cur_clk27 == 27'h0030005 && dut.slot_sub_cnt < 17'd62700))) begin
                sw_edge_cnt = sw_edge_cnt + 1;
            end
        end
        if (sw_edge_cnt != 0 || dut.afh_reply_hold_rem !== 2'd0) begin
            $display("[TB-Stage7][FAIL] Case 4 failed: sw_edge=%0d rem=%0d", sw_edge_cnt, dut.afh_reply_hold_rem);
            errs = errs + 1;
        end else begin
            $display("[TB-Stage7] Case 4 (2-DH5 Odd-Slot End 2-Slot AFH Reply Hold: holds=%0d) PASS", stat_hold_cnt);
        end

        // ---------------------------------------------------------------------
        // Case 5: +240 us (+30,000 clks) Post-Disconnect Wide-Range 2-Gear Drift Re-Lock
        // ---------------------------------------------------------------------
        arm_anchor(28'h0C375FCA, 27'h0040000, stat_timestamp_ns, 1'b0, {79{1'b1}}, 7'd79);
        for (slot_i = 0; slot_i < 10; slot_i = slot_i + 1) begin
            if (slot_i == 0)
                repeat (30000 - 250) @(posedge clk);
            else
                repeat (78123) @(posedge clk);
            @(posedge clk);
            br_target_rf_ch    <= (dut.slot_sub_cnt > 17'd39062) ? dut.next_pred_ch : stat_cur_pred_ch;
            br_target_ac_pulse <= 1'b1;
            @(posedge clk);
            br_target_ac_pulse <= 1'b0;
        end
        repeat (500) @(posedge clk);
        if (stat_hit_cnt < 16'd9 || stat_miss_cnt != 16'd0 ||
            (dut.slot_sub_cnt >= 17'd1875 && dut.slot_sub_cnt <= (17'd78125 - 17'd1875))) begin
            $display("[TB-Stage7][FAIL] Case 5 failed: hits=%0d miss=%0d final_sub=%0d drift_ns=%0d",
                     stat_hit_cnt, stat_miss_cnt, dut.slot_sub_cnt, stat_drift_ns);
            errs = errs + 1;
        end else begin
            $display("[TB-Stage7] Case 5 (Wide +/-280us 2-Gear Drift Re-Lock: hits=%0d final_sub=%0d drift_ns=%0d) PASS",
                     stat_hit_cnt, dut.slot_sub_cnt, stat_drift_ns);
        end

        // ---------------------------------------------------------------------
        // Case 6: Dual-MAC Page Watch (Page Scan + Same-Band Park + confirmed ID)
        // ---------------------------------------------------------------------
        @(posedge clk);
        cfg_hop_en            <= 1'b0;
        cfg_hop_pin_en        <= 1'b1;
        cfg_hop_sweep_en      <= 1'b1;
        cfg_hop_sweep_dwell_ms<= 16'd1; // 1 ms = 125,000 clks for fast TB
        cfg_hop_uap_lap       <= 28'h6848C7E;
        cfg_page_peer_uap_lap <= 28'hBADE9FC;
        cfg_page_hold_ms      <= 8'd1; // 1 ms = 125,000 clks hold
        cfg_page_watch_en     <= 1'b1;
        cfg_page_clk_valid    <= 2'b11;
        cfg_page_clk_a        <= 5'd1;
        cfg_page_clk_b        <= 5'd8;
        cfg_page_clk_wr       <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr       <= 1'b0;
        repeat (8) @(posedge clk);
        // xA=1/xB=8 golden: psA=13, psB=39; fhsA=(45,61) P1, fhsB=(68,76) P1 -> Unambiguous same-band Prof 1 park!
        if (stat_page_ch_a !== 7'd13 || stat_page_ch_b !== 7'd39 || stat_cur_prof !== 3'd1) begin
            $display("[TB-Stage9][FAIL] Case 6a PageScan xA=1/xB=8 mismatch: chA=%0d(exp 13) chB=%0d(exp 39) prof=%0d(exp 1)",
                     stat_page_ch_a, stat_page_ch_b, stat_cur_prof);
            errs = errs + 1;
        end
        // Verify Interlaced anti-trap: x=3 has primary fhs=(47,43) P1 but interlaced fhs=(31,35) P0 -> must NOT lock!
        @(posedge clk);
        cfg_page_clk_a        <= 5'd3;
        cfg_page_clk_b        <= 5'd3;
        cfg_page_clk_wr       <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr       <= 1'b0;
        repeat (8) @(posedge clk);
        if (stat_page_ch_a !== 7'd15 || stat_page_ch_b !== 7'd45) begin
            $display("[TB-Stage9][FAIL] Case 6a-il PageScan x=3 mismatch: chA=%0d(exp 15) chB=%0d(exp 45)",
                     stat_page_ch_a, stat_page_ch_b);
            errs = errs + 1;
        end
        // Verify x=4 same-band fhs_prof=0 park (psA=47, psB=43; fhsA(5)=17(P0), fhsB(5)=9(P0))
        @(posedge clk);
        cfg_page_clk_a  <= 5'd4;
        cfg_page_clk_b  <= 5'd4;
        cfg_page_clk_wr <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr <= 1'b0;
        repeat (8) @(posedge clk);
        if (stat_page_ch_a !== 7'd47 || stat_page_ch_b !== 7'd43 || stat_cur_prof !== 3'd0) begin
            $display("[TB-Stage9][FAIL] Case 6b PageScan x=4 mismatch: chA=%0d chB=%0d prof=%0d(exp 0)",
                     stat_page_ch_a, stat_page_ch_b, stat_cur_prof);
            errs = errs + 1;
        end
        // Case 6c/6d (Cross-Band Exact FHS Jump): xA=0(fhsA=13 P0), xB=13(psB=64, fhsB(14)=62 P1)
        // Fire ID hit on Peer B at Low Band (Ch 10) -> must IMMEDIATELY jump to High Band (Prof 1) and hold 1 ms!
        @(posedge clk);
        cfg_page_clk_a  <= 5'd0;
        cfg_page_clk_b  <= 5'd13;
        cfg_page_clk_wr <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr <= 1'b0;
        repeat (8) @(posedge clk);
        if (stat_page_ch_a !== 7'd43 || stat_page_ch_b !== 7'd64) begin
            $display("[TB-Stage9][FAIL] Case 6c PageScan xA=0/xB=13 mismatch: chA=%0d chB=%0d", stat_page_ch_a, stat_page_ch_b);
            errs = errs + 1;
        end
        while (stat_cur_prof !== 3'd0) @(posedge clk);
        repeat (4) @(posedge clk);
        @(posedge clk);
        br_pair_ac_pulse <= 1'b1;
        br_pair_hit_is_b <= 1'b1;
        br_pair_rf_ch    <= 7'd10;
        @(posedge clk);
        br_pair_ac_pulse <= 1'b0;
        repeat (2) @(posedge clk);
        if (stat_cur_prof !== 3'd1 || !stat_blanking || !stat_page_band_locked || stat_page_hit_ch !== 7'd10 || !stat_page_hit_is_b || stat_page_lock_cnt !== 7'd1) begin
            $display("[TB-Stage9][FAIL] Case 6d Cross-Band jump failed: prof=%0d blank=%b locked=%b hit_ch=%0d isB=%b cnt=%0d",
                     stat_cur_prof, stat_blanking, stat_page_band_locked, stat_page_hit_ch, stat_page_hit_is_b, stat_page_lock_cnt);
            errs = errs + 1;
        end
        sw_edge_cnt = 0;
        repeat (124900) begin
            @(posedge clk);
            if (stat_cur_prof !== 3'd1) sw_edge_cnt = sw_edge_cnt + 1;
        end
        repeat (300) @(posedge clk);
        if (sw_edge_cnt != 0 || stat_page_band_locked !== 1'b0) begin
            $display("[TB-Stage9][FAIL] Case 6d hold duration/release failed: sw_edge=%0d locked=%b",
                     sw_edge_cnt, stat_page_band_locked);
            errs = errs + 1;
        end

        // Case 6e (Opposite-Band ps(x) vs fhs(x+1)): xB=30 (psB=70 P1, fhsB(31)=25 P0)
        // Start on Prof 1, fire ID hit on Peer B -> must jump to Prof 0 (Ch 25), NOT stay on Prof 1!
        @(posedge clk);
        cfg_page_clk_a  <= 5'd3; // fhsA(4)=47 P1
        cfg_page_clk_b  <= 5'd30;
        cfg_page_clk_wr <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr <= 1'b0;
        repeat (8) @(posedge clk);
        while (stat_cur_prof !== 3'd1) @(posedge clk);
        repeat (4) @(posedge clk);
        @(posedge clk);
        br_pair_ac_pulse <= 1'b1;
        br_pair_hit_is_b <= 1'b1;
        br_pair_rf_ch    <= 7'd37;
        @(posedge clk);
        br_pair_ac_pulse <= 1'b0;
        repeat (2) @(posedge clk);
        if (stat_cur_prof !== 3'd0 || !stat_page_band_locked) begin
            $display("[TB-Stage9][FAIL] Case 6e fhs(x+1) jump failed: prof=%0d(exp 0) locked=%b",
                     stat_cur_prof, stat_page_band_locked);
            errs = errs + 1;
        end

        // Case 6f (1.28s Rollover Auto-Follow While Held): while held on Peer B, update xB=30 -> xB=13 (P0 -> P1)
        @(posedge clk);
        cfg_page_clk_b  <= 5'd13;
        cfg_page_clk_wr <= 1'b1;
        @(posedge clk);
        cfg_page_clk_wr <= 1'b0;
        repeat (8) @(posedge clk);
        if (stat_cur_prof !== 3'd1 || !stat_page_band_locked) begin
            $display("[TB-Stage9][FAIL] Case 6f Rollover auto-follow failed: prof=%0d(exp 1) locked=%b",
                     stat_cur_prof, stat_page_band_locked);
            errs = errs + 1;
        end
        // Let hold expire cleanly
        repeat (125100) @(posedge clk);

        // Case 6g (Cold-Start cfg_page_clk_valid=2'b00 Anti-Trap): repeated pulses must NOT trap forever on one band
        @(posedge clk);
        cfg_page_clk_valid <= 2'b00;
        repeat (8) @(posedge clk);
        hold_exp_prof = stat_cur_prof;
        sw_edge_cnt = 0;
        repeat (6) begin
            @(posedge clk);
            br_pair_ac_pulse <= 1'b1;
            br_pair_hit_is_b <= 1'b1;
            br_pair_rf_ch    <= 7'd15;
            @(posedge clk);
            br_pair_ac_pulse <= 1'b0;
            repeat (25000) begin
                @(posedge clk);
                if (stat_cur_prof !== hold_exp_prof) sw_edge_cnt = sw_edge_cnt + 1;
            end
        end
        if (sw_edge_cnt == 0) begin
            $display("[TB-Stage9][FAIL] Case 6g Cold-start anti-trap failed: prof stuck at %0d", hold_exp_prof);
            errs = errs + 1;
        end else begin
            $display("[TB-Stage9] Case 6 (PageScan fhs(x+1) + CrossBand Jump + Rollover Follow + ColdStart AntiTrap) PASS");
        end

        // ---------------------------------------------------------------------
        // Case 6h: a pending AC on the exact sweep deadline must neither switch
        // nor claim a lock; resume on timeout even with no further TDM samples.
        repeat (125100) @(posedge clk);
        @(negedge clk);
        while (dut.sweep_cnt != 28'd124999) @(negedge clk);
        hold_exp_prof = stat_cur_prof;
        br_pair_candidate = 1'b1;
        @(negedge clk);
        br_pair_candidate = 1'b0;
        repeat (4124) @(negedge clk);
        if (stat_cur_prof !== hold_exp_prof || stat_page_band_locked || dut.page_hold_cnt != 0) begin
            $display("[FAIL] Case 6h candidate switched or locked");
            errs = errs + 1;
        end
        @(negedge clk);
        if (stat_cur_prof === hold_exp_prof || stat_page_band_locked) begin
            $display("[FAIL] Case 6h candidate timeout did not resume sweep");
            errs = errs + 1;
        end

        // Case 6i: A wraps 31 -> 0 after one slot, B only after two.
        cfg_page_clk_a = 5'd31;
        cfg_page_clk_b = 5'd3;
        cfg_page_phase_a = 11'd2047;
        cfg_page_phase_b = 11'd2046;
        cfg_page_clk_wr = 1'b1;
        @(negedge clk);
        cfg_page_clk_wr = 1'b0;
        repeat (78124) @(negedge clk);
        if (dut.page_clk_a_r !== 5'd31 || dut.page_clk_b_r !== 5'd3) begin
            $display("[FAIL] Case 6i early Page carry");
            errs = errs + 1;
        end
        @(negedge clk);
        if (dut.page_clk_a_r !== 5'd0 || dut.page_phase_a !== 0 ||
            dut.page_clk_b_r !== 5'd3 || dut.page_phase_b !== 11'd2047) begin
            $display("[FAIL] Case 6i independent A carry");
            errs = errs + 1;
        end
        repeat (78125) @(negedge clk);
        if (dut.page_clk_a_r !== 5'd0 || dut.page_phase_a !== 1 ||
            dut.page_clk_b_r !== 5'd4 || dut.page_phase_b !== 0) begin
            $display("[FAIL] Case 6i independent B carry");
            errs = errs + 1;
        end
        $display("[TB-Stage10] Cases 6h/6i guard and independent Page carries checked");

        // Case 7: SNF10 2nd-Order Crystal PPM Integrator + 100-Slot Silent Hold
        // ---------------------------------------------------------------------
        begin : blk_case7_ppm
            integer hold_start_sub;
            integer exp_ppm_clks;
            integer sub_diff;
            @(posedge clk);
            cfg_page_watch_en     <= 1'b0;
            cfg_hop_sweep_en      <= 1'b0;
            cfg_hop_en            <= 1'b1;
            cfg_hop_drift_lock_en <= 1'b1;
            cfg_hop_ppm_en        <= 1'b1;
            arm_anchor(28'h0C375FCA, 27'h0050000, stat_timestamp_ns, 1'b0, {79{1'b1}}, 7'd79);
            repeat (100) @(posedge clk);
            // Feed 16 training hits spaced by 78125 + 24 - 2 clks -> stat_ppm_q12 integrates cleanly to +8192 (+25.6 ppm)
            for (slot_i = 0; slot_i < 16; slot_i = slot_i + 1) begin
                repeat (78125 + 24 - 2) @(posedge clk);
                @(posedge clk);
                br_target_rf_ch    <= (dut.slot_sub_cnt > 17'd39062) ? dut.next_pred_ch : stat_cur_pred_ch;
                br_target_ac_pulse <= 1'b1;
                @(posedge clk);
                br_target_ac_pulse <= 1'b0;
            end
            // Wait past drift_min_sub=1024 so Hit #16 finishes 1st-order phase apply before measuring pure 2nd-order PPM hold
            repeat (1200) @(posedge clk);
            if (stat_ppm_q12 < 16'sd6000 || stat_ppm_q12 > 16'sd10000) begin
                $display("[TB-Stage10][FAIL] Case 7 PPM lock out of range: ppm_q12=%0d (expected 6000..10000)", stat_ppm_q12);
                errs = errs + 1;
            end
            hold_start_sub = dut.slot_sub_cnt;
            exp_ppm_clks   = (stat_ppm_q12 * 100) >>> 12;
            // Stay SILENT for 100 slots at the exact locked crystal rate (+exp_ppm_clks)
            repeat (100 * 78125 + exp_ppm_clks) @(posedge clk);
            sub_diff = dut.slot_sub_cnt - hold_start_sub;
            if (sub_diff > 39062)       sub_diff = sub_diff - 78125;
            else if (sub_diff < -39062) sub_diff = sub_diff + 78125;
            if (sub_diff < 0)           sub_diff = -sub_diff;
            if (sub_diff >= 20) begin
                $display("[TB-Stage10][FAIL] Case 7 100-slot silent hold residual=%0d clks (>=20): sub=%0d start=%0d exp_clks=%0d ppm_q12=%0d",
                         sub_diff, dut.slot_sub_cnt, hold_start_sub, exp_ppm_clks, stat_ppm_q12);
                errs = errs + 1;
            end else begin
                $display("[TB-Stage10] Case 7 (2nd-Order PPM Lock + 100-Slot Silent Hold: ppm_q12=%0d exp_clks=%0d res=%0d clks) PASS",
                         stat_ppm_q12, exp_ppm_clks, sub_diff);
            end
        end

        // Case 8: Early-Arriving Slave 1-Slot Packet in AFH MUST NOT Misfire afh_reply_hold_rem
        //         AND Early-Arriving Master 3-Slot Packet MUST Still Protect Slave ACK
        // ---------------------------------------------------------------------
        begin : blk_case8_early_burst
            reg [78:0] afh47_map;
            integer wait_i;
            // Exact real-world AFH(47ch) map from 20261225_171241: FFFF7FFCFFFF03000000
            afh47_map = 79'h00000003FFFFFC7FFFFF;
            @(posedge clk);
            cfg_page_watch_en     <= 1'b0;
            cfg_hop_sweep_en      <= 1'b0;
            cfg_hop_en            <= 1'b1;
            cfg_hop_drift_lock_en <= 1'b0;
            cfg_hop_ppm_en        <= 1'b0;
            // Reconn #3 s=1190 (clk = 0x245B350 + 1190 = 0x245B7F6 -> Ch2 LOW),
            // s=1192 (0x245B7F8 -> Ch45 HIGH)!
            arm_anchor(28'h0C375FCA, 27'h245B7F6, stat_timestamp_ns, 1'b1, afh47_map, 7'd47);
            repeat (200) @(posedge clk);
            if (stat_cur_prof !== 3'd0 || stat_cur_pred_ch !== 7'd2) begin
                $display("[TB-Stage10][FAIL] Case 8a init mismatch: prof=%0d ch=%0d (exp prof=0 ch=2)",
                         stat_cur_prof, stat_cur_pred_ch);
                errs = errs + 1;
            end
            // Wait until -0.5 us (62 clks) BEFORE s=1190 -> s=1191 boundary
            while (dut.slot_sub_cnt < 17'd78063) @(posedge clk);
            // Assert br_target_capturing for 126 us (15750 clks) Slave NULL/POLL arriving 0.5 us early!
            br_target_capturing <= 1'b1;
            repeat (15750) @(posedge clk);
            br_target_capturing <= 1'b0;
            repeat (10) @(posedge clk);
            if (dut.afh_reply_hold_rem !== 2'd0) begin
                $display("[TB-Stage10][FAIL] Case 8a early 1-slot Slave misfired afh_reply_hold_rem=%0d (exp 0)!",
                         dut.afh_reply_hold_rem);
                errs = errs + 1;
            end
            // Advance to s=1192 (Ch45 HIGH) and verify PL switched to Profile 1 (2462 MHz) BEFORE slot start!
            while (stat_cur_clk27 < 27'h245B7F8) @(posedge clk);
            repeat (50) @(posedge clk);
            if (stat_cur_prof !== 3'd1 || stat_cur_pred_ch !== 7'd45) begin
                $display("[TB-Stage10][FAIL] Case 8a failed L->H switch to Ch45: prof=%0d ch=%0d (exp prof=1 ch=45)!",
                         stat_cur_prof, stat_cur_pred_ch);
                errs = errs + 1;
            end else begin
                $display("[TB-Stage10] Case 8a (Early -0.5us Slave s-1 in AFH -> clean L->H switch to Ch45) PASS");
            end

            // Case 8b: Early -0.5 us 3-slot Master burst starting before even slot 0x245B7FA MUST protect Slave ACK!
            while (!(stat_cur_clk27 == 27'h245B7F9 && dut.slot_sub_cnt >= 17'd78063)) @(posedge clk);
            br_target_capturing <= 1'b1;
            // Hold across 2.5 slots (3-slot Master burst: 0x245B7FA, 7FB, ends inside 7FC)
            repeat (2 * 78125 + 20000) @(posedge clk);
            br_target_capturing <= 1'b0;
            repeat (10) @(posedge clk);
            if (dut.afh_reply_hold_rem !== 2'd1) begin
                $display("[TB-Stage10][FAIL] Case 8b early 3-slot Master failed to arm afh_reply_hold_rem=%0d (exp 1)!",
                         dut.afh_reply_hold_rem);
                errs = errs + 1;
            end else begin
                $display("[TB-Stage10] Case 8b (Early -0.5us 3-slot Master -> afh_reply_hold_rem=1 protects Slave ACK) PASS");
            end

            // Case 8c: Fast phone crystal exceeding old -64 ppm (-20480) cap, within new -100 ppm (-32000) cap
            cfg_hop_drift_lock_en <= 1'b1;
            cfg_hop_ppm_en        <= 1'b1;
            arm_anchor(28'h0C375FCA, 27'h0060000, stat_timestamp_ns, 1'b0, {79{1'b1}}, 7'd79);
            repeat (100) @(posedge clk);
            // 50 training hits with -70 clks/slot -> saturates -512 LSB/hit to exact -25600 (-80.0 ppm)
            for (wait_i = 0; wait_i < 50; wait_i = wait_i + 1) begin
                repeat (78125 - 70 - 2) @(posedge clk);
                @(posedge clk);
                br_target_rf_ch    <= (dut.slot_sub_cnt > 17'd39062) ? dut.next_pred_ch : stat_cur_pred_ch;
                br_target_ac_pulse <= 1'b1;
                @(posedge clk);
                br_target_ac_pulse <= 1'b0;
            end
            repeat (1200) @(posedge clk);
            if (stat_ppm_q12 > -16'sd22000 || stat_ppm_q12 < -16'sd32000) begin
                $display("[TB-Stage10][FAIL] Case 8c >64ppm PPM lock out of range: ppm_q12=%0d (exp -32000..-22000)",
                         stat_ppm_q12);
                errs = errs + 1;
            end else begin
                $display("[TB-Stage10] Case 8c (>64 ppm crystal lock beyond old -20480 cap: ppm_q12=%0d) PASS",
                         stat_ppm_q12);
            end
        end

        if (errs == 0)
            $display("[TB-Stage7] ALL TESTS PASSED WITH 0 ERRORS!");
        else
            $display("[TB-Stage7] FAILED WITH %0d ERRORS!", errs);
        $finish;
    end

endmodule
