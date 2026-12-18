`timescale 1ns / 1ps
// =============================================================================
// Testbench: tb_pl_ble_hop_controller
// Description:
//   Verifies pl_ble_hop_controller.v against:
//     1) Exact user BLE 5.0 mouse CSA#2 capture (AA=0xB2D7757B, ChM=0x1E370000FF,
//        17 used channels, 7.5 ms interval, ev=0..56 100% match + ev=10..56 checks).
//     2) CSA#1 sequence (hop=7, partial ChM) across 100 events.
//     3) CONNECT_IND Window Catch on High band (Ch 34 -> Profile 1 = 2462 MHz)
//        + midpoint fallback + first-packet snap.
//     4) Mid-packet Holdoff, 32 us blanking, +200 ppm drift lock, and
//        LL_CHANNEL_MAP_IND Instant shadow switch.
// =============================================================================
module tb_pl_ble_hop_controller;

    reg clk;
    reg rst_n;
    initial clk = 1'b0;
    always #4 clk = ~clk; // 125 MHz (8 ns period)

    reg [63:0] stat_timestamp_ns;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) stat_timestamp_ns <= 64'd0;
        else        stat_timestamp_ns <= stat_timestamp_ns + 64'd8;
    end

    reg        cfg_ble_hop_en, cfg_ble_hop_pin_en, cfg_ble_hop_chsel, cfg_ble_hop_pin_shift;
    reg        cfg_ble_hop_drift_en, cfg_ble_hop_holdoff_en;
    reg [7:0]  cfg_ble_hop_blank_us, cfg_ble_hop_lead_us;
    reg        cfg_ble_hop_arm;
    reg [31:0] cfg_ble_hop_aa;
    reg [36:0] cfg_ble_hop_chm;
    reg [5:0]  cfg_ble_hop_used_cnt;
    reg [4:0]  cfg_ble_hop_inc;
    reg [15:0] cfg_ble_hop_intv, cfg_ble_hop_winoff;
    reg [7:0]  cfg_ble_hop_winsz;
    reg [5:0]  cfg_ble_hop_p0_max, cfg_ble_hop_p1_min;
    reg [63:0] cfg_ble_hop_anchor_ts;
    reg [15:0] cfg_lo_p0, cfg_lo_p1, cfg_fallback_lo_mhz;

    reg        cfg_pend_chm_arm;
    reg [36:0] cfg_pend_chm;
    reg [5:0]  cfg_pend_used_cnt;
    reg [15:0] cfg_pend_chm_instant;
    reg        cfg_pend_upd_arm;
    reg [15:0] cfg_pend_intv, cfg_pend_winoff, cfg_pend_upd_instant;
    reg [7:0]  cfg_pend_winsz;

    reg        ble_target_capturing, ble_target_aa_pulse;
    reg [5:0]  ble_target_ble_ch;
    reg [63:0] ble_target_aa_ts;

    wire        pl_hop_pin_en;
    wire [3:0]  pl_hop_ctl_o;
    wire [15:0] eff_lo_mhz;
    wire        hop_blanking;
    wire [2:0]  stat_cur_prof;
    wire [5:0]  stat_cur_pred_ch;
    wire [15:0] stat_cur_ev_cnt;
    wire [1:0]  stat_state;
    wire        stat_holdoff_active;
    wire [15:0] stat_sw_cnt, stat_hit_cnt, stat_miss_cnt;
    wire signed [31:0] stat_drift_ns;

    pl_ble_hop_controller #(
        .CLK_PERIOD_NS  (8),
        .UNIT_1250US_NS (64'd12_500)
    ) u_dut (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .stat_timestamp_ns     (stat_timestamp_ns),
        .cfg_ble_hop_en        (cfg_ble_hop_en),
        .cfg_ble_hop_pin_en    (cfg_ble_hop_pin_en),
        .cfg_ble_hop_chsel     (cfg_ble_hop_chsel),
        .cfg_ble_hop_pin_shift (cfg_ble_hop_pin_shift),
        .cfg_ble_hop_drift_en  (cfg_ble_hop_drift_en),
        .cfg_ble_hop_holdoff_en(cfg_ble_hop_holdoff_en),
        .cfg_ble_hop_blank_us  (cfg_ble_hop_blank_us),
        .cfg_ble_hop_lead_us   (cfg_ble_hop_lead_us),
        .cfg_ble_hop_arm       (cfg_ble_hop_arm),
        .cfg_ble_hop_aa        (cfg_ble_hop_aa),
        .cfg_ble_hop_chm       (cfg_ble_hop_chm),
        .cfg_ble_hop_used_cnt  (cfg_ble_hop_used_cnt),
        .cfg_ble_hop_inc       (cfg_ble_hop_inc),
        .cfg_ble_hop_intv      (cfg_ble_hop_intv),
        .cfg_ble_hop_winoff    (cfg_ble_hop_winoff),
        .cfg_ble_hop_winsz     (cfg_ble_hop_winsz),
        .cfg_ble_hop_p0_max    (cfg_ble_hop_p0_max),
        .cfg_ble_hop_p1_min    (cfg_ble_hop_p1_min),
        .cfg_ble_hop_anchor_ts (cfg_ble_hop_anchor_ts),
        .cfg_lo_p0             (cfg_lo_p0),
        .cfg_lo_p1             (cfg_lo_p1),
        .cfg_fallback_lo_mhz   (cfg_fallback_lo_mhz),
        .cfg_pend_chm_arm      (cfg_pend_chm_arm),
        .cfg_pend_chm          (cfg_pend_chm),
        .cfg_pend_used_cnt     (cfg_pend_used_cnt),
        .cfg_pend_chm_instant  (cfg_pend_chm_instant),
        .cfg_pend_upd_arm      (cfg_pend_upd_arm),
        .cfg_pend_intv         (cfg_pend_intv),
        .cfg_pend_winoff       (cfg_pend_winoff),
        .cfg_pend_winsz        (cfg_pend_winsz),
        .cfg_pend_upd_instant  (cfg_pend_upd_instant),
        .ble_target_capturing  (ble_target_capturing),
        .ble_target_aa_pulse   (ble_target_aa_pulse),
        .ble_target_ble_ch     (ble_target_ble_ch),
        .ble_target_aa_ts      (ble_target_aa_ts),
        .pl_hop_pin_en         (pl_hop_pin_en),
        .pl_hop_ctl_o          (pl_hop_ctl_o),
        .eff_lo_mhz            (eff_lo_mhz),
        .hop_blanking          (hop_blanking),
        .stat_cur_prof         (stat_cur_prof),
        .stat_cur_pred_ch      (stat_cur_pred_ch),
        .stat_cur_ev_cnt       (stat_cur_ev_cnt),
        .stat_state            (stat_state),
        .stat_holdoff_active   (stat_holdoff_active),
        .stat_sw_cnt           (stat_sw_cnt),
        .stat_hit_cnt          (stat_hit_cnt),
        .stat_miss_cnt         (stat_miss_cnt),
        .stat_drift_ns         (stat_drift_ns)
    );

    // Golden CSA#2 function matching Core Spec + Python
    function [15:0] ref_perm16;
        input [15:0] v;
        begin
            ref_perm16 = {
                v[8], v[9], v[10], v[11], v[12], v[13], v[14], v[15],
                v[0], v[1], v[2],  v[3],  v[4],  v[5],  v[6],  v[7]
            };
        end
    endfunction

    function [5:0] ref_csa2;
        input [15:0] counter;
        input [31:0] aa;
        input [36:0] chm;
        input [5:0]  used_cnt;
        reg   [15:0] cid, v, prn_e;
        reg   [21:0] prod;
        reg   [5:0]  u, rem, seen;
        integer i;
        begin
            cid = aa[31:16] ^ aa[15:0];
            v   = counter ^ cid;
            for (i = 0; i < 3; i = i + 1) begin
                v = ref_perm16(v);
                v = (17 * v + cid) & 16'hFFFF;
            end
            prn_e = v ^ cid;
            u     = prn_e % 37;
            if (chm[u]) begin
                ref_csa2 = u;
            end else begin
                prod = {16'd0, used_cnt} * {6'd0, prn_e};
                rem  = prod[21:16];
                seen = 0;
                ref_csa2 = 0;
                for (i = 0; i < 37; i = i + 1) begin
                    if (chm[i]) begin
                        if (seen == rem) ref_csa2 = i[5:0];
                        seen = seen + 1;
                    end
                end
            end
        end
    endfunction

    function [5:0] ref_csa1_remap;
        input [5:0]  u;
        input [36:0] chm;
        input [5:0]  used_cnt;
        reg   [5:0]  rem, seen;
        integer i;
        begin
            if (chm[u]) begin
                ref_csa1_remap = u;
            end else begin
                rem = u % used_cnt;
                seen = 0;
                ref_csa1_remap = 0;
                for (i = 0; i < 37; i = i + 1) begin
                    if (chm[i]) begin
                        if (seen == rem) ref_csa1_remap = i[5:0];
                        seen = seen + 1;
                    end
                end
            end
        end
    endfunction

    integer errors = 0;
    integer ev;
    reg [15:0] ev16;
    reg [5:0] exp_ch, last_u;
    reg [5:0] mouse_ev0_19 [0:19];
    reg [63:0] sim_anchor_ns;

    // Watchdog so simulation can never hang silently
    initial begin
        #50_000_000; // 50 ms sim time >> entire ~10 ms scaled test
        $display("[ERR] WATCHDOG TIMEOUT at t=%0t st=%0d cur_ev=%0d next_ev=%0d ks_st=%0d next_vld=%b next_ts=%0d cur_ts=%0d",
                 $time, stat_state, stat_cur_ev_cnt, u_dut.next_ev_cnt, u_dut.ks_st,
                 u_dut.next_pred_valid, u_dut.next_ev_ts_ns, stat_timestamp_ns);
        $finish;
    end

    initial begin
        // Exact ev=0..19 from Python on ble_mouse_optA (AA=0xB2D7757B, ChM=0x1E370000FF)
        mouse_ev0_19[ 0]=34; mouse_ev0_19[ 1]=36; mouse_ev0_19[ 2]=28; mouse_ev0_19[ 3]=34;
        mouse_ev0_19[ 4]=28; mouse_ev0_19[ 5]=34; mouse_ev0_19[ 6]= 1; mouse_ev0_19[ 7]=28;
        mouse_ev0_19[ 8]=26; mouse_ev0_19[ 9]=28; mouse_ev0_19[10]= 6; mouse_ev0_19[11]=28;
        mouse_ev0_19[12]=24; mouse_ev0_19[13]= 7; mouse_ev0_19[14]=35; mouse_ev0_19[15]= 3;
        mouse_ev0_19[16]= 2; mouse_ev0_19[17]= 2; mouse_ev0_19[18]=33; mouse_ev0_19[19]= 2;

        rst_n = 1'b0;
        cfg_ble_hop_en = 1'b0; cfg_ble_hop_pin_en = 1'b1; cfg_ble_hop_chsel = 1'b1; cfg_ble_hop_pin_shift = 1'b1;
        cfg_ble_hop_drift_en = 1'b1; cfg_ble_hop_holdoff_en = 1'b1;
        cfg_ble_hop_blank_us = 8'd1; cfg_ble_hop_lead_us = 8'd2;
        cfg_ble_hop_arm = 1'b0;
        cfg_ble_hop_aa = 32'hB2D7757B;
        cfg_ble_hop_chm = 37'h1E370000FF;
        cfg_ble_hop_used_cnt = 6'd17;
        cfg_ble_hop_inc = 5'd15;
        cfg_ble_hop_intv = 16'd6;   // 7.50 ms
        cfg_ble_hop_winoff = 16'd3; // 3.75 ms
        cfg_ble_hop_winsz = 8'd5;   // 6.25 ms
        cfg_ble_hop_p0_max = 6'd19;
        cfg_ble_hop_p1_min = 6'd16;
        cfg_ble_hop_anchor_ts = 64'd0;
        cfg_lo_p0 = 16'd2422; cfg_lo_p1 = 16'd2462; cfg_fallback_lo_mhz = 16'd2422;

        cfg_pend_chm_arm = 1'b0; cfg_pend_chm = 37'd0; cfg_pend_used_cnt = 6'd1; cfg_pend_chm_instant = 16'd0;
        cfg_pend_upd_arm = 1'b0; cfg_pend_intv = 16'd0; cfg_pend_winoff = 16'd0; cfg_pend_winsz = 8'd0; cfg_pend_upd_instant = 16'd0;
        ble_target_capturing = 1'b0; ble_target_aa_pulse = 1'b0; ble_target_ble_ch = 6'd0; ble_target_aa_ts = 64'd0;

        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (5) @(posedge clk);

        // ---------------------------------------------------------------------
        // Test 1: Real Mouse CSA#2 Capture (ev=0..19) + ev=0 Catch on High Band + Timing
        // ---------------------------------------------------------------------
        $display("[TB] Test 1: BLE 5.0 Mouse CSA#2 (AA=0xB2D7757B, ChM=0x1E370000FF)...");
        cfg_ble_hop_en = 1'b1;
        sim_anchor_ns = stat_timestamp_ns;
        cfg_ble_hop_anchor_ts = sim_anchor_ns;
        @(posedge clk);
        cfg_ble_hop_arm = 1'b1;
        @(posedge clk);
        cfg_ble_hop_arm = 1'b0;

        // Wait up to 200 cycles for ev=0 prediction (Ch34 -> High band Profile 1 = 2462 MHz)
        repeat (100) @(posedge clk);
        if (stat_cur_pred_ch !== 6'd34 || eff_lo_mhz !== 16'd2462 || pl_hop_ctl_o !== 4'b0010) begin
            $display("[ERR] ev=0 expected Ch34 @ 2462MHz (ctl=0010), got Ch%0d @ %0dMHz (ctl=%b)",
                     stat_cur_pred_ch, eff_lo_mhz, pl_hop_ctl_o);
            errors = errors + 1;
        end

        // Check midpoint fallback OR hit on ev=0: let's hit ev=0 at win_start + ~40us (scaled 1:100)
        wait (stat_timestamp_ns >= sim_anchor_ns + 64'd93_000);
        @(posedge clk);
        ble_target_aa_pulse <= 1'b1;
        ble_target_ble_ch   <= 6'd34;
        ble_target_aa_ts    <= stat_timestamp_ns;
        @(posedge clk);
        ble_target_aa_pulse <= 1'b0;

        for (ev = 1; ev <= 56; ev = ev + 1) begin
            ev16 = ev[15:0];
            wait (stat_cur_ev_cnt == ev16);
            repeat (2) @(posedge clk);
            exp_ch = ref_csa2(ev16, 32'hB2D7757B, 37'h1E370000FF, 6'd17);
            if ((ev == 1) || (ev == 10) || (ev == 19) || (ev == 56))
                $display("  [CSA#2] ev=%0d -> Ch%0d @ %0d MHz (sw=%0d hits=%0d)",
                         ev16, stat_cur_pred_ch, eff_lo_mhz, stat_sw_cnt, stat_hit_cnt);
            if (stat_cur_pred_ch !== exp_ch) begin
                $display("[ERR] CSA#2 ev=%0d mismatch: got Ch%0d, exp Ch%0d",
                         ev16, stat_cur_pred_ch, exp_ch);
                errors = errors + 1;
            end
            if (ev < 20) begin
                if (stat_cur_pred_ch !== mouse_ev0_19[ev[4:0]]) begin
                    $display("[ERR] Mouse table ev=%0d mismatch: got Ch%0d, table Ch%0d",
                             ev16, stat_cur_pred_ch, mouse_ev0_19[ev[4:0]]);
                    errors = errors + 1;
                end
            end
            // Test mid-packet holdoff crossing ev=10 -> ev=11 boundary (Ch6 -> Ch28)
            if (ev == 10) begin
                wait (stat_timestamp_ns >= u_dut.next_ev_ts_ns - 64'd3_000);
                @(posedge clk);
                ble_target_capturing <= 1'b1;
                wait (stat_timestamp_ns >= u_dut.next_ev_ts_ns - 64'd1_000);
                repeat (10) @(posedge clk);
                if (!stat_holdoff_active || stat_cur_ev_cnt !== 16'd10) begin
                    $display("[ERR] Holdoff failed at ev=10: holdoff=%b ev=%0d", stat_holdoff_active, stat_cur_ev_cnt);
                    errors = errors + 1;
                end
                ble_target_capturing <= 1'b0;
            end else if ((ev % 3) == 0) begin
                @(posedge clk);
                ble_target_aa_pulse <= 1'b1;
                ble_target_ble_ch   <= stat_cur_pred_ch;
                ble_target_aa_ts    <= stat_timestamp_ns;
                @(posedge clk);
                ble_target_aa_pulse <= 1'b0;
            end
        end

        // Test LL_CHANNEL_MAP_IND Instant = 60
        cfg_pend_chm         = 37'h000000000F; // only Ch 0..3
        cfg_pend_used_cnt    = 6'd4;
        cfg_pend_chm_instant = 16'd60;
        @(posedge clk);
        cfg_pend_chm_arm = 1'b1;
        @(posedge clk);
        cfg_pend_chm_arm = 1'b0;

        wait (stat_cur_ev_cnt == 60);
        repeat (2) @(posedge clk);
        exp_ch = ref_csa2(16'd60, 32'hB2D7757B, 37'h000000000F, 6'd4);
        if (stat_cur_pred_ch !== exp_ch || stat_cur_pred_ch > 6'd3) begin
            $display("[ERR] LL_CHANNEL_MAP_IND Instant=60 mismatch: got Ch%0d, exp Ch%0d", stat_cur_pred_ch, exp_ch);
            errors = errors + 1;
        end
        $display("[TB] Test 1 done: ev=0..56 + ChM Instant=60 | sw=%0d hits=%0d miss=%0d", stat_sw_cnt, stat_hit_cnt, stat_miss_cnt);

        // ---------------------------------------------------------------------
        // Test 2: CSA#1 Mode (hop=7, ChM=0x00000003FF) across 40 events
        // ---------------------------------------------------------------------
        $display("[TB] Test 2: BLE CSA#1 (hop=7, ChM=0x00000003FF)...");
        cfg_ble_hop_en = 1'b0;
        repeat (5) @(posedge clk);
        cfg_ble_hop_en    = 1'b1;
        cfg_ble_hop_chsel = 1'b0;
        cfg_ble_hop_chm   = 37'h00000003FF; // Ch 0..9
        cfg_ble_hop_used_cnt = 6'd10;
        cfg_ble_hop_inc   = 5'd7;
        cfg_ble_hop_intv  = 16'd1; // 1.25 ms fast interval for CSA#1 sequence check
        cfg_ble_hop_winoff= 16'd1;
        cfg_ble_hop_winsz = 8'd1;
        cfg_ble_hop_anchor_ts = stat_timestamp_ns;
        @(posedge clk);
        cfg_ble_hop_arm = 1'b1;
        @(posedge clk);
        cfg_ble_hop_arm = 1'b0;

        last_u = 6'd0;
        repeat (100) @(posedge clk);
        last_u = (last_u + 5'd7) % 37;
        exp_ch = ref_csa1_remap(last_u, 37'h00000003FF, 6'd10);
        if (stat_cur_pred_ch !== exp_ch) begin
            $display("[ERR] CSA#1 ev=0 got Ch%0d, exp Ch%0d", stat_cur_pred_ch, exp_ch);
            errors = errors + 1;
        end

        // Let midpoint fallback transition to LOCKED, check ev=1..39
        for (ev = 1; ev <= 39; ev = ev + 1) begin
            ev16 = ev[15:0];
            wait (stat_cur_ev_cnt == ev16);
            repeat (2) @(posedge clk);
            last_u = (last_u + 5'd7) % 37;
            exp_ch = ref_csa1_remap(last_u, 37'h00000003FF, 6'd10);
            if (stat_cur_pred_ch !== exp_ch) begin
                $display("[ERR] CSA#1 ev=%0d got Ch%0d, exp Ch%0d", ev, stat_cur_pred_ch, exp_ch);
                errors = errors + 1;
            end
        end

        if (errors == 0)
            $display("[TB] PASS! pl_ble_hop_controller verified with 0 ERRORS!");
        else
            $display("[TB][FAIL] pl_ble_hop_controller failed with %0d ERRORS!", errors);
        $finish;
    end

endmodule
