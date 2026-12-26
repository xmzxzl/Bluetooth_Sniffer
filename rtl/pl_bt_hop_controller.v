`timescale 1ns / 1ps
// =============================================================================
// Module: pl_bt_hop_controller
// Description:
//   [Stage 7 - Hardware-Timed Single-Board 79-Ch Classic BR/EDR Hop Controller]
//   Takes over AD9361 RX Fast-Lock Pin Control (`CTRL_IN[3:1]` / `gpio_ctl[3:0]`)
//   with +/-8 ns (125 MHz) hardware determinism, 0 DSP48E1, 0 BRAM:
//     - Exact 625 us slot counter: 625,000 ns / 8 ns = 78,125 clks (exact int!)
//     - Hardware Anchor Alignment (64-bit delta_ns / 625000 restoring divider)
//     - Core Spec Vol 2 Part B Section 2.6 `perm5` + 79-ch / AFH remap FSM
//     - Instant-scheduled shadow AFH bitmap (`LMP_set_AFH` instant)
//     - 2-Profile hysteresis (2422 MHz Ch 0..41 <-> 2462 MHz Ch 40..78)
//     - Multi-Slot Holdoff (`br_target_capturing`) + AFH odd-slot reply hold
//       so 3-DH3 / 3-DH5 / 2-EV3 bursts and Slave ACKs are never cut mid-air
//     - 32 us VCO-settle blanking + atomic `eff_lo_mhz` update
//     - Closed-loop +/-8 us/packet crystal drift lock + hit/miss telemetry
// =============================================================================
module pl_bt_hop_controller #(
    parameter integer CLK_PERIOD_NS  = 8,
    parameter integer SLOT_CLKS      = 78125,     // 625,000 ns / 8 ns = 78,125 exact
    parameter integer PAGE_TICK_CLKS = 160000000  // 1.28 s / 8 ns = 160,000,000 clks
) (
    input  wire        clk,
    input  wire        rst_n,

    // Shared free-running 8 ns timestamp from u_framer
    input  wire [63:0] stat_timestamp_ns,

    // Control inputs from pfb_sniffer_ctrl_axilite
    input  wire        cfg_hop_en,
    input  wire        cfg_hop_pin_en,
    input  wire        cfg_hop_afh_en,
    input  wire        cfg_hop_pin_shift,     // 1 = CTRL_IN[3:1] (ADI silicon errata), 0 = CTRL_IN[2:0]
    input  wire        cfg_hop_sweep_en,
    input  wire        cfg_hop_drift_lock_en,
    input  wire        cfg_hop_ppm_en,        // 1=2nd-order crystal ppm integrator ("SNF10")
    input  wire        cfg_hop_holdoff_en,
    input  wire        cfg_hop_target_only,
    input  wire [2:0]  cfg_hop_force_prof,
    input  wire [7:0]  cfg_hop_blank_us,
    input  wire [7:0]  cfg_hop_lead_us,
    input  wire [27:0] cfg_hop_uap_lap,       // {UAP[3:0], LAP[23:0]}
    input  wire [15:0] cfg_hop_lo_p0,         // default 2422
    input  wire [15:0] cfg_hop_lo_p1,         // default 2462
    input  wire [6:0]  cfg_hop_p0_hyst_max,   // default 41
    input  wire [6:0]  cfg_hop_p1_hyst_min,   // default 40
    input  wire [15:0] cfg_hop_sweep_dwell_ms,// default 250
    input  wire [15:0] cfg_fallback_lo_mhz,   // cfg_lo_mhz from 0x00 when pin_en=0

    // Anchor load & AFH bitmap control
    input  wire        cfg_anchor_arm,        // 1-cycle pulse
    input  wire [26:0] cfg_anchor_clk27,
    input  wire [63:0] cfg_anchor_ts_ns,
    input  wire        cfg_afh_map_wr,        // 1-cycle pulse on immediate AFH map write
    input  wire [78:0] cfg_afh_bitmap,
    input  wire [6:0]  cfg_afh_used_cnt,
    input  wire        cfg_afh_pend_arm,      // 1-cycle pulse
    input  wire        cfg_afh_pend_en,
    input  wire [26:0] cfg_afh_instant,
    input  wire [78:0] cfg_afh_pend_bitmap,
    input  wire [6:0]  cfg_afh_pend_used_cnt,

    // Real-time feedback from tdm_bredr_sync_framer
    input  wire        br_target_capturing,
    input  wire        br_target_ac_pulse,
    input  wire [6:0]  br_target_rf_ch,

    // Stage 9 Dual-MAC Page Watch ("SNF9")
    input  wire        cfg_page_watch_en,
    input  wire        cfg_page_clk_wr,
    input  wire [1:0]  cfg_page_clk_valid,
    input  wire [4:0]  cfg_page_clk_a,
    input  wire [4:0]  cfg_page_clk_b,
    input  wire [10:0] cfg_page_phase_a,
    input  wire [10:0] cfg_page_phase_b,
    input  wire [7:0]  cfg_page_hold_ms,
    input  wire [27:0] cfg_page_peer_uap_lap,
    input  wire        br_pair_candidate, // registered AC allocation, not yet an ID
    input  wire        br_pair_ac_pulse,  // registered ID confirmation
    input  wire        br_pair_hit_is_b,
    input  wire [6:0]  br_pair_rf_ch,

    output reg  [6:0]  stat_page_ch_a,
    output reg  [6:0]  stat_page_ch_b,
    output reg         stat_page_band_locked,
    output reg  [6:0]  stat_page_hit_ch,
    output reg         stat_page_hit_is_b,
    output reg  [6:0]  stat_page_lock_cnt,

    // Hardware pin outputs + Framer gating
    output reg         pl_hop_pin_en,
    output reg  [3:0]  pl_hop_ctl_o,
    output reg  [15:0] eff_lo_mhz,
    output reg         hop_blanking,
    output reg         eff_target_only,

    // Telemetry outputs
    output reg  [2:0]  stat_cur_prof,
    output wire        stat_blanking,
    output reg         stat_holdoff_active,
    output reg  [6:0]  stat_cur_pred_ch,
    output wire [15:0] stat_eff_lo_mhz,
    output reg  [26:0] stat_cur_clk27,
    output reg         stat_locked,
    output reg  [31:0] stat_sw_cnt,
    output reg  [31:0] stat_hold_cnt,
    output reg  [15:0] stat_hit_cnt,
    output reg  [15:0] stat_miss_cnt,
    output reg signed [31:0] stat_drift_ns,
    output reg signed [15:0] stat_ppm_q12
);

    localparam integer CLKS_PER_US  = 1000 / CLK_PERIOD_NS; // 125
    localparam integer AC_OFFSET_US = 68; // 4 us preamble + 64 us sync word

    // -------------------------------------------------------------------------
    // Bluetooth Core Spec Vol 2 Part B Section 2.6: `perm5_bt`
    // Exact bit-for-bit match to pfb_hop_tracker.c / bt_classic_hop_tracker.py
    // -------------------------------------------------------------------------
    function [4:0] bfly;
        input [4:0] z_in;
        input       ctrl;
        input [2:0] a;
        input [2:0] b;
        reg   [4:0] z_out;
        begin
            z_out = z_in;
            if (ctrl && (z_in[a] ^ z_in[b])) begin
                z_out[a] = ~z_in[a];
                z_out[b] = ~z_in[b];
            end
            bfly = z_out;
        end
    endfunction

    function [4:0] perm5_bt;
        input [4:0]  z_in;
        input [13:0] p_ctrl;
        reg   [4:0]  z;
        begin
            z = z_in;
            z = bfly(z, p_ctrl[13], 3'd1, 3'd2);
            z = bfly(z, p_ctrl[12], 3'd0, 3'd3);
            z = bfly(z, p_ctrl[11], 3'd1, 3'd3);
            z = bfly(z, p_ctrl[10], 3'd2, 3'd4);
            z = bfly(z, p_ctrl[ 9], 3'd0, 3'd3);
            z = bfly(z, p_ctrl[ 8], 3'd1, 3'd4);
            z = bfly(z, p_ctrl[ 7], 3'd3, 3'd4);
            z = bfly(z, p_ctrl[ 6], 3'd0, 3'd2);
            z = bfly(z, p_ctrl[ 5], 3'd1, 3'd3);
            z = bfly(z, p_ctrl[ 4], 3'd0, 3'd4);
            z = bfly(z, p_ctrl[ 3], 3'd3, 3'd4);
            z = bfly(z, p_ctrl[ 2], 3'd1, 3'd2);
            z = bfly(z, p_ctrl[ 1], 3'd2, 3'd3);
            z = bfly(z, p_ctrl[ 0], 3'd0, 3'd1);
            perm5_bt = z;
        end
    endfunction

    function [6:0] bank79_ch;
        input [6:0] idx;
        begin
            if (idx < 7'd40)
                bank79_ch = {idx[5:0], 1'b0};
            else
                bank79_ch = {idx[5:0] - 6'd40, 1'b0} + 7'd1;
        end
    endfunction

    function [6:0] mod79_9bit;
        input [8:0] v;
        begin
            if (v >= 9'd237)      mod79_9bit = v - 9'd237;
            else if (v >= 9'd158) mod79_9bit = v - 9'd158;
            else if (v >= 9'd79)  mod79_9bit = v - 9'd79;
            else                  mod79_9bit = v[6:0];
        end
    endfunction

    function [2:0] select_prof;
        input [2:0] cur_p;
        input [6:0] rf_ch;
        input [6:0] p0_max;
        input [6:0] p1_min;
        begin
            if (cur_p == 3'd0)
                select_prof = (rf_ch <= p0_max) ? 3'd0 : 3'd1;
            else
                select_prof = (rf_ch >= p1_min) ? 3'd1 : 3'd0;
        end
    endfunction

    // Core Spec Vol 2 Part B Section 2.6 Table 2.2 Page Scan helper functions
    function [4:0] page_scan_z;
        input [27:0] uap_lap;
        input [4:0]  x5;
        reg [4:0]  a_v, s1, s2, c_v;
        reg [3:0]  b_v;
        reg [8:0]  d_v;
        begin
            a_v = uap_lap[27:23];
            b_v = uap_lap[22:19];
            c_v = {uap_lap[8], uap_lap[6], uap_lap[4], uap_lap[2], uap_lap[0]};
            d_v = uap_lap[18:10];
            s1  = x5 + a_v;
            s2  = s1 ^ {1'b0, b_v};
            page_scan_z = perm5_bt(s2, {c_v, d_v});
        end
    endfunction

    function [6:0] page_scan_e;
        input [27:0] uap_lap;
        begin
            page_scan_e = {uap_lap[13], uap_lap[11], uap_lap[9],
                           uap_lap[7],  uap_lap[5],  uap_lap[3], uap_lap[1]};
        end
    endfunction

    // -------------------------------------------------------------------------
    // Active & Pending AFH State
    // -------------------------------------------------------------------------
    reg        act_afh_en;
    reg [78:0] act_afh_bitmap;
    reg [6:0]  act_afh_used_cnt;

    reg        pend_valid;
    reg        pend_afh_en;
    reg [26:0] pend_instant;
    reg [78:0] pend_bitmap;
    reg [6:0]  pend_used_cnt;

    // -------------------------------------------------------------------------
    // Anchor Alignment Divider FSM (64-bit delta_ns / 625000)
    // -------------------------------------------------------------------------
    localparam [1:0] AL_IDLE = 2'd0;
    localparam [1:0] AL_DIV  = 2'd1;
    localparam [1:0] AL_DONE = 2'd2;

    reg [1:0]  al_st;
    reg [63:0] al_dividend;
    reg [20:0] al_rem;
    reg [26:0] al_quot;
    reg [6:0]  al_cnt;
    reg [16:0] al_elapsed;
    reg [26:0] al_base_clk;
    reg        al_commit_pulse;
    reg [26:0] al_commit_clk;
    reg [16:0] al_commit_sub;

    // -------------------------------------------------------------------------
    // Core Spec Hop Kernel FSM
    // -------------------------------------------------------------------------
    localparam [2:0] K_IDLE     = 3'd0;
    localparam [2:0] K_MOD_F    = 3'd1;
    localparam [2:0] K_IDX79    = 3'd2;
    localparam [2:0] K_MOD_FP   = 3'd3;
    localparam [2:0] K_MOD_IU   = 3'd4;
    localparam [2:0] K_SCAN_AFH = 3'd5;
    localparam [2:0] K_SUM79    = 3'd6;

    reg [2:0]  k_st;
    reg [1:0]  k_req_kind; // 2'd0=cur, 2'd1=next
    reg [4:0]  k_z;
    reg [6:0]  k_e_val;
    reg        k_y1;
    reg [20:0] k_clk27_7;
    reg [24:0] k_mod_val;
    reg [6:0]  k_mod_rem;
    reg [6:0]  k_mod_den;
    reg [4:0]  k_mod_cnt;
    reg [6:0]  k_f_val;
    reg [6:0]  k_ch79;
    reg [6:0]  k_idx_u;
    reg [6:0]  k_scan_i;
    reg [6:0]  k_match_cnt;

    reg        k_done;
    reg [1:0]  k_done_kind;
    reg [6:0]  k_done_ch;

    // Combinational Stage A for Hop Kernel launch
    reg        k_start_pulse;
    reg [1:0]  k_start_kind;
    reg [26:0] k_start_clk;

    wire        st_clk1     = act_afh_en ? 1'b0 : k_start_clk[0];
    wire [4:0]  st_clk6_2   = k_start_clk[5:1];
    wire [8:0]  st_clk15_7  = k_start_clk[14:6];
    wire [4:0]  st_clk20_16 = k_start_clk[19:15];
    wire [4:0]  st_clk25_21 = k_start_clk[24:20];
    wire [20:0] st_clk27_7  = k_start_clk[26:6];

    wire [4:0]  st_a_val  = cfg_hop_uap_lap[27:23] ^ st_clk25_21;
    wire [3:0]  st_b_val  = cfg_hop_uap_lap[22:19];
    wire [4:0]  st_c_addr = {cfg_hop_uap_lap[8], cfg_hop_uap_lap[6], cfg_hop_uap_lap[4],
                             cfg_hop_uap_lap[2], cfg_hop_uap_lap[0]};
    wire [4:0]  st_c_val  = st_c_addr ^ st_clk20_16;
    wire [8:0]  st_d_val  = cfg_hop_uap_lap[18:10] ^ st_clk15_7;
    wire [6:0]  st_e_val  = {cfg_hop_uap_lap[13], cfg_hop_uap_lap[11], cfg_hop_uap_lap[9],
                             cfg_hop_uap_lap[7],  cfg_hop_uap_lap[5],  cfg_hop_uap_lap[3],
                             cfg_hop_uap_lap[1]};
    wire [4:0]  st_s1     = st_clk6_2 + st_a_val;
    wire [4:0]  st_s2     = st_s1 ^ {1'b0, st_b_val};
    wire [4:0]  st_c_eff  = st_clk1 ? (st_c_val ^ 5'h1F) : st_c_val;
    wire [13:0] st_p_ctrl = {st_c_eff, st_d_val};
    wire [4:0]  st_z      = perm5_bt(st_s2, st_p_ctrl);

    wire [7:0] mod_shift_sub = {k_mod_rem[6:0], k_mod_val[24]} - {1'b0, k_mod_den};
    wire [7:0] sum79_w       = {3'd0, k_z} + {1'b0, k_e_val} + {1'b0, k_f_val} + (k_y1 ? 8'd32 : 8'd0);
    // Max sum: 31 + 127 + 78 + 32 = 268 -> needs 9 bits!
    wire [8:0] sum79_full    = {4'd0, k_z} + {2'd0, k_e_val} + {2'd0, k_f_val} + (k_y1 ? 9'd32 : 9'd0);
    wire [8:0] sum_u_full    = {4'd0, k_z} + {2'd0, k_e_val} + {2'd0, k_mod_rem} + (k_y1 ? 9'd32 : 9'd0);
    wire [6:0] idx79_w       = mod79_9bit(sum79_full);
    wire [6:0] ch79_w        = bank79_ch(idx79_w);
    wire [6:0] scan_ch_w     = bank79_ch(k_scan_i);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            k_st        <= K_IDLE;
            k_req_kind  <= 2'd0;
            k_z         <= 5'd0;
            k_e_val     <= 7'd0;
            k_y1        <= 1'b0;
            k_clk27_7   <= 21'd0;
            k_mod_val   <= 25'd0;
            k_mod_rem   <= 7'd0;
            k_mod_den   <= 7'd79;
            k_mod_cnt   <= 5'd0;
            k_f_val     <= 7'd0;
            k_ch79      <= 7'd0;
            k_idx_u     <= 7'd0;
            k_scan_i    <= 7'd0;
            k_match_cnt <= 7'd0;
            k_done      <= 1'b0;
            k_done_kind <= 2'd0;
            k_done_ch   <= 7'd0;
        end else begin
            k_done <= 1'b0;

            if (k_start_pulse) begin
                k_req_kind <= k_start_kind;
                k_z        <= st_z;
                k_e_val    <= st_e_val;
                k_y1       <= st_clk1;
                k_clk27_7  <= st_clk27_7;
                k_mod_val  <= {st_clk27_7, 4'b0000};
                k_mod_rem  <= 7'd0;
                k_mod_den  <= 7'd79;
                k_mod_cnt  <= 5'd24; // 25 iterations: 24..0
                k_st       <= K_MOD_F;
            end else begin
                case (k_st)
                    K_MOD_F: begin
                        k_mod_rem <= mod_shift_sub[7] ? {k_mod_rem[5:0], k_mod_val[24]} : mod_shift_sub[6:0];
                        k_mod_val <= {k_mod_val[23:0], 1'b0};
                        if (k_mod_cnt == 5'd0) begin
                            k_f_val <= mod_shift_sub[7] ? {k_mod_rem[5:0], k_mod_val[24]} : mod_shift_sub[6:0];
                            k_st    <= K_SUM79;
                        end else begin
                            k_mod_cnt <= k_mod_cnt - 5'd1;
                        end
                    end

                    K_SUM79: begin
                        k_ch79 <= ch79_w;
                        k_st   <= K_IDX79;
                    end

                    K_IDX79: begin
                        if (!act_afh_en || (act_afh_used_cnt == 7'd0) || act_afh_bitmap[k_ch79]) begin
                            k_done      <= 1'b1;
                            k_done_kind <= k_req_kind;
                            k_done_ch   <= k_ch79;
                            k_st        <= K_IDLE;
                        end else begin
                            k_mod_val <= {k_clk27_7, 4'b0000};
                            k_mod_rem <= 7'd0;
                            k_mod_den <= act_afh_used_cnt;
                            k_mod_cnt <= 5'd24;
                            k_st      <= K_MOD_FP;
                        end
                    end

                    K_MOD_FP: begin
                        k_mod_rem <= mod_shift_sub[7] ? {k_mod_rem[5:0], k_mod_val[24]} : mod_shift_sub[6:0];
                        k_mod_val <= {k_mod_val[23:0], 1'b0};
                        if (k_mod_cnt == 5'd0) begin
                            // Latch f_prime into k_mod_rem (done via nonblocking, read next cycle or pass sum_u_full)
                            k_mod_val <= {sum_u_full[8] ? sum_u_full : {sum_u_full[8:0]}, 16'd0};
                            // Wait: k_mod_rem updates nonblockingly above, so let's compute f_prime cleanly below!
                            k_st <= K_MOD_IU;
                            k_mod_cnt <= 5'd9; // Sentinel 9 -> load sum_u_full using settled k_mod_rem on next cycle!
                        end else begin
                            k_mod_cnt <= k_mod_cnt - 5'd1;
                        end
                    end

                    K_MOD_IU: begin
                        if (k_mod_cnt == 5'd9) begin
                            // First cycle in K_MOD_IU: k_mod_rem holds exact settled f_prime
                            k_mod_val <= {sum_u_full, 16'd0};
                            k_mod_rem <= 7'd0;
                            k_mod_cnt <= 5'd8; // 9 iterations: 8..0
                        end else begin
                            k_mod_rem <= mod_shift_sub[7] ? {k_mod_rem[5:0], k_mod_val[24]} : mod_shift_sub[6:0];
                            k_mod_val <= {k_mod_val[23:0], 1'b0};
                            if (k_mod_cnt == 5'd0) begin
                                k_idx_u     <= mod_shift_sub[7] ? {k_mod_rem[5:0], k_mod_val[24]} : mod_shift_sub[6:0];
                                k_scan_i    <= 7'd0;
                                k_match_cnt <= 7'd0;
                                k_st        <= K_SCAN_AFH;
                            end else begin
                                k_mod_cnt <= k_mod_cnt - 5'd1;
                            end
                        end
                    end

                    K_SCAN_AFH: begin
                        if (act_afh_bitmap[scan_ch_w]) begin
                            if (k_match_cnt == k_idx_u) begin
                                k_done      <= 1'b1;
                                k_done_kind <= k_req_kind;
                                k_done_ch   <= scan_ch_w;
                                k_st        <= K_IDLE;
                            end else begin
                                k_match_cnt <= k_match_cnt + 7'd1;
                            end
                        end
                        if (k_scan_i >= 7'd78 && !(act_afh_bitmap[scan_ch_w] && (k_match_cnt == k_idx_u))) begin
                            k_done      <= 1'b1;
                            k_done_kind <= k_req_kind;
                            k_done_ch   <= k_ch79;
                            k_st        <= K_IDLE;
                        end else begin
                            k_scan_i <= k_scan_i + 7'd1;
                        end
                    end

                    default: k_st <= K_IDLE;
                endcase
            end
        end
    end

    // -------------------------------------------------------------------------
    // Anchor Divider FSM Execution
    // -------------------------------------------------------------------------
    wire [63:0] anchor_delta_ns = (stat_timestamp_ns >= cfg_anchor_ts_ns)
                                ? (stat_timestamp_ns - cfg_anchor_ts_ns)
                                : 64'd0;
    wire [20:0] al_rem_shift = {al_rem[19:0], al_dividend[63]};
    wire        al_sub_ok    = (al_rem_shift >= 21'd625000);
    wire [20:0] al_rem_next  = al_sub_ok ? (al_rem_shift - 21'd625000) : al_rem_shift;
    wire [26:0] al_quot_next = {al_quot[25:0], al_sub_ok};
    wire [17:0] al_tot_clks  = {1'b0, al_rem[19:3]} + {1'b0, al_elapsed} + 18'd1;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            al_st           <= AL_IDLE;
            al_dividend     <= 64'd0;
            al_rem          <= 21'd0;
            al_quot         <= 27'd0;
            al_cnt          <= 7'd0;
            al_elapsed      <= 17'd0;
            al_base_clk     <= 27'd0;
            al_commit_pulse <= 1'b0;
            al_commit_clk   <= 27'd0;
            al_commit_sub   <= 17'd0;
        end else begin
            al_commit_pulse <= 1'b0;

            if (cfg_anchor_arm) begin
                al_st       <= AL_DIV;
                al_dividend <= anchor_delta_ns;
                al_rem      <= 21'd0;
                al_quot     <= 27'd0;
                al_cnt      <= 7'd63; // 64 iterations
                al_elapsed  <= 17'd1; // cycle 0 captured delta_ns
                al_base_clk <= cfg_anchor_clk27;
            end else begin
                case (al_st)
                    AL_DIV: begin
                        al_dividend <= {al_dividend[62:0], 1'b0};
                        al_rem      <= al_rem_next;
                        al_quot     <= al_quot_next;
                        al_elapsed  <= al_elapsed + 17'd1;
                        if (al_cnt == 7'd0) begin
                            al_st <= AL_DONE;
                        end else begin
                            al_cnt <= al_cnt - 7'd1;
                        end
                    end

                    AL_DONE: begin
                        al_commit_pulse <= 1'b1;
                        if (al_tot_clks >= SLOT_CLKS) begin
                            al_commit_sub <= al_tot_clks - SLOT_CLKS;
                            al_commit_clk <= al_base_clk + al_quot + 27'd1;
                        end else begin
                            al_commit_sub <= al_tot_clks[16:0];
                            al_commit_clk <= al_base_clk + al_quot;
                        end
                        al_st <= AL_IDLE;
                    end

                    default: al_st <= AL_IDLE;
                endcase
            end
        end
    end

    // -------------------------------------------------------------------------
    // Main Slot Timer, Hop Sequencing, Holdoff, VCO Blanking & Drift Lock
    // -------------------------------------------------------------------------
    reg [16:0] slot_sub_cnt;
    reg [6:0]  next_pred_ch;
    reg        need_next_kern;
    reg        need_cur_align_switch;

    reg        switched_this_slot;
    reg        holdoff_pending;
    reg        hold_counted_this_slot;
    reg        prev_target_cap;
    reg        burst_start_clk0;
    reg        burst_early_wrap;    // 1 = packet started early (slot_sub_cnt > 39062); ignore 1st slot wrap
    reg [3:0]  burst_slots_held;
    reg [1:0]  afh_reply_hold_rem;  // prevents switching out of Master's channel until Slave ACK slot finishes
    reg        afh_reply_hold_slot; // suppresses miss_cnt during Slave's same-channel reply slot

    reg [15:0] blank_cnt;
    reg [27:0] sweep_cnt;
    reg [2:0]  prev_force_prof;
    reg        prev_pin_en;
    reg        prev_sweep_en;

    // Quasi-static registered 0-DSP shift-add timing precomputations (Stage 1..3)
    reg  [14:0] blank_target_clks_r;
    reg  [9:0]  lead_clamped_us_r;
    reg  [16:0] pre_switch_clks_r;
    reg  [16:0] switch_sub_thresh_r;
    reg [22:0] dwell_x125_r;
    reg [27:0] sweep_limit_clks_r;
    reg        in_switch_win;

    // Stage 10 2nd-order crystal frequency (ppm) integrator
    // Q4.12 clks/slot (1 ppm = 0.078125 clks/slot = 320 LSB, max +/-100 ppm = +/-32000)
    reg  signed [15:0] ppm_rate_q12;
    reg         [11:0] ppm_frac_acc;
    reg         [16:0] slot_clks_eff;
    wire signed [16:0] ppm_sum_w      = $signed({5'd0, ppm_frac_acc}) + $signed({ppm_rate_q12[15], ppm_rate_q12});
    wire signed [4:0]  ppm_slot_trim  = ppm_sum_w[16:12];
    wire        [11:0] ppm_frac_next  = ppm_sum_w[11:0];
    wire        [16:0] next_slot_clks = cfg_hop_ppm_en
                                      ? (SLOT_CLKS[16:0] + {{12{ppm_slot_trim[4]}}, ppm_slot_trim})
                                      : SLOT_CLKS[16:0];

    // Stage 9 Dual-MAC Page Watch 2-stage pipeline + holdoff counters
    // Shared 625 us divider, independent modulo-2048 carries. No runtime
    // phase*78125 multiplier or wide add/compare in the Page Scan path.
    localparam integer PAGE_SLOT_CLKS = PAGE_TICK_CLKS / 2048;
    reg [16:0] page_sub_cnt;
    reg [10:0] page_phase_a, page_phase_b;
    // ID decision is possible through byte index 3 (32 us after AC).
    // Bound the guard even if the TDM input stalls. Only ID starts hold_ms.
    localparam integer PAGE_GUARD_CLKS = 33000 / CLK_PERIOD_NS;
    reg [12:0] page_guard_cnt;
    wire page_guard = br_pair_candidate || (page_guard_cnt != 13'd0);
    reg [4:0]  page_clk_a_r;
    reg [4:0]  page_clk_b_r;
    reg [4:0]  ps_z_a, ps_z_b;
    reg [6:0]  ps_e_a, ps_e_b;
    reg [4:0]  fhs_z_a, fhs_z_b;
    reg [6:0]  fhs_ch_a, fhs_ch_b;
    reg [4:0]  fhs_il_z_a, fhs_il_z_b;
    reg [6:0]  fhs_il_ch_a, fhs_il_ch_b;
    reg [14:0] hold_x125_r;
    reg [24:0] hold_limit_clks_r;
    reg [24:0] page_hold_cnt;
    reg        page_locked_is_b;
    reg        page_locked_has_clk;

    wire [15:0] dwell_clamped_w   = (cfg_hop_sweep_dwell_ms < 16'd1) ? 16'd1 : cfg_hop_sweep_dwell_ms;
    wire [7:0]  hold_clamped_w    = (cfg_page_hold_ms == 8'd0) ? 8'd25 : cfg_page_hold_ms;
    wire [9:0]  lead_plus_ac_w    = {2'd0, cfg_hop_lead_us} + AC_OFFSET_US[9:0];
    wire [14:0] blank_x125_w      = ({7'd0, cfg_hop_blank_us} << 7)
                                  - ({7'd0, cfg_hop_blank_us} << 1)
                                  - {7'd0, cfg_hop_blank_us};
    wire [16:0] pre_sw_x125_w     = ({7'd0, lead_clamped_us_r} << 7)
                                  - ({7'd0, lead_clamped_us_r} << 1)
                                  - {7'd0, lead_clamped_us_r};
    wire [22:0] dwell_x125_w      = ({7'd0, dwell_clamped_w} << 7)
                                  - ({7'd0, dwell_clamped_w} << 1)
                                  - {7'd0, dwell_clamped_w};
    wire [14:0] hold_x125_w       = ({7'd0, hold_clamped_w} << 7)
                                  - ({7'd0, hold_clamped_w} << 1)
                                  - {7'd0, hold_clamped_w};

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            blank_target_clks_r <= 15'd4000;
            lead_clamped_us_r   <= 10'd123;
            pre_switch_clks_r   <= 17'd15375;
            switch_sub_thresh_r <= 17'd62750;
            dwell_x125_r        <= 23'd31250;
            sweep_limit_clks_r  <= 28'd31250000;
            hold_x125_r         <= 15'd3125;
            hold_limit_clks_r   <= 25'd3125000;
            in_switch_win       <= 1'b0;
            page_sub_cnt        <= 17'd0;
            page_phase_a        <= 11'd0;
            page_phase_b        <= 11'd0;
            page_guard_cnt      <= 13'd0;
            page_clk_a_r        <= 5'd0;
            page_clk_b_r        <= 5'd0;
            ps_z_a              <= 5'd0;
            ps_z_b              <= 5'd0;
            ps_e_a              <= 7'd0;
            ps_e_b              <= 7'd0;
            fhs_z_a             <= 5'd0;
            fhs_z_b             <= 5'd0;
            fhs_ch_a            <= 7'd0;
            fhs_ch_b            <= 7'd0;
            fhs_il_z_a          <= 5'd0;
            fhs_il_z_b          <= 5'd0;
            fhs_il_ch_a         <= 7'd0;
            fhs_il_ch_b         <= 7'd0;
            stat_page_ch_a      <= 7'd0;
            stat_page_ch_b      <= 7'd0;
        end else begin
            blank_target_clks_r <= blank_x125_w;
            lead_clamped_us_r   <= (lead_plus_ac_w >= 10'd550) ? 10'd550 : lead_plus_ac_w;
            pre_switch_clks_r   <= pre_sw_x125_w;
            switch_sub_thresh_r <= SLOT_CLKS[16:0] - pre_switch_clks_r;
            dwell_x125_r        <= dwell_x125_w;
            sweep_limit_clks_r  <= ({5'd0, dwell_x125_r} << 10)
                                 - ({5'd0, dwell_x125_r} << 4)
                                 - ({5'd0, dwell_x125_r} << 3);
            hold_x125_r         <= hold_x125_w;
            hold_limit_clks_r   <= ({10'd0, hold_x125_r} << 10)
                                 - ({10'd0, hold_x125_r} << 4)
                                 - ({10'd0, hold_x125_r} << 3);
            if ((slot_sub_cnt + 17'd1 >= slot_clks_eff) || al_commit_pulse)
                in_switch_win   <= 1'b0;
            else
                in_switch_win   <= (slot_sub_cnt >= switch_sub_thresh_r);

            if (!cfg_page_watch_en || !cfg_hop_pin_en || cfg_hop_en)
                page_guard_cnt <= 13'd0;
            else if (br_pair_candidate)
                page_guard_cnt <= PAGE_GUARD_CLKS - 1;
            else if (page_guard_cnt != 13'd0)
                page_guard_cnt <= page_guard_cnt - 13'd1;

            if (cfg_page_clk_wr) begin
                page_sub_cnt  <= 17'd0;
                page_phase_a  <= cfg_page_phase_a;
                page_phase_b  <= cfg_page_phase_b;
                page_clk_a_r  <= cfg_page_clk_a;
                page_clk_b_r  <= cfg_page_clk_b;
            end else if (page_sub_cnt == PAGE_SLOT_CLKS - 1) begin
                page_sub_cnt <= 17'd0;
                page_phase_a <= page_phase_a + 11'd1;
                page_phase_b <= page_phase_b + 11'd1;
                if (&page_phase_a) page_clk_a_r <= page_clk_a_r + 5'd1;
                if (&page_phase_b) page_clk_b_r <= page_clk_b_r + 5'd1;
            end else begin
                page_sub_cnt <= page_sub_cnt + 17'd1;
            end

            ps_z_a         <= page_scan_z(cfg_hop_uap_lap, page_clk_a_r);
            ps_e_a         <= page_scan_e(cfg_hop_uap_lap);
            ps_z_b         <= page_scan_z(cfg_page_peer_uap_lap, page_clk_b_r);
            ps_e_b         <= page_scan_e(cfg_page_peer_uap_lap);
            fhs_z_a        <= page_scan_z(cfg_hop_uap_lap, page_clk_a_r + 5'd1);
            fhs_z_b        <= page_scan_z(cfg_page_peer_uap_lap, page_clk_b_r + 5'd1);
            fhs_il_z_a     <= page_scan_z(cfg_hop_uap_lap, page_clk_a_r + 5'd17);
            fhs_il_z_b     <= page_scan_z(cfg_page_peer_uap_lap, page_clk_b_r + 5'd17);
            stat_page_ch_a <= bank79_ch(mod79_9bit({4'd0, ps_z_a} + {2'd0, ps_e_a}));
            stat_page_ch_b <= bank79_ch(mod79_9bit({4'd0, ps_z_b} + {2'd0, ps_e_b}));
            fhs_ch_a       <= bank79_ch(mod79_9bit({4'd0, fhs_z_a} + {2'd0, ps_e_a}));
            fhs_ch_b       <= bank79_ch(mod79_9bit({4'd0, fhs_z_b} + {2'd0, ps_e_b}));
            fhs_il_ch_a    <= bank79_ch(mod79_9bit({4'd0, fhs_il_z_a} + {2'd0, ps_e_a}));
            fhs_il_ch_b    <= bank79_ch(mod79_9bit({4'd0, fhs_il_z_b} + {2'd0, ps_e_b}));
        end
    end

    // Target the Master Page Response FHS channel (x+1), guarded against Interlaced Page Scan (x+17):
    // Only hard-lock to a single band when primary (x+1) and interlaced (x+17) FHS channels fall in
    // the SAME band; when they straddle LO/HI, fall back to alternating hold/flip so FHS is never trapped!
    wire [2:0] fhs_prof_a      = (fhs_ch_a    <= cfg_hop_p0_hyst_max) ? 3'd0 : 3'd1;
    wire [2:0] fhs_prof_b      = (fhs_ch_b    <= cfg_hop_p0_hyst_max) ? 3'd0 : 3'd1;
    wire [2:0] fhs_il_prof_a   = (fhs_il_ch_a <= cfg_hop_p0_hyst_max) ? 3'd0 : 3'd1;
    wire [2:0] fhs_il_prof_b   = (fhs_il_ch_b <= cfg_hop_p0_hyst_max) ? 3'd0 : 3'd1;
    wire       clk_unambig_a   = cfg_page_clk_valid[0] && (fhs_prof_a == fhs_il_prof_a);
    wire       clk_unambig_b   = cfg_page_clk_valid[1] && (fhs_prof_b == fhs_il_prof_b);
    wire       both_same_band  = clk_unambig_a && clk_unambig_b && (fhs_prof_a == fhs_prof_b);
    wire       hit_clk_valid   = br_pair_hit_is_b ? clk_unambig_b : clk_unambig_a;
    wire [2:0] hit_target_prof = br_pair_hit_is_b ? fhs_prof_b : fhs_prof_a;
    wire [2:0] locked_prof     = page_locked_is_b ? fhs_prof_b : fhs_prof_a;

    wire [2:0] next_slot_target_prof = select_prof(stat_cur_prof, next_pred_ch,
                                                   cfg_hop_p0_hyst_max, cfg_hop_p1_hyst_min);
    wire [2:0] cur_slot_target_prof  = select_prof(stat_cur_prof, stat_cur_pred_ch,
                                                   cfg_hop_p0_hyst_max, cfg_hop_p1_hyst_min);

    wire [26:0] pend_diff = stat_cur_clk27 - pend_instant; // Check if cur_clk27 >= pend_instant mod 2^27
    wire [26:0] pend_next_diff = (stat_cur_clk27 + 27'd1) - pend_instant;

    // 3-Stage Pipelined Drift-Lock Engine (eliminates 21-level combinational wrap path)
    reg  [1:0]         drift_stage;
    reg  [16:0]        drift_sub_snap;
    reg  signed [17:0] drift_err_r;
    reg  signed [13:0] drift_adj_r;
    reg  signed [14:0] drift_delta_r;

    wire               d_fast_gear   = (drift_err_r > 18'sd3750) || (drift_err_r < -18'sd3750); // > 30 us
    wire signed [17:0] d_adj_raw     = d_fast_gear ? (drift_err_r >>> 1) : (drift_err_r >>> 2);
    wire               d_in_range    = (drift_err_r > -18'sd35000) && (drift_err_r < 18'sd35000); // +/-280 us
    wire signed [17:0] d_lim_pos     = d_fast_gear ? 18'sd5000 : 18'sd1000; // +/-40 us fast, +/-8 us steady
    wire signed [17:0] d_lim_neg     = d_fast_gear ? -18'sd5000 : -18'sd1000;
    wire signed [13:0] d_adj_clamped = (d_adj_raw > d_lim_pos) ? d_lim_pos[13:0]
                                     : ((d_adj_raw < d_lim_neg) ? d_lim_neg[13:0]
                                     : d_adj_raw[13:0]);
    wire        [16:0] drift_delta_u = {{2{drift_delta_r[14]}}, drift_delta_r};
    wire        [16:0] drift_min_sub = (drift_adj_r > 14'sd1000) ? 17'd5200 : 17'd1024;
    wire               drift_apply_ok = (drift_stage == 2'd3) && (slot_sub_cnt >= drift_min_sub) && (slot_sub_cnt <= 17'd72000);
    wire signed [17:0] ppm_step_raw   = drift_err_r <<< 3;
    wire signed [15:0] ppm_step_clmp  = (ppm_step_raw > 18'sd512)  ?  16'sd512 :
                                        (ppm_step_raw < -18'sd512) ? -16'sd512 : ppm_step_raw[15:0];
    wire signed [16:0] ppm_next_sum   = $signed({ppm_rate_q12[15], ppm_rate_q12}) + $signed({ppm_step_clmp[15], ppm_step_clmp});
    wire signed [15:0] ppm_next_clmp  = (ppm_next_sum > 17'sd32000)  ?  16'sd32000 :
                                        (ppm_next_sum < -17'sd32000) ? -16'sd32000 : ppm_next_sum[15:0];
    wire               afh_reply_hold_fire = prev_target_cap && !br_target_capturing &&
                                             act_afh_en && !burst_start_clk0 &&
                                             (burst_slots_held != 4'd0);
    wire               afh_reply_hold_eff  = (afh_reply_hold_rem != 2'd0) || afh_reply_hold_fire;

    assign stat_blanking    = hop_blanking;
    assign stat_eff_lo_mhz  = eff_lo_mhz;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            act_afh_en            <= 1'b0;
            act_afh_bitmap        <= {79{1'b1}};
            act_afh_used_cnt      <= 7'd79;
            pend_valid            <= 1'b0;
            pend_afh_en           <= 1'b0;
            pend_instant          <= 27'd0;
            pend_bitmap           <= {79{1'b1}};
            pend_used_cnt         <= 7'd79;

            slot_sub_cnt          <= 17'd0;
            stat_cur_clk27        <= 27'd0;
            stat_locked           <= 1'b0;
            stat_cur_pred_ch      <= 7'd0;
            next_pred_ch          <= 7'd0;
            need_next_kern        <= 1'b0;
            need_cur_align_switch <= 1'b0;
            k_start_pulse         <= 1'b0;
            k_start_kind          <= 2'd0;
            k_start_clk           <= 27'd0;

            stat_cur_prof         <= 3'd0;
            switched_this_slot    <= 1'b0;
            holdoff_pending       <= 1'b0;
            hold_counted_this_slot<= 1'b0;
            stat_holdoff_active   <= 1'b0;
            prev_target_cap       <= 1'b0;
            burst_start_clk0      <= 1'b0;
            burst_early_wrap      <= 1'b0;
            burst_slots_held      <= 4'd0;
            afh_reply_hold_rem    <= 2'd0;
            afh_reply_hold_slot   <= 1'b0;

            blank_cnt             <= 16'd0;
            sweep_cnt             <= 28'd0;
            prev_force_prof       <= 3'd0;
            prev_pin_en           <= 1'b0;
            prev_sweep_en         <= 1'b0;

            stat_sw_cnt           <= 32'd0;
            stat_hold_cnt         <= 32'd0;
            stat_hit_cnt          <= 16'd0;
            stat_miss_cnt         <= 16'd0;
            stat_drift_ns         <= 32'sd0;
            stat_ppm_q12          <= 16'sd0;
            ppm_rate_q12          <= 16'sd0;
            ppm_frac_acc          <= 12'd0;
            slot_clks_eff         <= SLOT_CLKS[16:0];
            drift_stage           <= 2'd0;
            drift_sub_snap        <= 17'd0;
            drift_err_r           <= 18'sd0;
            drift_adj_r           <= 14'sd0;
            drift_delta_r         <= 15'sd1;

            pl_hop_pin_en         <= 1'b0;
            pl_hop_ctl_o          <= 4'd0;
            eff_lo_mhz            <= 16'd2422;
            hop_blanking          <= 1'b0;
            eff_target_only       <= 1'b0;

            page_hold_cnt         <= 25'd0;
            page_locked_is_b      <= 1'b0;
            page_locked_has_clk   <= 1'b0;
            stat_page_band_locked <= 1'b0;
            stat_page_hit_ch      <= 7'd0;
            stat_page_hit_is_b    <= 1'b0;
            stat_page_lock_cnt    <= 7'd0;
        end else begin
            k_start_pulse  <= 1'b0;
            prev_pin_en    <= cfg_hop_pin_en;
            prev_sweep_en  <= cfg_hop_sweep_en;
            prev_force_prof<= cfg_hop_force_prof;
            prev_target_cap<= br_target_capturing;

            if (blank_cnt > 16'd0)
                blank_cnt <= blank_cnt - 16'd1;

            // Burst tracking across slot boundaries for Multi-Slot Holdoff + AFH reply hold
            if (!prev_target_cap && br_target_capturing) begin
                if (slot_sub_cnt > 17'd39062) begin
                    // Packet arrived early (up to -312.5 us before its true slot boundary):
                    // its true slot parity is (stat_cur_clk27 + 1), and the imminent wrap
                    // does NOT turn a 1-slot packet into a multi-slot burst.
                    burst_start_clk0 <= ~stat_cur_clk27[0];
                    burst_early_wrap <= !(stat_locked && (slot_sub_cnt + 17'd1 >= slot_clks_eff));
                end else begin
                    burst_start_clk0 <= stat_cur_clk27[0];
                    burst_early_wrap <= 1'b0;
                end
                burst_slots_held <= 4'd0;
            end
            if (prev_target_cap && !br_target_capturing) begin
                // Multi-slot packet (crossed >=1 real slot boundary) ending on odd slot (k+1/k+3)
                // needs 2 slots (trailing even + Slave odd reply); ending on even needs 1 slot.
                if (afh_reply_hold_fire) begin
                    afh_reply_hold_rem <= stat_cur_clk27[0] ? 2'd2 : 2'd1;
                end
                burst_early_wrap <= 1'b0;
                burst_slots_held <= 4'd0;
            end

            // Pending AFH instant schedule
            if (cfg_afh_pend_arm) begin
                pend_valid    <= 1'b1;
                pend_afh_en   <= cfg_afh_pend_en;
                pend_instant  <= cfg_afh_instant;
                pend_bitmap   <= cfg_afh_pend_bitmap;
                pend_used_cnt <= cfg_afh_pend_used_cnt;
            end

            // Immediate AFH update
            if (cfg_afh_map_wr) begin
                act_afh_en       <= cfg_hop_afh_en;
                act_afh_bitmap   <= cfg_afh_bitmap;
                act_afh_used_cnt <= cfg_afh_used_cnt;
                pend_valid       <= 1'b0;
                if (stat_locked) begin
                    k_start_pulse  <= 1'b1;
                    k_start_kind   <= 2'd0;
                    k_start_clk    <= stat_cur_clk27;
                    need_next_kern <= 1'b1;
                end
            end

            // Disarm / Reset locked state when Track mode disabled
            if (!cfg_hop_en) begin
                stat_locked           <= 1'b0;
                holdoff_pending       <= 1'b0;
                stat_holdoff_active   <= 1'b0;
                afh_reply_hold_rem    <= 2'd0;
                afh_reply_hold_slot   <= 1'b0;
                burst_early_wrap      <= 1'b0;
                burst_slots_held      <= 4'd0;
                pend_valid            <= 1'b0;
                need_next_kern        <= 1'b0;
                need_cur_align_switch <= 1'b0;
                drift_stage           <= 2'd0;
                ppm_rate_q12          <= 16'sd0;
                ppm_frac_acc          <= 12'd0;
                slot_clks_eff         <= SLOT_CLKS[16:0];
                stat_ppm_q12          <= 16'sd0;
            end

            // Anchor commit from 64-bit divider
            if (al_commit_pulse) begin
                act_afh_en            <= cfg_hop_afh_en;
                act_afh_bitmap        <= cfg_afh_bitmap;
                act_afh_used_cnt      <= cfg_afh_used_cnt;
                pend_valid            <= 1'b0;
                stat_cur_clk27        <= al_commit_clk;
                slot_sub_cnt          <= al_commit_sub;
                stat_locked           <= 1'b1;
                switched_this_slot    <= 1'b0;
                holdoff_pending       <= 1'b0;
                hold_counted_this_slot<= 1'b0;
                stat_holdoff_active   <= 1'b0;
                afh_reply_hold_rem    <= 2'd0;
                afh_reply_hold_slot   <= 1'b0;
                burst_early_wrap      <= 1'b0;
                burst_slots_held      <= 4'd0;
                drift_stage           <= 2'd0;

                stat_sw_cnt           <= 32'd0;
                stat_hold_cnt         <= 32'd0;
                stat_hit_cnt          <= 16'd0;
                stat_miss_cnt         <= 16'd0;
                stat_drift_ns         <= 32'sd0;
                stat_ppm_q12          <= 16'sd0;
                ppm_rate_q12          <= 16'sd0;
                ppm_frac_acc          <= 12'd0;
                slot_clks_eff         <= SLOT_CLKS[16:0];

                k_start_pulse         <= 1'b1;
                k_start_kind          <= 2'd0;
                k_start_clk           <= al_commit_clk;
                need_next_kern        <= 1'b1;
                need_cur_align_switch <= 1'b1;
                page_hold_cnt         <= 25'd0;
                page_locked_is_b      <= 1'b0;
                page_locked_has_clk   <= 1'b0;
                stat_page_band_locked <= 1'b0;
            end else if (!cfg_hop_pin_en) begin
                // Pin control OFF -> static manual / fallback LO
                stat_cur_prof         <= cfg_hop_force_prof;
                sweep_cnt             <= 28'd0;
                page_hold_cnt         <= 25'd0;
                page_locked_is_b      <= 1'b0;
                page_locked_has_clk   <= 1'b0;
                stat_page_band_locked <= 1'b0;
            end else if (!cfg_hop_en) begin
                // Pin control ON, Hop tracking OFF -> Dual-MAC Page Watch / Hardware Sweep / Force Profile
                if (cfg_page_watch_en) begin
                    if (br_pair_ac_pulse && hit_clk_valid) begin
                        page_hold_cnt         <= hold_limit_clks_r;
                        page_locked_is_b      <= br_pair_hit_is_b;
                        page_locked_has_clk   <= 1'b1;
                        stat_page_band_locked <= 1'b1;
                        stat_page_hit_ch      <= br_pair_rf_ch;
                        stat_page_hit_is_b    <= br_pair_hit_is_b;
                        if (page_hold_cnt == 25'd0)
                            stat_page_lock_cnt <= stat_page_lock_cnt + 7'd1;
                        if (stat_cur_prof != hit_target_prof) begin
                            stat_cur_prof <= hit_target_prof;
                            blank_cnt     <= {1'b0, blank_target_clks_r};
                            stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                        end
                    end else if (br_pair_ac_pulse && !hit_clk_valid && (page_hold_cnt == 25'd0)) begin
                        page_hold_cnt         <= hold_limit_clks_r;
                        page_locked_is_b      <= br_pair_hit_is_b;
                        page_locked_has_clk   <= 1'b0;
                        stat_page_band_locked <= 1'b1;
                        stat_page_hit_ch      <= br_pair_rf_ch;
                        stat_page_hit_is_b    <= br_pair_hit_is_b;
                        stat_page_lock_cnt    <= stat_page_lock_cnt + 7'd1;
                    end else if (page_hold_cnt > 25'd0) begin
                        page_hold_cnt <= page_hold_cnt - 25'd1;
                        if (page_locked_has_clk) begin
                            stat_page_band_locked <= (page_hold_cnt > 25'd1);
                            if (!page_guard && stat_cur_prof != locked_prof) begin
                                stat_cur_prof <= locked_prof;
                                blank_cnt     <= {1'b0, blank_target_clks_r};
                                stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                            end
                        end else begin
                            if (page_hold_cnt == 25'd1 && page_guard) begin
                                // Defer the cold-start anti-trap flip until the ID decision.
                                page_hold_cnt <= 25'd1;
                            end else if (page_hold_cnt == 25'd1) begin
                                stat_page_band_locked <= 1'b0;
                                sweep_cnt             <= 28'd0;
                                if (cfg_hop_sweep_en) begin
                                    stat_cur_prof <= (stat_cur_prof == 3'd0) ? 3'd1 : 3'd0;
                                    blank_cnt     <= {1'b0, blank_target_clks_r};
                                    stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                                end
                            end else begin
                                stat_page_band_locked <= 1'b1;
                            end
                        end
                    end else begin
                        stat_page_band_locked <= 1'b0;
                        page_locked_has_clk   <= 1'b0;
                        if (page_guard) begin
                            // Freeze park/sweep immediately, without claiming a lock.
                            sweep_cnt <= sweep_cnt;
                        end else if (both_same_band) begin
                            sweep_cnt <= 28'd0;
                            if (stat_cur_prof != fhs_prof_a) begin
                                stat_cur_prof <= fhs_prof_a;
                                blank_cnt     <= {1'b0, blank_target_clks_r};
                                stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                            end
                        end else if (cfg_hop_sweep_en) begin
                            if (!prev_sweep_en || !prev_pin_en) begin
                                sweep_cnt <= 28'd0;
                            end else if (sweep_cnt + 28'd1 >= sweep_limit_clks_r) begin
                                sweep_cnt     <= 28'd0;
                                stat_cur_prof <= (stat_cur_prof == 3'd0) ? 3'd1 : 3'd0;
                                blank_cnt     <= {1'b0, blank_target_clks_r};
                                stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                            end else begin
                                sweep_cnt <= sweep_cnt + 28'd1;
                            end
                        end
                    end
                end else begin
                    page_hold_cnt         <= 25'd0;
                    page_locked_is_b      <= 1'b0;
                    page_locked_has_clk   <= 1'b0;
                    stat_page_band_locked <= 1'b0;
                    if (cfg_hop_sweep_en) begin
                        if (!prev_sweep_en || !prev_pin_en) begin
                            sweep_cnt <= 28'd0;
                        end else if (sweep_cnt + 28'd1 >= sweep_limit_clks_r) begin
                            sweep_cnt     <= 28'd0;
                            stat_cur_prof <= (stat_cur_prof == 3'd0) ? 3'd1 : 3'd0;
                            blank_cnt     <= {1'b0, blank_target_clks_r};
                            stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                        end else begin
                            sweep_cnt <= sweep_cnt + 28'd1;
                        end
                    end else begin
                        sweep_cnt     <= 28'd0;
                        stat_cur_prof <= cfg_hop_force_prof;
                        if ((cfg_hop_force_prof != prev_force_prof) || (!prev_pin_en && cfg_hop_pin_en)) begin
                            blank_cnt   <= {1'b0, blank_target_clks_r};
                            stat_sw_cnt <= stat_sw_cnt + 32'd1;
                        end
                    end
                end
            end else if (stat_locked) begin
                page_hold_cnt         <= 25'd0;
                stat_page_band_locked <= 1'b0;
                // -------------------------------------------------------------
                // Active 79-Ch Hardware Timed Hopping (Track Mode)
                // -------------------------------------------------------------
                // 1. Handle Hop Kernel completion (chained cur -> next)
                if (k_done) begin
                    if (k_done_kind == 2'd0) begin
                        stat_cur_pred_ch <= k_done_ch;
                        if (need_cur_align_switch) begin
                            need_cur_align_switch <= 1'b0;
                            if (!br_target_capturing &&
                                (select_prof(stat_cur_prof, k_done_ch, cfg_hop_p0_hyst_max, cfg_hop_p1_hyst_min) != stat_cur_prof)) begin
                                stat_cur_prof <= select_prof(stat_cur_prof, k_done_ch, cfg_hop_p0_hyst_max, cfg_hop_p1_hyst_min);
                                blank_cnt     <= {1'b0, blank_target_clks_r};
                                stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                            end
                        end
                        if (need_next_kern) begin
                            need_next_kern <= 1'b0;
                            k_start_pulse  <= 1'b1;
                            k_start_kind   <= 2'd1;
                            k_start_clk    <= stat_cur_clk27 + 27'd1;
                        end
                    end else begin
                        next_pred_ch <= k_done_ch;
                    end
                end

                // 2. Hit/Miss & 3-Stage Pipelined Drift-Lock Capture on Target AC Pulse
                if (br_target_ac_pulse) begin
                    if (slot_sub_cnt > 17'd39062) begin
                        if (br_target_rf_ch == next_pred_ch) begin
                            stat_hit_cnt <= stat_hit_cnt + 16'd1;
                            if (cfg_hop_drift_lock_en && (drift_stage == 2'd0)) begin
                                drift_sub_snap <= slot_sub_cnt;
                                drift_stage    <= 2'd1;
                            end
                        end else if (!afh_reply_hold_slot && (afh_reply_hold_rem == 2'd0)) begin
                            stat_miss_cnt <= stat_miss_cnt + 16'd1;
                        end
                    end else begin
                        if (br_target_rf_ch == stat_cur_pred_ch) begin
                            stat_hit_cnt <= stat_hit_cnt + 16'd1;
                            if (cfg_hop_drift_lock_en && (drift_stage == 2'd0)) begin
                                drift_sub_snap <= slot_sub_cnt;
                                drift_stage    <= 2'd1;
                            end
                        end else if (!afh_reply_hold_slot && (afh_reply_hold_rem == 2'd0)) begin
                            stat_miss_cnt <= stat_miss_cnt + 16'd1;
                        end
                    end
                end else begin
                    case (drift_stage)
                        2'd1: begin
                            drift_err_r <= (drift_sub_snap > 17'd39062)
                                         ? ($signed({1'b0, drift_sub_snap}) - 18'sd78125)
                                         : $signed({1'b0, drift_sub_snap});
                            drift_stage <= 2'd2;
                        end
                        2'd2: begin
                            if (d_in_range && cfg_hop_ppm_en && (drift_err_r >= -18'sd2500) && (drift_err_r <= 18'sd2500)) begin
                                ppm_rate_q12 <= ppm_next_clmp;
                                stat_ppm_q12 <= ppm_next_clmp;
                            end
                            if (d_in_range && (d_adj_clamped != 14'sd0)) begin
                                drift_adj_r   <= d_adj_clamped;
                                drift_delta_r <= 15'sd1 - {d_adj_clamped[13], d_adj_clamped};
                                drift_stage   <= 2'd3;
                            end else begin
                                drift_stage   <= 2'd0;
                            end
                        end
                        default: ;
                    endcase
                end

                // 3. Independent Exact 625 us + 2nd-Order PPM Slot Boundary Advance
                if (slot_sub_cnt + 17'd1 >= slot_clks_eff) begin
                    slot_sub_cnt          <= 17'd0;
                    stat_cur_clk27        <= stat_cur_clk27 + 27'd1;
                    if (cfg_hop_ppm_en) begin
                        ppm_frac_acc  <= ppm_frac_next;
                        slot_clks_eff <= next_slot_clks;
                    end else begin
                        ppm_frac_acc  <= 12'd0;
                        slot_clks_eff <= SLOT_CLKS[16:0];
                    end
                    switched_this_slot    <= 1'b0;
                    hold_counted_this_slot<= 1'b0;
                    afh_reply_hold_slot   <= (afh_reply_hold_rem != 2'd0);
                    if (afh_reply_hold_rem != 2'd0)
                        afh_reply_hold_rem <= afh_reply_hold_rem - 2'd1;

                    if (prev_target_cap && br_target_capturing) begin
                        if (burst_early_wrap)
                            burst_early_wrap <= 1'b0;
                        else if (burst_slots_held < 4'd15)
                            burst_slots_held <= burst_slots_held + 4'd1;
                    end

                    // Check instant-scheduled LMP_set_AFH transition on upcoming slot
                    if (pend_valid && !pend_next_diff[26]) begin
                        act_afh_en       <= pend_afh_en;
                        act_afh_bitmap   <= pend_bitmap;
                        act_afh_used_cnt <= pend_used_cnt;
                        pend_valid       <= 1'b0;
                        k_start_pulse    <= 1'b1;
                        k_start_kind     <= 2'd0;
                        k_start_clk      <= stat_cur_clk27 + 27'd1;
                        need_next_kern   <= 1'b1;
                    end else begin
                        stat_cur_pred_ch <= next_pred_ch;
                        k_start_pulse    <= 1'b1;
                        k_start_kind     <= 2'd1;
                        k_start_clk      <= stat_cur_clk27 + 27'd2;
                    end
                end else if (drift_apply_ok) begin
                    slot_sub_cnt  <= slot_sub_cnt + drift_delta_u;
                    stat_drift_ns <= stat_drift_ns + ({{18{drift_adj_r[13]}}, drift_adj_r} <<< 3);
                    drift_stage   <= 2'd0;
                end else begin
                    slot_sub_cnt <= slot_sub_cnt + 17'd1;
                end

                // 4. Pre-slot Switch + Multi-Slot Holdoff + AFH Reply Hold
                if (holdoff_pending && !br_target_capturing) begin
                    holdoff_pending     <= 1'b0;
                    stat_holdoff_active <= 1'b0;
                    if (!afh_reply_hold_eff &&
                        (in_switch_win ? (next_slot_target_prof != stat_cur_prof)
                                       : (cur_slot_target_prof  != stat_cur_prof))) begin
                        stat_cur_prof <= in_switch_win ? next_slot_target_prof : cur_slot_target_prof;
                        blank_cnt     <= {1'b0, blank_target_clks_r};
                        stat_sw_cnt   <= stat_sw_cnt + 32'd1;
                        if (in_switch_win)
                            switched_this_slot <= 1'b1;
                    end
                end else if (in_switch_win && !switched_this_slot) begin
                    if (!afh_reply_hold_eff && (next_slot_target_prof != stat_cur_prof)) begin
                        if (cfg_hop_holdoff_en && br_target_capturing) begin
                            holdoff_pending     <= 1'b1;
                            stat_holdoff_active <= 1'b1;
                            if (!hold_counted_this_slot) begin
                                stat_hold_cnt          <= stat_hold_cnt + 32'd1;
                                hold_counted_this_slot <= 1'b1;
                            end
                        end else begin
                            stat_cur_prof      <= next_slot_target_prof;
                            blank_cnt          <= {1'b0, blank_target_clks_r};
                            stat_sw_cnt        <= stat_sw_cnt + 32'd1;
                            switched_this_slot <= 1'b1;
                        end
                    end
                end
            end

            // Registered output stage (clean 125 MHz timing + atomic LO/blanking sync)
            pl_hop_pin_en   <= cfg_hop_pin_en;
            pl_hop_ctl_o    <= cfg_hop_pin_shift ? {stat_cur_prof[2:0], 1'b0} : {1'b0, stat_cur_prof[2:0]};
            eff_lo_mhz      <= !cfg_hop_pin_en ? cfg_fallback_lo_mhz
                                               : (stat_cur_prof[0] ? cfg_hop_lo_p1 : cfg_hop_lo_p0);
            hop_blanking    <= cfg_hop_pin_en && (blank_cnt > 16'd0);
            eff_target_only <= cfg_hop_en && cfg_hop_target_only && stat_locked;
        end
    end

endmodule
