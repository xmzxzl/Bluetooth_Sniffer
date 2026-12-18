`timescale 1ns / 1ps
// =============================================================================
// Module: pl_ble_hop_controller
// Description:
//   [Stage 8 - Hardware-Timed Single-Board 40-Ch BLE CSA#1 / CSA#2 Hop Controller]
//   Takes over AD9361 RX Fast-Lock Pin Control (`CTRL_IN[3:1]` / `gpio_ctl[3:0]`)
//   for Bluetooth Low Energy connections (0 BRAM, 0 DSP):
//     - Full Core Spec Vol 6 Part B Sec 4.5.8 CSA#1 & BLE 5.0 CSA#2 engines
//     - Automatic CONNECT_IND Window Catch (`ST_WAIT_EV0` with midpoint fallback
//       and first-packet snap) covering both Low (2422) and High (2462) bands
//     - Instant-scheduled shadow updates for `LL_CHANNEL_MAP_IND` &
//       `LL_CONNECTION_UPDATE_IND`
//     - 2-Profile hysteresis (2422 MHz Ch 0..19 <-> 2462 MHz Ch 16..36, Ch39)
//     - Mid-packet Holdoff (`ble_target_capturing`), 32 us VCO blanking, and
//       closed-loop drift-lock (`ble_target_aa_pulse`)
// =============================================================================
module pl_ble_hop_controller #(
    parameter integer CLK_PERIOD_NS  = 8,
    parameter [63:0]  UNIT_1250US_NS = 64'd1_250_000
) (
    input  wire        clk,
    input  wire        rst_n,

    // Shared free-running 8 ns timestamp
    input  wire [63:0] stat_timestamp_ns,

    // Control inputs from pfb_sniffer_ctrl_axilite
    input  wire        cfg_ble_hop_en,
    input  wire        cfg_ble_hop_pin_en,
    input  wire        cfg_ble_hop_chsel,      // 0 = CSA#1, 1 = CSA#2
    input  wire        cfg_ble_hop_pin_shift,  // 1 = CTRL_IN[3:1], 0 = CTRL_IN[2:0]
    input  wire        cfg_ble_hop_drift_en,
    input  wire        cfg_ble_hop_holdoff_en,
    input  wire [7:0]  cfg_ble_hop_blank_us,   // default 32 us
    input  wire [7:0]  cfg_ble_hop_lead_us,    // default 200 us
    input  wire        cfg_ble_hop_arm,        // 1-cycle strobe to lock CONNECT_IND
    input  wire [31:0] cfg_ble_hop_aa,
    input  wire [36:0] cfg_ble_hop_chm,
    input  wire [5:0]  cfg_ble_hop_used_cnt,   // 1..37
    input  wire [4:0]  cfg_ble_hop_inc,        // 5..16 (CSA#1)
    input  wire [15:0] cfg_ble_hop_intv,       // 1.25 ms units
    input  wire [15:0] cfg_ble_hop_winoff,     // 1.25 ms units
    input  wire [7:0]  cfg_ble_hop_winsz,      // 1.25 ms units
    input  wire [5:0]  cfg_ble_hop_p0_max,     // default 19
    input  wire [5:0]  cfg_ble_hop_p1_min,     // default 16
    input  wire [63:0] cfg_ble_hop_anchor_ts,  // CONNECT_IND AA timestamp_ns
    input  wire [15:0] cfg_lo_p0,              // default 2422
    input  wire [15:0] cfg_lo_p1,              // default 2462
    input  wire [15:0] cfg_fallback_lo_mhz,

    // Pending LL_CHANNEL_MAP_IND / LL_CONNECTION_UPDATE_IND
    input  wire        cfg_pend_chm_arm,       // 1-cycle strobe
    input  wire [36:0] cfg_pend_chm,
    input  wire [5:0]  cfg_pend_used_cnt,
    input  wire [15:0] cfg_pend_chm_instant,
    input  wire        cfg_pend_upd_arm,       // 1-cycle strobe
    input  wire [15:0] cfg_pend_intv,
    input  wire [15:0] cfg_pend_winoff,
    input  wire [7:0]  cfg_pend_winsz,
    input  wire [15:0] cfg_pend_upd_instant,

    // Real-time feedback from LE 1M + LE 2M BLE sync framers
    input  wire        ble_target_capturing,
    input  wire        ble_target_aa_pulse,
    input  wire [5:0]  ble_target_ble_ch,
    input  wire [63:0] ble_target_aa_ts,

    // Hardware pin outputs + Framer gating
    output reg         pl_hop_pin_en,
    output reg  [3:0]  pl_hop_ctl_o,
    output reg  [15:0] eff_lo_mhz,
    output reg         hop_blanking,

    // Telemetry outputs
    output reg  [2:0]  stat_cur_prof,
    output reg  [5:0]  stat_cur_pred_ch,
    output reg  [15:0] stat_cur_ev_cnt,
    output reg  [1:0]  stat_state,             // 0=IDLE, 1=WAIT_EV0, 2=LOCKED
    output reg         stat_holdoff_active,
    output reg  [15:0] stat_sw_cnt,
    output reg  [15:0] stat_hit_cnt,
    output reg  [15:0] stat_miss_cnt,
    output reg signed [31:0] stat_drift_ns
);

    localparam [63:0]  NS_PER_1250US    = UNIT_1250US_NS;
    localparam [63:0]  NS_PER_625US     = (UNIT_1250US_NS >> 1);
    localparam [63:0]  CONN_IND_TAIL_NS = (UNIT_1250US_NS == 64'd1_250_000) ? 64'd312_000 : (UNIT_1250US_NS >> 2);
    localparam [63:0]  EV0_GUARD_NS     = UNIT_1250US_NS + (UNIT_1250US_NS >> 2);

    localparam [1:0] ST_IDLE     = 2'd0;
    localparam [1:0] ST_WAIT_EV0 = 2'd1;
    localparam [1:0] ST_LOCKED   = 2'd2;

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------
    function [15:0] csa2_perm16;
        input [15:0] v;
        begin
            csa2_perm16 = {
                v[8],  v[9],  v[10], v[11], v[12], v[13], v[14], v[15],
                v[0],  v[1],  v[2],  v[3],  v[4],  v[5],  v[6],  v[7]
            };
        end
    endfunction

    function [2:0] select_ble_prof;
        input [2:0] cur_p;
        input [5:0] ch;
        input [5:0] p0_max;
        input [5:0] p1_min;
        begin
            if (cur_p == 3'd0)
                select_ble_prof = (ch > p0_max) ? 3'd1 : 3'd0;
            else
                select_ble_prof = (ch < p1_min) ? 3'd0 : 3'd1;
        end
    endfunction

    // -------------------------------------------------------------------------
    // CSA#1 / CSA#2 Channel Selector Sub-FSM (0 DSP, 0 BRAM)
    // -------------------------------------------------------------------------
    localparam [2:0] KS_IDLE     = 3'd0;
    localparam [2:0] KS_CSA2_R1  = 3'd1;
    localparam [2:0] KS_CSA2_R2  = 3'd2;
    localparam [2:0] KS_CSA2_R3  = 3'd3;
    localparam [2:0] KS_MOD37    = 3'd4;
    localparam [2:0] KS_REM_CALC = 3'd5;
    localparam [2:0] KS_MOD_USED = 3'd6;
    localparam [2:0] KS_BIT_SCAN = 3'd7;

    reg [2:0]  ks_st;
    reg        ks_is_ev0;
    reg [15:0] ks_ev_cnt;
    reg        ks_chsel;
    reg [15:0] ks_chan_id;
    reg [4:0]  ks_hop_inc;
    reg [5:0]  ks_last_unmap;
    reg [36:0] ks_chm;
    reg [5:0]  ks_used_cnt;

    reg [15:0] ks_v;
    reg [15:0] ks_prn_e;
    reg [15:0] ks_div_dend;
    reg [5:0]  ks_div_rem;
    reg [4:0]  ks_div_step;
    reg [5:0]  ks_unmapped;
    reg [5:0]  ks_rem_idx;
    reg [5:0]  ks_scan_idx;
    reg [5:0]  ks_scan_seen;

    reg        ks_done;
    reg        ks_done_ev0;
    reg [5:0]  ks_done_ch;
    reg [5:0]  ks_done_unmap;

    reg        k_kick;
    reg        k_kick_ev0;
    reg [15:0] k_kick_ev_cnt;
    reg [36:0] k_kick_chm;
    reg [5:0]  k_kick_used;
    reg [5:0]  k_kick_last_unmap;

    wire [15:0] ks_perm_v   = csa2_perm16(ks_v);
    wire [15:0] ks_mam_next = ({ks_perm_v[11:0], 4'b0000} + ks_perm_v + ks_chan_id);
    wire [15:0] ks_prn_cand = ks_mam_next ^ ks_chan_id;

    // Restoring division step (for mod 37 and mod used_cnt)
    wire [6:0] mod37_shift = {ks_div_rem, ks_div_dend[15]};
    wire [6:0] mod37_next  = (mod37_shift >= 7'd37) ? (mod37_shift - 7'd37) : mod37_shift;

    wire [6:0] modused_shift = {ks_div_rem, ks_div_dend[5]};
    wire [6:0] modused_next  = (modused_shift >= {1'b0, ks_used_cnt}) ? (modused_shift - {1'b0, ks_used_cnt}) : modused_shift;

    wire [21:0] csa2_rem_prod = {6'd0, ks_prn_e} * {16'd0, ks_used_cnt};

    // Connection state
    reg [31:0] act_aa;
    reg [36:0] act_chm;
    reg [5:0]  act_used_cnt;
    reg [4:0]  act_hop_inc;
    reg        act_chsel;
    reg [5:0]  act_last_unmap;
    reg [63:0] act_intv_ns;
    reg [63:0] act_win_guard_ns;
    reg [63:0] act_win_mid_ns;

    wire [6:0] csa1_sum   = {1'b0, k_kick_last_unmap} + {2'b00, act_hop_inc};
    wire [5:0] csa1_unmap = (csa1_sum >= 7'd37) ? (csa1_sum[5:0] - 6'd37) : csa1_sum[5:0];

    reg        pend_chm_valid;
    reg [36:0] pend_chm_val;
    reg [5:0]  pend_used_cnt;
    reg [15:0] pend_chm_instant;

    reg        pend_upd_valid;
    reg [63:0] pend_upd_intv_ns;
    reg [63:0] pend_upd_win_delta_ns;
    reg [63:0] pend_upd_first_step_ns;
    reg [15:0] pend_upd_instant;
    reg        wait_upd_ev;

    reg        pend_upd_p1;
    reg        pend_upd_p2;
    reg [15:0] pend_upd_intv_r;
    reg [17:0] pend_upd_units_r;
    reg [15:0] pend_upd_inst_r;

    reg [15:0] next_ev_cnt;
    reg [5:0]  next_pred_ch;
    reg        next_pred_valid;
    reg [63:0] ev_ts_ns;
    reg [63:0] next_ev_ts_ns;
    reg        first_pkt_locked;
    reg        ev_hit_seen;
    reg [17:0] holdoff_clks;
    reg [15:0] blank_cnt;

    // 1-cycle / 2-cycle registered pipelines to meet 125 MHz timing cleanly
    reg               arm_p1;
    reg               arm_p2;
    reg [36:0]        arm_chm_r;
    reg [5:0]         arm_used_r;
    reg [4:0]         arm_inc_r;
    reg               arm_chsel_r;
    reg [31:0]        arm_aa_r;
    reg [63:0]        arm_anchor_r;
    reg [36:0]        arm_intv_ns_r;
    reg [36:0]        arm_winoff_ns_r;
    reg [28:0]        arm_winsz_ns_r;

    reg        aa_hit_p1;
    reg        aa_hit_snap_r;
    reg [63:0] aa_hit_ts_r;
    reg signed [63:0] aa_hit_err_r;
    reg [63:0] ts_plus_lead_r;
    reg        ev_due_r;
    reg        upd_next_match_r;
    reg        chm_next_match_r;

    reg [19:0] lead_ns_r;
    wire [15:0] blank_target_clks = {cfg_ble_hop_blank_us, 7'd0} - {cfg_ble_hop_blank_us, 1'b0} - cfg_ble_hop_blank_us; // *125

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ks_st         <= KS_IDLE;
            ks_is_ev0     <= 1'b0;
            ks_ev_cnt     <= 16'd0;
            ks_chsel      <= 1'b0;
            ks_chan_id    <= 16'd0;
            ks_hop_inc    <= 5'd0;
            ks_last_unmap <= 6'd0;
            ks_chm        <= 37'd0;
            ks_used_cnt   <= 6'd1;
            ks_v          <= 16'd0;
            ks_prn_e      <= 16'd0;
            ks_div_dend   <= 16'd0;
            ks_div_rem    <= 6'd0;
            ks_div_step   <= 5'd0;
            ks_unmapped   <= 6'd0;
            ks_rem_idx    <= 6'd0;
            ks_scan_idx   <= 6'd0;
            ks_scan_seen  <= 6'd0;
            ks_done       <= 1'b0;
            ks_done_ev0   <= 1'b0;
            ks_done_ch    <= 6'd0;
            ks_done_unmap <= 6'd0;
        end else begin
            ks_done <= 1'b0;

            if (k_kick) begin
                ks_is_ev0     <= k_kick_ev0;
                ks_ev_cnt     <= k_kick_ev_cnt;
                ks_chsel      <= act_chsel;
                ks_chan_id    <= act_aa[31:16] ^ act_aa[15:0];
                ks_hop_inc    <= act_hop_inc;
                ks_last_unmap <= k_kick_last_unmap;
                ks_chm        <= k_kick_chm;
                ks_used_cnt   <= (k_kick_used == 6'd0) ? 6'd1 : k_kick_used;
                if (act_chsel) begin
                    ks_v  <= k_kick_ev_cnt ^ (act_aa[31:16] ^ act_aa[15:0]);
                    ks_st <= KS_CSA2_R1;
                end else begin
                    ks_unmapped <= csa1_unmap;
                    if (k_kick_chm[csa1_unmap]) begin
                        ks_done       <= 1'b1;
                        ks_done_ev0   <= k_kick_ev0;
                        ks_done_ch    <= csa1_unmap;
                        ks_done_unmap <= csa1_unmap;
                        ks_st         <= KS_IDLE;
                    end else begin
                        ks_div_dend <= {10'd0, csa1_unmap};
                        ks_div_rem  <= 6'd0;
                        ks_div_step <= 5'd5;
                        ks_st       <= KS_MOD_USED;
                    end
                end
            end else begin
                case (ks_st)
                    KS_CSA2_R1: begin
                        ks_v  <= ks_mam_next;
                        ks_st <= KS_CSA2_R2;
                    end
                    KS_CSA2_R2: begin
                        ks_v  <= ks_mam_next;
                        ks_st <= KS_CSA2_R3;
                    end
                    KS_CSA2_R3: begin
                        ks_prn_e    <= ks_prn_cand;
                        ks_div_dend <= ks_prn_cand;
                        ks_div_rem  <= 6'd0;
                        ks_div_step <= 5'd15;
                        ks_st       <= KS_MOD37;
                    end
                    KS_MOD37: begin
                        ks_div_rem  <= mod37_next[5:0];
                        ks_div_dend <= {ks_div_dend[14:0], 1'b0};
                        if (ks_div_step == 5'd0) begin
                            ks_unmapped <= mod37_next[5:0];
                            ks_st       <= KS_REM_CALC;
                        end else begin
                            ks_div_step <= ks_div_step - 5'd1;
                        end
                    end
                    KS_REM_CALC: begin
                        if (ks_chm[ks_unmapped]) begin
                            ks_done       <= 1'b1;
                            ks_done_ev0   <= ks_is_ev0;
                            ks_done_ch    <= ks_unmapped;
                            ks_done_unmap <= ks_unmapped;
                            ks_st         <= KS_IDLE;
                        end else begin
                            ks_rem_idx   <= csa2_rem_prod[21:16];
                            ks_scan_idx  <= 6'd0;
                            ks_scan_seen <= 6'd0;
                            ks_st        <= KS_BIT_SCAN;
                        end
                    end
                    KS_MOD_USED: begin
                        ks_div_rem  <= modused_next[5:0];
                        ks_div_dend <= {ks_div_dend[14:0], 1'b0};
                        if (ks_div_step == 5'd0) begin
                            ks_rem_idx   <= modused_next[5:0];
                            ks_scan_idx  <= 6'd0;
                            ks_scan_seen <= 6'd0;
                            ks_st        <= KS_BIT_SCAN;
                        end else begin
                            ks_div_step <= ks_div_step - 5'd1;
                        end
                    end
                    KS_BIT_SCAN: begin
                        if (ks_chm[ks_scan_idx]) begin
                            if (ks_scan_seen == ks_rem_idx) begin
                                ks_done       <= 1'b1;
                                ks_done_ev0   <= ks_is_ev0;
                                ks_done_ch    <= ks_scan_idx;
                                ks_done_unmap <= ks_unmapped;
                                ks_st         <= KS_IDLE;
                            end else if (ks_scan_idx == 6'd36) begin
                                ks_done       <= 1'b1;
                                ks_done_ev0   <= ks_is_ev0;
                                ks_done_ch    <= ks_scan_idx;
                                ks_done_unmap <= ks_unmapped;
                                ks_st         <= KS_IDLE;
                            end else begin
                                ks_scan_seen <= ks_scan_seen + 6'd1;
                                ks_scan_idx  <= ks_scan_idx + 6'd1;
                            end
                        end else if (ks_scan_idx == 6'd36) begin
                            ks_done       <= 1'b1;
                            ks_done_ev0   <= ks_is_ev0;
                            ks_done_ch    <= 6'd0;
                            ks_done_unmap <= ks_unmapped;
                            ks_st         <= KS_IDLE;
                        end else begin
                            ks_scan_idx <= ks_scan_idx + 6'd1;
                        end
                    end
                    default: ks_st <= KS_IDLE;
                endcase
            end
        end
    end

    // Main BLE Hop FSM
    wire [2:0] next_prof_cand = select_ble_prof(stat_cur_prof, next_pred_ch, cfg_ble_hop_p0_max, cfg_ble_hop_p1_min);
    wire [2:0] ev0_prof_cand  = select_ble_prof(stat_cur_prof, ks_done_ch,   cfg_ble_hop_p0_max, cfg_ble_hop_p1_min);
    wire       holdoff_now    = (stat_state == ST_LOCKED) && cfg_ble_hop_holdoff_en && ble_target_capturing && (holdoff_clks < 18'd250_000);
    wire signed [63:0] aa_hit_qtr_w = aa_hit_err_r >>> 2;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            stat_state          <= ST_IDLE;
            stat_cur_prof       <= 3'd0;
            stat_cur_pred_ch    <= 6'd0;
            stat_cur_ev_cnt     <= 16'd0;
            stat_holdoff_active <= 1'b0;
            stat_sw_cnt         <= 16'd0;
            stat_hit_cnt        <= 16'd0;
            stat_miss_cnt       <= 16'd0;
            stat_drift_ns       <= 32'sd0;

            pl_hop_pin_en       <= 1'b0;
            pl_hop_ctl_o        <= 4'd0;
            eff_lo_mhz          <= 16'd2422;
            hop_blanking        <= 1'b0;

            k_kick              <= 1'b0;
            k_kick_ev0          <= 1'b0;
            k_kick_ev_cnt       <= 16'd0;
            k_kick_chm          <= 37'd0;
            k_kick_used         <= 6'd1;
            k_kick_last_unmap   <= 6'd0;

            act_aa              <= 32'd0;
            act_chm             <= 37'd0;
            act_used_cnt        <= 6'd1;
            act_hop_inc         <= 5'd5;
            act_chsel           <= 1'b0;
            act_last_unmap      <= 6'd0;
            act_intv_ns         <= 64'd0;
            act_win_guard_ns    <= 64'hFFFF_FFFF_FFFF_FFFF;
            act_win_mid_ns      <= 64'd0;

            pend_chm_valid      <= 1'b0;
            pend_chm_val        <= 37'd0;
            pend_used_cnt       <= 6'd1;
            pend_chm_instant    <= 16'd0;
            pend_upd_valid         <= 1'b0;
            pend_upd_intv_ns       <= 64'd0;
            pend_upd_win_delta_ns  <= 64'd0;
            pend_upd_first_step_ns <= 64'd0;
            pend_upd_instant       <= 16'd0;
            wait_upd_ev            <= 1'b0;
            pend_upd_p1            <= 1'b0;
            pend_upd_p2            <= 1'b0;
            pend_upd_intv_r        <= 16'd0;
            pend_upd_units_r       <= 18'd0;
            pend_upd_inst_r        <= 16'd0;
            lead_ns_r              <= 20'd200_000;

            next_ev_cnt         <= 16'd0;
            next_pred_ch        <= 6'd0;
            next_pred_valid     <= 1'b0;
            ev_ts_ns            <= 64'd0;
            next_ev_ts_ns       <= 64'd0;
            first_pkt_locked    <= 1'b0;
            ev_hit_seen         <= 1'b0;
            holdoff_clks        <= 18'd0;
            blank_cnt           <= 16'd0;

            arm_p1              <= 1'b0;
            arm_p2              <= 1'b0;
            arm_chm_r           <= 37'd0;
            arm_used_r          <= 6'd1;
            arm_inc_r           <= 5'd5;
            arm_chsel_r         <= 1'b0;
            arm_aa_r            <= 32'd0;
            arm_anchor_r        <= 64'd0;
            arm_intv_ns_r       <= 37'd0;
            arm_winoff_ns_r     <= 37'd0;
            arm_winsz_ns_r      <= 29'd0;

            aa_hit_p1           <= 1'b0;
            aa_hit_snap_r       <= 1'b0;
            aa_hit_ts_r         <= 64'd0;
            aa_hit_err_r        <= 64'sd0;
            ts_plus_lead_r      <= 64'd0;
            ev_due_r            <= 1'b0;
            upd_next_match_r    <= 1'b0;
            chm_next_match_r    <= 1'b0;
        end else begin
            k_kick           <= 1'b0;
            arm_p1           <= 1'b0;
            arm_p2           <= 1'b0;
            pend_upd_p1      <= 1'b0;
            pend_upd_p2      <= 1'b0;
            lead_ns_r        <= {cfg_ble_hop_lead_us, 10'd0} - {cfg_ble_hop_lead_us, 4'd0} - {cfg_ble_hop_lead_us, 3'd0};
            ts_plus_lead_r   <= stat_timestamp_ns + {44'd0, lead_ns_r};
            upd_next_match_r <= pend_upd_valid && ((next_ev_cnt + 16'd1) == pend_upd_instant);
            chm_next_match_r <= pend_chm_valid && ((next_ev_cnt + 16'd1) == pend_chm_instant);
            ev_due_r         <= (stat_state == ST_LOCKED) && next_pred_valid && (ts_plus_lead_r >= next_ev_ts_ns);

            if (blank_cnt > 16'd0)
                blank_cnt <= blank_cnt - 16'd1;

            if (cfg_pend_chm_arm) begin
                pend_chm_valid   <= 1'b1;
                pend_chm_val     <= cfg_pend_chm;
                pend_used_cnt    <= (cfg_pend_used_cnt == 6'd0) ? 6'd1 : cfg_pend_used_cnt;
                pend_chm_instant <= cfg_pend_chm_instant;
            end
            if (cfg_pend_upd_arm) begin
                pend_upd_p1      <= 1'b1;
                pend_upd_intv_r  <= cfg_pend_intv;
                pend_upd_units_r <= {1'b0, cfg_pend_winoff, 1'b0} + {10'd0, cfg_pend_winsz} + 18'd2;
                pend_upd_inst_r  <= cfg_pend_upd_instant;
            end
            if (pend_upd_p1) begin
                pend_upd_p2           <= 1'b1;
                pend_upd_instant      <= pend_upd_inst_r;
                pend_upd_intv_ns      <= {27'd0, ({21'd0, pend_upd_intv_r}  * NS_PER_1250US[20:0])};
                pend_upd_win_delta_ns <= {26'd0, ({20'd0, pend_upd_units_r} * NS_PER_625US[19:0])};
            end
            if (pend_upd_p2) begin
                pend_upd_valid         <= 1'b1;
                pend_upd_first_step_ns <= act_intv_ns + pend_upd_win_delta_ns;
            end

            // Pipeline stage 1 for arm timing multiplication
            if (cfg_ble_hop_arm && cfg_ble_hop_en) begin
                arm_p1          <= 1'b1;
                arm_aa_r        <= cfg_ble_hop_aa;
                arm_chm_r       <= cfg_ble_hop_chm;
                arm_used_r      <= (cfg_ble_hop_used_cnt == 6'd0) ? 6'd1 : cfg_ble_hop_used_cnt;
                arm_inc_r       <= cfg_ble_hop_inc;
                arm_chsel_r     <= cfg_ble_hop_chsel;
                arm_anchor_r    <= cfg_ble_hop_anchor_ts + CONN_IND_TAIL_NS + NS_PER_1250US;
                arm_intv_ns_r   <= {21'd0, cfg_ble_hop_intv}   * NS_PER_1250US[20:0];
                arm_winoff_ns_r <= {21'd0, cfg_ble_hop_winoff} * NS_PER_1250US[20:0];
                arm_winsz_ns_r  <= {21'd0, cfg_ble_hop_winsz}  * NS_PER_1250US[20:0];
            end

            if (!cfg_ble_hop_en) begin
                stat_state          <= ST_IDLE;
                stat_cur_prof       <= 3'd0;
                stat_holdoff_active <= 1'b0;
                pend_chm_valid      <= 1'b0;
                pend_upd_valid      <= 1'b0;
                wait_upd_ev         <= 1'b0;
                next_pred_valid     <= 1'b0;
                aa_hit_p1           <= 1'b0;
                ev_due_r            <= 1'b0;
                upd_next_match_r    <= 1'b0;
                chm_next_match_r    <= 1'b0;
            end else if (arm_p1) begin
                act_aa           <= arm_aa_r;
                act_chm          <= arm_chm_r;
                act_used_cnt     <= arm_used_r;
                act_hop_inc      <= arm_inc_r;
                act_chsel        <= arm_chsel_r;
                act_last_unmap   <= 6'd0;
                act_intv_ns      <= {27'd0, arm_intv_ns_r};
                ev_ts_ns         <= arm_anchor_r + {27'd0, arm_winoff_ns_r};
                act_win_guard_ns <= 64'hFFFF_FFFF_FFFF_FFFF;
                arm_p2           <= 1'b1;

                pend_chm_valid   <= 1'b0;
                pend_upd_valid   <= 1'b0;
                wait_upd_ev      <= 1'b0;
                aa_hit_p1        <= 1'b0;
                ev_due_r         <= 1'b0;
                upd_next_match_r <= 1'b0;
                chm_next_match_r <= 1'b0;
                stat_cur_ev_cnt  <= 16'd0;
                next_ev_cnt      <= 16'd0;
                next_pred_valid  <= 1'b0;
                first_pkt_locked <= 1'b0;
                ev_hit_seen      <= 1'b0;
                holdoff_clks     <= 18'd0;
                stat_holdoff_active <= 1'b0;
                stat_sw_cnt      <= 16'd0;
                stat_hit_cnt     <= 16'd0;
                stat_miss_cnt    <= 16'd0;
                stat_drift_ns    <= 32'sd0;
                stat_state       <= ST_WAIT_EV0;

                k_kick            <= 1'b1;
                k_kick_ev0        <= 1'b1;
                k_kick_ev_cnt     <= 16'd0;
                k_kick_chm        <= arm_chm_r;
                k_kick_used       <= arm_used_r;
                k_kick_last_unmap <= 6'd0;
            end else begin
                if (arm_p2) begin
                    act_win_guard_ns <= ev_ts_ns + ({35'd0, arm_winsz_ns_r} + EV0_GUARD_NS);
                    act_win_mid_ns   <= ev_ts_ns + {36'd0, arm_winsz_ns_r[28:1]};
                end
                // Capture completed channel computation
                if (ks_done) begin
                    act_last_unmap <= ks_done_unmap;
                    if (ks_done_ev0) begin
                        stat_cur_pred_ch <= ks_done_ch;
                        if (ev0_prof_cand != stat_cur_prof) begin
                            stat_cur_prof <= ev0_prof_cand;
                            blank_cnt     <= blank_target_clks;
                            stat_sw_cnt   <= stat_sw_cnt + 16'd1;
                        end
                        // Chain precompute for ev=1
                        k_kick            <= 1'b1;
                        k_kick_ev0        <= 1'b0;
                        k_kick_ev_cnt     <= 16'd1;
                        k_kick_chm        <= act_chm;
                        k_kick_used       <= act_used_cnt;
                        k_kick_last_unmap <= ks_done_unmap;
                        next_ev_cnt       <= 16'd1;
                    end else begin
                        next_pred_ch    <= ks_done_ch;
                        next_pred_valid <= 1'b1;
                    end
                end

                case (stat_state)
                    ST_WAIT_EV0: begin
                        if (ble_target_aa_pulse && (ble_target_ble_ch == stat_cur_pred_ch)) begin
                            ev_ts_ns         <= ble_target_aa_ts;
                            next_ev_ts_ns    <= ble_target_aa_ts + act_intv_ns;
                            first_pkt_locked <= 1'b1;
                            ev_hit_seen      <= 1'b1;
                            stat_hit_cnt     <= stat_hit_cnt + 16'd1;
                            stat_state       <= ST_LOCKED;
                        end else if (stat_timestamp_ns >= act_win_guard_ns) begin
                            // Midpoint fallback (pre-registered in arm_p2)
                            ev_ts_ns         <= act_win_mid_ns;
                            next_ev_ts_ns    <= act_win_mid_ns + act_intv_ns;
                            first_pkt_locked <= 1'b0;
                            ev_hit_seen      <= 1'b0;
                            stat_miss_cnt    <= stat_miss_cnt + 16'd1;
                            stat_state       <= ST_LOCKED;
                        end
                    end

                    ST_LOCKED: begin
                        // Stage 1: Latch target AA hit timestamp error (breaks 64-bit sub -> add chain)
                        if (ble_target_aa_pulse && !ev_hit_seen && (ble_target_ble_ch == stat_cur_pred_ch)) begin
                            ev_hit_seen   <= 1'b1;
                            stat_hit_cnt  <= stat_hit_cnt + 16'd1;
                            aa_hit_p1     <= 1'b1;
                            aa_hit_ts_r   <= ble_target_aa_ts;
                            aa_hit_err_r  <= $signed(ble_target_aa_ts) - $signed(ev_ts_ns);
                            aa_hit_snap_r <= (!first_pkt_locked || wait_upd_ev);
                        end

                        // Stage 2: Apply snap or 1/4 drift correction on the cycle after AA hit
                        if (aa_hit_p1) begin
                            aa_hit_p1     <= 1'b0;
                            stat_drift_ns <= aa_hit_err_r[31:0];
                            if (!(ev_due_r && !holdoff_now)) begin
                                if (aa_hit_snap_r) begin
                                    if ((aa_hit_err_r >= -64'sd8_000_000) && (aa_hit_err_r <= 64'sd8_000_000)) begin
                                        ev_ts_ns         <= aa_hit_ts_r;
                                        next_ev_ts_ns    <= aa_hit_ts_r + act_intv_ns;
                                        first_pkt_locked <= 1'b1;
                                        wait_upd_ev      <= 1'b0;
                                    end
                                end else if (cfg_ble_hop_drift_en) begin
                                    // 1/4 proportional crystal drift correction clamped to +/-100 us
                                    if ((aa_hit_err_r >= -64'sd500_000) && (aa_hit_err_r <= 64'sd500_000)) begin
                                        if (aa_hit_err_r > 64'sd400_000)
                                            next_ev_ts_ns <= next_ev_ts_ns + 64'd100_000;
                                        else if (aa_hit_err_r < -64'sd400_000)
                                            next_ev_ts_ns <= next_ev_ts_ns - 64'd100_000;
                                        else
                                            next_ev_ts_ns <= $unsigned($signed(next_ev_ts_ns) + aa_hit_qtr_w);
                                    end
                                end
                            end
                        end

                        // Pre-switch to next event (next_ev_cnt) before next_ev_ts_ns
                        if (ev_due_r) begin
                            if (holdoff_now) begin
                                stat_holdoff_active <= 1'b1;
                                holdoff_clks        <= holdoff_clks + 18'd1;
                            end else begin
                                stat_holdoff_active <= 1'b0;
                                holdoff_clks        <= 18'd0;
                                ev_due_r            <= 1'b0;
                                upd_next_match_r    <= 1'b0;
                                chm_next_match_r    <= 1'b0;

                                if (!ev_hit_seen)
                                    stat_miss_cnt <= stat_miss_cnt + 16'd1;

                                if (next_prof_cand != stat_cur_prof) begin
                                    stat_cur_prof <= next_prof_cand;
                                    blank_cnt     <= blank_target_clks;
                                    stat_sw_cnt   <= stat_sw_cnt + 16'd1;
                                end

                                stat_cur_ev_cnt  <= next_ev_cnt;
                                stat_cur_pred_ch <= next_pred_ch;
                                ev_hit_seen      <= 1'b0;
                                next_pred_valid  <= 1'b0;

                                // Apply LL_CONNECTION_UPDATE_IND at its exact Instant event
                                if (upd_next_match_r) begin
                                    pend_upd_valid <= 1'b0;
                                    wait_upd_ev    <= 1'b1;
                                    act_intv_ns    <= pend_upd_intv_ns;
                                    ev_ts_ns       <= next_ev_ts_ns;
                                    next_ev_ts_ns  <= next_ev_ts_ns + pend_upd_first_step_ns;
                                end else begin
                                    ev_ts_ns      <= next_ev_ts_ns;
                                    next_ev_ts_ns <= next_ev_ts_ns + act_intv_ns;
                                end

                                // Apply LL_CHANNEL_MAP_IND when kicking k_ev_cnt == pend_chm_instant
                                if (chm_next_match_r) begin
                                    act_chm        <= pend_chm_val;
                                    act_used_cnt   <= pend_used_cnt;
                                    pend_chm_valid <= 1'b0;
                                    k_kick_chm     <= pend_chm_val;
                                    k_kick_used    <= pend_used_cnt;
                                end else begin
                                    k_kick_chm     <= act_chm;
                                    k_kick_used    <= act_used_cnt;
                                end

                                k_kick            <= 1'b1;
                                k_kick_ev0        <= 1'b0;
                                k_kick_ev_cnt     <= next_ev_cnt + 16'd1;
                                k_kick_last_unmap <= act_last_unmap;
                                next_ev_cnt       <= next_ev_cnt + 16'd1;
                            end
                        end else begin
                            stat_holdoff_active <= 1'b0;
                            holdoff_clks        <= 18'd0;
                        end
                    end

                    default: stat_state <= ST_IDLE;
                endcase
            end

            // Drive outputs
            pl_hop_pin_en <= cfg_ble_hop_en && cfg_ble_hop_pin_en;
            pl_hop_ctl_o  <= cfg_ble_hop_pin_shift ? {stat_cur_prof[2:0], 1'b0} : {1'b0, stat_cur_prof[2:0]};
            hop_blanking  <= (blank_cnt > 16'd0);

            if (!cfg_ble_hop_en || !cfg_ble_hop_pin_en)
                eff_lo_mhz <= cfg_fallback_lo_mhz;
            else if (stat_cur_prof == 3'd0)
                eff_lo_mhz <= cfg_lo_p0;
            else
                eff_lo_mhz <= cfg_lo_p1;
        end
    end

endmodule
