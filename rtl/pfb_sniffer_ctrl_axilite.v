`timescale 1ns / 1ps
// =============================================================================
// Module: pfb_sniffer_ctrl_axilite
// Description:
//   [Stage 2 / 3 / 5 Dual-Mode BLE + Classic BR/EDR - Synthesizable]
//   AXI4-Lite control & status register bank for the 32-ch dual-mode sniffer.
//   Power-on defaults enable immediate dual-mode BLE + Classic Inquiry capture!
//
//   Register Map (byte offsets, 0x00..0x7F):
//     0x00 (RW): CTRL          [0]=ble_en (def 1), [1]=br_en (def 1),
//                              [2]=br_edr_phase_en (def 0), [5:3]=br_max_err (def 2),
//                              [6]=br_promisc_en (def 1: All-MAC BCH(64,30) blind capture),
//                              [23:8]=lo_mhz (def 2417 / 2422)
//     0x04 (RW): ENV_THRESH    [16:0]=min envelope threshold (def 600)
//     0x08 (RW): CH_ENABLE     [31:0]=channel enable mask lo (ch 0..31, def 0xFFFFFFFF)
//     0x0C (RW): AA_ENABLE     [7:0]=BLE AA slot enable mask (def 0x01)
//     0x10 (RO): BLE_PKT_CNT   Total BLE "PFBS" packets emitted to DMA
//     0x14 (RO): BLE_DROP_CNT  BLE descriptor queue drops
//     0x18 (RO): TS_LO         Hardware timestamp_ns[31:0]
//     0x1C (RO): TS_HI         Hardware timestamp_ns[63:32]
//     0x20..0x3C (RW): AA_SLOT[0..7] (Slot 0 default = 0x8E89BED6)
//     0x40 (RO): VERSION       0x534E4635 ("SNF5" 32-ch) / 0x534E4636 ("SNF6" 48-ch)
//     0x44 (RW): BR_ENABLE     [3:0]=Classic BR/EDR Sync Word slot mask (def 0x3)
//     0x48 (RO): BR_PKT_CNT    Total Classic "PFBR" packets emitted to DMA
//     0x4C (RO): BR_DROP_CNT   Classic descriptor queue drops
//     0x50..0x6C (RW): BR_SW_LO/HI[0..3] (Slot 0=GIAC, Slot 1=LIAC)
//     0x70..0x7C (RW): BR_LAP[0..3]      (24-bit LAP tag: 0x9E8B33, 0x9E8B00, ...)
//     0x80 (RW): CH_ENABLE_HI  [15:0]=channel enable mask hi (ch 32..47, def 0xFFFF)
//     0x84..0xD4 (RW/RO): Stage 7 PL Classic BR/EDR Hop Controller registers ("SNF7")
//     0xD8..0xE0 (RW/RO): Stage 9 Dual-MAC Page Watch & Pair-Only Filter registers ("SNF9")
//     0xE4..0xE8 (RW/RO): Stage 10 DSP Control & Pool/PPM Telemetry registers ("SNFA")
//     0xEC (RW): Page phase shadows [10:0]=A, [26:16]=B (625 us slots); 0xD8 commits
//     0x100..0x13C (RW/RO): Stage 8 PL BLE CSA#1/CSA#2 Hop + LE 2M PHY registers ("SNF8")
// =============================================================================
module pfb_sniffer_ctrl_axilite #(
    parameter [31:0] VERSION_ID     = 32'h534E4641,
    parameter [15:0] DEFAULT_LO_MHZ = 16'd2422
) (
    input  wire        s_axi_aclk,
    input  wire        s_axi_aresetn,

    // AXI4-Lite Slave Interface (512B decoded, bits [8:2])
    input  wire [8:0]  s_axi_awaddr,
    input  wire        s_axi_awvalid,
    output reg         s_axi_awready,

    input  wire [31:0] s_axi_wdata,
    input  wire [3:0]  s_axi_wstrb,
    input  wire        s_axi_wvalid,
    output reg         s_axi_wready,

    output reg  [1:0]  s_axi_bresp,
    output reg         s_axi_bvalid,
    input  wire        s_axi_bready,

    input  wire [8:0]  s_axi_araddr,
    input  wire        s_axi_arvalid,
    output reg         s_axi_arready,

    output reg  [31:0] s_axi_rdata,
    output reg  [1:0]  s_axi_rresp,
    output reg         s_axi_rvalid,
    input  wire        s_axi_rready,

    // BLE Configuration outputs
    output reg         cfg_capture_en,
    output reg         cfg_ble_2m_en,
    output reg  [15:0] cfg_lo_mhz,
    output reg  [16:0] cfg_env_thresh,
    output reg  [31:0] cfg_ch_enable,
    output reg  [15:0] cfg_ch_enable_hi,
    output reg  [7:0]  cfg_aa_enable,
    output reg  [31:0] cfg_aa_slot0,
    output reg  [31:0] cfg_aa_slot1,
    output reg  [31:0] cfg_aa_slot2,
    output reg  [31:0] cfg_aa_slot3,
    output reg  [31:0] cfg_aa_slot4,
    output reg  [31:0] cfg_aa_slot5,
    output reg  [31:0] cfg_aa_slot6,
    output reg  [31:0] cfg_aa_slot7,

    // Classic BR/EDR Configuration outputs (Stage 5)
    output reg         cfg_br_capture_en,
    output reg         cfg_br_edr_phase_en,
    output reg         cfg_br_promisc_en,
    output reg  [2:0]  cfg_br_max_err,
    output reg  [3:0]  cfg_br_slot_enable,
    output reg  [63:0] cfg_br_sw0,
    output reg  [63:0] cfg_br_sw1,
    output reg  [63:0] cfg_br_sw2,
    output reg  [63:0] cfg_br_sw3,
    output reg  [23:0] cfg_br_lap0,
    output reg  [23:0] cfg_br_lap1,
    output reg  [23:0] cfg_br_lap2,
    output reg  [23:0] cfg_br_lap3,

    // Live status inputs
    input  wire [31:0] stat_pkt_cnt,
    input  wire [31:0] stat_drop_cnt,
    input  wire [63:0] stat_timestamp_ns,
    input  wire [31:0] stat_br_pkt_cnt,
    input  wire [31:0] stat_br_drop_cnt,

    // Stage 7 PL Hardware Hopping Configuration & Status ("SNF7")
    output reg         cfg_hop_en,
    output reg         cfg_hop_pin_en,
    output reg         cfg_hop_afh_en,
    output reg         cfg_hop_pin_shift,
    output reg         cfg_hop_sweep_en,
    output reg         cfg_hop_drift_lock_en,
    output reg         cfg_hop_holdoff_en,
    output reg         cfg_hop_target_only,
    output reg  [2:0]  cfg_hop_force_prof,
    output reg  [7:0]  cfg_hop_blank_us,
    output reg  [7:0]  cfg_hop_lead_us,
    output reg  [27:0] cfg_hop_uap_lap,
    output reg  [15:0] cfg_hop_lo_p0,
    output reg  [15:0] cfg_hop_lo_p1,
    output reg  [6:0]  cfg_hop_p0_hyst_max,
    output reg  [6:0]  cfg_hop_p1_hyst_min,
    output reg  [15:0] cfg_hop_sweep_dwell_ms,
    output reg         cfg_anchor_arm,
    output reg  [26:0] cfg_anchor_clk27,
    output reg  [63:0] cfg_anchor_ts_ns,
    output reg         cfg_afh_map_wr,
    output reg  [78:0] cfg_afh_bitmap,
    output reg  [6:0]  cfg_afh_used_cnt,
    output reg         cfg_afh_pend_arm,
    output reg         cfg_afh_pend_en,
    output reg  [26:0] cfg_afh_instant,
    output reg  [78:0] cfg_afh_pend_bitmap,
    output reg  [6:0]  cfg_afh_pend_used_cnt,

    input  wire [2:0]  stat_hop_cur_prof,
    input  wire        stat_hop_blanking,
    input  wire        stat_hop_holdoff_active,
    input  wire [6:0]  stat_hop_cur_pred_ch,
    input  wire [15:0] stat_hop_eff_lo_mhz,
    input  wire [26:0] stat_hop_cur_clk27,
    input  wire        stat_hop_locked,
    input  wire [31:0] stat_hop_sw_cnt,
    input  wire [31:0] stat_hop_hold_cnt,
    input  wire [15:0] stat_hop_hit_cnt,
    input  wire [15:0] stat_hop_miss_cnt,
    input  wire [31:0] stat_hop_drift_ns,

    // Stage 9 Dual-MAC Page Watch & Pair-Only Filter ("SNF9", 0xD8..0xE0)
    output reg         cfg_page_watch_en,
    output reg         cfg_pair_only,
    output reg         cfg_page_clk_wr,
    output reg  [1:0]  cfg_page_clk_valid,
    output reg  [4:0]  cfg_page_clk_a,
    output reg  [4:0]  cfg_page_clk_b,
    output reg  [10:0] cfg_page_phase_a,
    output reg  [10:0] cfg_page_phase_b,
    output reg  [7:0]  cfg_page_hold_ms,
    output reg         cfg_id_fast_end_en,
    output reg  [27:0] cfg_page_peer_uap_lap,

    input  wire [6:0]  stat_page_ch_a,
    input  wire [6:0]  stat_page_ch_b,
    input  wire        stat_page_band_locked,
    input  wire [6:0]  stat_page_hit_ch,
    input  wire        stat_page_hit_is_b,
    input  wire [6:0]  stat_page_lock_cnt,

    // Stage 10 DSP Control & Complex IQ / Pool / PPM Telemetry ("SNFA", 0xE4..0xE8)
    output reg         cfg_cfo_freeze_en,
    output reg         cfg_rel_rssi_end_en,
    output reg  [1:0]  cfg_snr_shift,
    output reg  [1:0]  cfg_adj_suppress_mode,
    output reg  [1:0]  cfg_ble_aa_max_err,
    output reg         cfg_hop_ppm_en,
    output reg         cfg_br_edr_iq_en,

    input  wire signed [15:0] stat_hop_ppm_q12,
    input  wire        [7:0]  stat_br_pool_peak,
    input  wire        [7:0]  stat_adj_suppressed_cnt,

    // Stage 8 PL BLE Hardware Hopping & LE 2M PHY ("SNF8")
    output reg         cfg_ble_hop_en,
    output reg         cfg_ble_hop_pin_en,
    output reg         cfg_ble_hop_chsel,
    output reg         cfg_ble_hop_pin_shift,
    output reg         cfg_ble_hop_drift_en,
    output reg         cfg_ble_hop_holdoff_en,
    output reg         cfg_ble_hop_focus,
    output reg  [7:0]  cfg_ble_hop_blank_us,
    output reg  [7:0]  cfg_ble_hop_lead_us,
    output reg         cfg_ble_hop_arm,
    output reg  [31:0] cfg_ble_hop_aa,
    output reg  [36:0] cfg_ble_hop_chm,
    output reg  [5:0]  cfg_ble_hop_used_cnt,
    output reg  [4:0]  cfg_ble_hop_inc,
    output reg  [15:0] cfg_ble_hop_intv,
    output reg  [15:0] cfg_ble_hop_winoff,
    output reg  [7:0]  cfg_ble_hop_winsz,
    output reg  [5:0]  cfg_ble_hop_p0_max,
    output reg  [5:0]  cfg_ble_hop_p1_min,
    output reg  [63:0] cfg_ble_hop_anchor_ts,
    output reg         cfg_ble_pend_chm_arm,
    output reg  [36:0] cfg_ble_pend_chm,
    output reg  [5:0]  cfg_ble_pend_used_cnt,
    output reg  [15:0] cfg_ble_pend_chm_instant,
    output reg         cfg_ble_pend_upd_arm,
    output reg  [15:0] cfg_ble_pend_intv,
    output reg  [15:0] cfg_ble_pend_winoff,
    output reg  [7:0]  cfg_ble_pend_winsz,
    output reg  [15:0] cfg_ble_pend_upd_instant,

    input  wire [2:0]  stat_ble_cur_prof,
    input  wire [1:0]  stat_ble_state,
    input  wire        stat_ble_blanking,
    input  wire        stat_ble_holdoff_active,
    input  wire [5:0]  stat_ble_cur_pred_ch,
    input  wire [15:0] stat_ble_eff_lo_mhz,
    input  wire [15:0] stat_ble_cur_ev_cnt,
    input  wire [15:0] stat_ble_hit_cnt,
    input  wire [15:0] stat_ble_miss_cnt,
    input  wire [15:0] stat_ble_sw_cnt,
    input  wire [31:0] stat_ble_2m_pkt_cnt
);

    reg        aw_latched;
    reg [8:0]  aw_addr_reg;
    reg        w_latched;
    reg [31:0] w_data_reg;

    wire wr_fire = aw_latched && w_latched && (!s_axi_bvalid || s_axi_bready);

    always @(posedge s_axi_aclk or negedge s_axi_aresetn) begin
        if (!s_axi_aresetn) begin
            s_axi_awready       <= 1'b0;
            s_axi_wready        <= 1'b0;
            s_axi_bvalid        <= 1'b0;
            s_axi_bresp         <= 2'b00;
            aw_latched          <= 1'b0;
            aw_addr_reg         <= 9'd0;
            w_latched           <= 1'b0;
            w_data_reg          <= 32'd0;

            // BLE defaults
            cfg_capture_en      <= 1'b1;
            cfg_ble_2m_en       <= 1'b1;
            cfg_lo_mhz          <= DEFAULT_LO_MHZ;
            cfg_env_thresh      <= 17'd600;
            cfg_ch_enable       <= 32'hFFFF_FFFF;
            cfg_ch_enable_hi    <= 16'hFFFF;
            cfg_aa_enable       <= 8'h01;
            cfg_aa_slot0        <= 32'h8E89BED6;
            cfg_aa_slot1        <= 32'd0;
            cfg_aa_slot2        <= 32'd0;
            cfg_aa_slot3        <= 32'd0;
            cfg_aa_slot4        <= 32'd0;
            cfg_aa_slot5        <= 32'd0;
            cfg_aa_slot6        <= 32'd0;
            cfg_aa_slot7        <= 32'd0;

            // Classic BR/EDR defaults: GIAC + LIAC + All-MAC Promiscuous BCH(64,30) enabled!
            cfg_br_capture_en   <= 1'b1;
            cfg_br_edr_phase_en <= 1'b0;
            cfg_br_promisc_en   <= 1'b1;
            cfg_br_max_err      <= 3'd2;
            cfg_br_slot_enable  <= 4'b0011;
            cfg_br_sw0          <= 64'h4E7A_2CCE_331A_3AE2; // GIAC (0x9E8B33)
            cfg_br_sw1          <= 64'h4E7A_2C01_EB45_C348; // LIAC (0x9E8B00)
            cfg_br_sw2          <= 64'd0;
            cfg_br_sw3          <= 64'd0;
            cfg_br_lap0         <= 24'h9E8B33;
            cfg_br_lap1         <= 24'h9E8B00;
            cfg_br_lap2         <= 24'd0;
            cfg_br_lap3         <= 24'd0;

            // Stage 7 PL Hopping defaults (power-on disabled = 100% Stage 6 compatible)
            cfg_hop_en             <= 1'b0;
            cfg_hop_pin_en         <= 1'b0;
            cfg_hop_afh_en         <= 1'b0;
            cfg_hop_pin_shift      <= 1'b1; // CTRL_IN[3:1] per ADI UG-570 silicon errata
            cfg_hop_sweep_en       <= 1'b0;
            cfg_hop_drift_lock_en  <= 1'b1;
            cfg_hop_holdoff_en     <= 1'b1;
            cfg_hop_target_only    <= 1'b0;
            cfg_hop_force_prof     <= 3'd0;
            cfg_hop_blank_us       <= 8'd32;
            cfg_hop_lead_us        <= 8'd55;
            cfg_hop_uap_lap        <= 28'd0;
            cfg_hop_lo_p0          <= 16'd2422;
            cfg_hop_lo_p1          <= 16'd2462;
            cfg_hop_p0_hyst_max    <= 7'd41;
            cfg_hop_p1_hyst_min    <= 7'd40;
            cfg_hop_sweep_dwell_ms <= 16'd250;
            cfg_anchor_arm         <= 1'b0;
            cfg_anchor_clk27       <= 27'd0;
            cfg_anchor_ts_ns       <= 64'd0;
            cfg_afh_map_wr         <= 1'b0;
            cfg_afh_bitmap         <= {79{1'b1}};
            cfg_afh_used_cnt       <= 7'd79;
            cfg_afh_pend_arm       <= 1'b0;
            cfg_afh_pend_en        <= 1'b0;
            cfg_afh_instant        <= 27'd0;
            cfg_afh_pend_bitmap    <= {79{1'b1}};
            cfg_afh_pend_used_cnt  <= 7'd79;

            // Stage 9 Dual-MAC Page Watch & Pair-Only Filter defaults (backward-compatible OFF)
            cfg_page_watch_en      <= 1'b0;
            cfg_pair_only          <= 1'b0;
            cfg_page_clk_wr        <= 1'b0;
            cfg_page_clk_valid     <= 2'd0;
            cfg_page_clk_a         <= 5'd0;
            cfg_page_clk_b         <= 5'd0;
            cfg_page_phase_a       <= 11'd0;
            cfg_page_phase_b       <= 11'd0;
            cfg_page_hold_ms       <= 8'd25;
            cfg_id_fast_end_en     <= 1'b1;
            cfg_page_peer_uap_lap  <= 28'd0;

            // Stage 10 DSP & Complex IQ defaults (all high-value enhancements ON by default)
            cfg_cfo_freeze_en      <= 1'b1;
            cfg_rel_rssi_end_en    <= 1'b1;
            cfg_snr_shift          <= 2'd1;  // +6 dB (2x noise floor)
            cfg_adj_suppress_mode  <= 2'd1;  // -6 dB adjacent-channel skirt suppress
            cfg_ble_aa_max_err     <= 2'd1;  // 1-bit BLE AA Hamming tolerance
            cfg_hop_ppm_en         <= 1'b1;  // 2nd-order crystal ppm integrator
            cfg_br_edr_iq_en       <= 1'b1;  // 16-bit AGC Complex IQ (phy=5) when EDR enabled

            // Stage 8 BLE Hopping defaults
            cfg_ble_hop_en           <= 1'b0;
            cfg_ble_hop_pin_en       <= 1'b0;
            cfg_ble_hop_chsel        <= 1'b0;
            cfg_ble_hop_pin_shift    <= 1'b1;
            cfg_ble_hop_drift_en     <= 1'b1;
            cfg_ble_hop_holdoff_en   <= 1'b1;
            cfg_ble_hop_focus        <= 1'b0;
            cfg_ble_hop_blank_us     <= 8'd32;
            cfg_ble_hop_lead_us      <= 8'd200;
            cfg_ble_hop_arm          <= 1'b0;
            cfg_ble_hop_aa           <= 32'd0;
            cfg_ble_hop_chm          <= {37{1'b1}};
            cfg_ble_hop_used_cnt     <= 6'd37;
            cfg_ble_hop_inc          <= 5'd7;
            cfg_ble_hop_intv         <= 16'd6;
            cfg_ble_hop_winoff       <= 16'd1;
            cfg_ble_hop_winsz        <= 8'd2;
            cfg_ble_hop_p0_max       <= 6'd19;
            cfg_ble_hop_p1_min       <= 6'd16;
            cfg_ble_hop_anchor_ts    <= 64'd0;
            cfg_ble_pend_chm_arm     <= 1'b0;
            cfg_ble_pend_chm         <= {37{1'b1}};
            cfg_ble_pend_used_cnt    <= 6'd37;
            cfg_ble_pend_chm_instant <= 16'd0;
            cfg_ble_pend_upd_arm     <= 1'b0;
            cfg_ble_pend_intv        <= 16'd6;
            cfg_ble_pend_winoff      <= 16'd1;
            cfg_ble_pend_winsz       <= 8'd2;
            cfg_ble_pend_upd_instant <= 16'd0;
        end else begin
            cfg_anchor_arm       <= 1'b0;
            cfg_afh_map_wr       <= 1'b0;
            cfg_afh_pend_arm     <= 1'b0;
            cfg_page_clk_wr      <= 1'b0;
            cfg_ble_hop_arm      <= 1'b0;
            cfg_ble_pend_chm_arm <= 1'b0;
            cfg_ble_pend_upd_arm <= 1'b0;
            if (!aw_latched && s_axi_awvalid && !s_axi_awready) begin
                s_axi_awready <= 1'b1;
                aw_latched    <= 1'b1;
                aw_addr_reg   <= s_axi_awaddr;
            end else begin
                s_axi_awready <= 1'b0;
            end

            if (!w_latched && s_axi_wvalid && !s_axi_wready) begin
                s_axi_wready <= 1'b1;
                w_latched    <= 1'b1;
                w_data_reg   <= s_axi_wdata;
            end else begin
                s_axi_wready <= 1'b0;
            end

            if (wr_fire) begin
                aw_latched   <= 1'b0;
                w_latched    <= 1'b0;
                s_axi_bvalid <= 1'b1;
                s_axi_bresp  <= 2'b00;

                case (aw_addr_reg[8:2])
                    7'h00: begin
                        cfg_capture_en      <= w_data_reg[0];
                        cfg_br_capture_en   <= w_data_reg[1];
                        cfg_br_edr_phase_en <= w_data_reg[2];
                        cfg_br_max_err      <= w_data_reg[5:3];
                        cfg_br_promisc_en   <= w_data_reg[6];
                        cfg_ble_2m_en       <= w_data_reg[7];
                        cfg_lo_mhz          <= w_data_reg[23:8];
                    end
                    7'h01: cfg_env_thresh     <= w_data_reg[16:0];
                    7'h02: cfg_ch_enable      <= w_data_reg;
                    7'h03: cfg_aa_enable      <= w_data_reg[7:0];
                    7'h08: cfg_aa_slot0       <= w_data_reg;
                    7'h09: cfg_aa_slot1       <= w_data_reg;
                    7'h0A: cfg_aa_slot2       <= w_data_reg;
                    7'h0B: cfg_aa_slot3       <= w_data_reg;
                    7'h0C: cfg_aa_slot4       <= w_data_reg;
                    7'h0D: cfg_aa_slot5       <= w_data_reg;
                    7'h0E: cfg_aa_slot6       <= w_data_reg;
                    7'h0F: cfg_aa_slot7       <= w_data_reg;
                    7'h11: cfg_br_slot_enable <= w_data_reg[3:0];
                    7'h14: cfg_br_sw0[31:0]   <= w_data_reg;
                    7'h15: cfg_br_sw0[63:32]  <= w_data_reg;
                    7'h16: cfg_br_sw1[31:0]   <= w_data_reg;
                    7'h17: cfg_br_sw1[63:32]  <= w_data_reg;
                    7'h18: cfg_br_sw2[31:0]   <= w_data_reg;
                    7'h19: cfg_br_sw2[63:32]  <= w_data_reg;
                    7'h1A: cfg_br_sw3[31:0]   <= w_data_reg;
                    7'h1B: cfg_br_sw3[63:32]  <= w_data_reg;
                    7'h1C: cfg_br_lap0        <= w_data_reg[23:0];
                    7'h1D: cfg_br_lap1        <= w_data_reg[23:0];
                    7'h1E: cfg_br_lap2        <= w_data_reg[23:0];
                    7'h1F: cfg_br_lap3        <= w_data_reg[23:0];
                    7'h20: cfg_ch_enable_hi   <= w_data_reg[15:0];
                    7'h21: begin
                        cfg_hop_en            <= w_data_reg[0];
                        cfg_hop_pin_en        <= w_data_reg[1];
                        cfg_hop_afh_en        <= w_data_reg[2];
                        cfg_hop_pin_shift     <= w_data_reg[3];
                        cfg_hop_sweep_en      <= w_data_reg[4];
                        cfg_hop_drift_lock_en <= w_data_reg[5];
                        cfg_hop_holdoff_en    <= w_data_reg[6];
                        cfg_hop_target_only   <= w_data_reg[7];
                        cfg_hop_force_prof    <= w_data_reg[10:8];
                        cfg_hop_blank_us      <= w_data_reg[23:16];
                        cfg_hop_lead_us       <= w_data_reg[31:24];
                    end
                    7'h22: cfg_hop_uap_lap        <= w_data_reg[27:0];
                    7'h23: begin
                        cfg_hop_lo_p0             <= w_data_reg[15:0];
                        cfg_hop_lo_p1             <= w_data_reg[31:16];
                    end
                    7'h24: begin
                        cfg_hop_p0_hyst_max       <= w_data_reg[6:0];
                        cfg_hop_p1_hyst_min       <= w_data_reg[14:8];
                        cfg_hop_sweep_dwell_ms    <= w_data_reg[31:16];
                    end
                    7'h25: begin
                        cfg_anchor_clk27          <= w_data_reg[26:0];
                        cfg_anchor_arm            <= w_data_reg[31];
                    end
                    7'h26: cfg_anchor_ts_ns[31:0]  <= w_data_reg;
                    7'h27: cfg_anchor_ts_ns[63:32] <= w_data_reg;
                    7'h28: cfg_afh_bitmap[31:0]    <= w_data_reg;
                    7'h29: cfg_afh_bitmap[63:32]   <= w_data_reg;
                    7'h2A: begin
                        cfg_afh_bitmap[78:64]     <= w_data_reg[14:0];
                        cfg_afh_used_cnt          <= w_data_reg[22:16];
                        cfg_afh_map_wr            <= 1'b1;
                    end
                    7'h2B: begin
                        cfg_afh_instant           <= w_data_reg[26:0];
                        cfg_afh_pend_en           <= w_data_reg[30];
                        cfg_afh_pend_arm          <= w_data_reg[31];
                    end
                    7'h2C: cfg_afh_pend_bitmap[31:0]  <= w_data_reg;
                    7'h2D: cfg_afh_pend_bitmap[63:32] <= w_data_reg;
                    7'h2E: begin
                        cfg_afh_pend_bitmap[78:64] <= w_data_reg[14:0];
                        cfg_afh_pend_used_cnt      <= w_data_reg[22:16];
                    end
                    7'h36: begin
                        cfg_page_watch_en         <= w_data_reg[0];
                        cfg_pair_only             <= w_data_reg[1];
                        cfg_page_clk_valid        <= w_data_reg[3:2];
                        cfg_page_clk_a            <= w_data_reg[8:4];
                        cfg_page_clk_b            <= w_data_reg[13:9];
                        cfg_page_hold_ms          <= w_data_reg[23:16];
                        cfg_id_fast_end_en        <= w_data_reg[24];
                        cfg_page_clk_wr           <= 1'b1;
                    end
                    7'h37: cfg_page_peer_uap_lap  <= w_data_reg[27:0];
                    7'h39: begin
                        cfg_cfo_freeze_en         <= w_data_reg[0];
                        cfg_rel_rssi_end_en       <= w_data_reg[1];
                        cfg_snr_shift             <= w_data_reg[3:2];
                        cfg_adj_suppress_mode     <= w_data_reg[5:4];
                        cfg_ble_aa_max_err        <= w_data_reg[7:6];
                        cfg_hop_ppm_en            <= w_data_reg[8];
                        cfg_br_edr_iq_en          <= w_data_reg[9];
                    end
                    7'h3B: begin
                        cfg_page_phase_a          <= w_data_reg[10:0];
                        cfg_page_phase_b          <= w_data_reg[26:16];
                    end
                    7'h40: begin
                        cfg_ble_hop_en            <= w_data_reg[0];
                        cfg_ble_hop_pin_en        <= w_data_reg[1];
                        cfg_ble_hop_chsel         <= w_data_reg[2];
                        cfg_ble_hop_pin_shift     <= w_data_reg[3];
                        cfg_ble_hop_drift_en      <= w_data_reg[4];
                        cfg_ble_hop_holdoff_en    <= w_data_reg[5];
                        cfg_ble_hop_focus         <= w_data_reg[6];
                        cfg_ble_hop_blank_us      <= w_data_reg[15:8];
                        cfg_ble_hop_lead_us       <= w_data_reg[23:16];
                        cfg_ble_hop_arm           <= w_data_reg[31];
                    end
                    7'h41: cfg_ble_hop_aa             <= w_data_reg;
                    7'h42: cfg_ble_hop_chm[31:0]      <= w_data_reg;
                    7'h43: begin
                        cfg_ble_hop_chm[36:32]    <= w_data_reg[4:0];
                        cfg_ble_hop_used_cnt      <= w_data_reg[13:8];
                        cfg_ble_hop_inc           <= w_data_reg[20:16];
                    end
                    7'h44: begin
                        cfg_ble_hop_intv          <= w_data_reg[15:0];
                        cfg_ble_hop_winoff        <= w_data_reg[31:16];
                    end
                    7'h45: begin
                        cfg_ble_hop_winsz         <= w_data_reg[7:0];
                        cfg_ble_hop_p0_max        <= w_data_reg[13:8];
                        cfg_ble_hop_p1_min        <= w_data_reg[21:16];
                    end
                    7'h46: cfg_ble_hop_anchor_ts[31:0]  <= w_data_reg;
                    7'h47: cfg_ble_hop_anchor_ts[63:32] <= w_data_reg;
                    7'h48: cfg_ble_pend_chm[31:0]       <= w_data_reg;
                    7'h49: begin
                        cfg_ble_pend_chm[36:32]   <= w_data_reg[4:0];
                        cfg_ble_pend_used_cnt     <= w_data_reg[13:8];
                        cfg_ble_pend_chm_instant  <= w_data_reg[29:14];
                        cfg_ble_pend_chm_arm      <= w_data_reg[31];
                    end
                    7'h4A: begin
                        cfg_ble_pend_intv         <= w_data_reg[15:0];
                        cfg_ble_pend_winoff       <= w_data_reg[31:16];
                    end
                    7'h4B: begin
                        cfg_ble_pend_winsz        <= w_data_reg[7:0];
                        cfg_ble_pend_upd_instant  <= w_data_reg[23:8];
                        cfg_ble_pend_upd_arm      <= w_data_reg[31];
                    end
                    default: ;
                endcase
            end else if (s_axi_bvalid && s_axi_bready) begin
                s_axi_bvalid <= 1'b0;
            end
        end
    end

    // Read channel
    always @(posedge s_axi_aclk or negedge s_axi_aresetn) begin
        if (!s_axi_aresetn) begin
            s_axi_arready <= 1'b0;
            s_axi_rvalid  <= 1'b0;
            s_axi_rresp   <= 2'b00;
            s_axi_rdata   <= 32'd0;
        end else begin
            if (!s_axi_rvalid && s_axi_arvalid && !s_axi_arready) begin
                s_axi_arready <= 1'b1;
                s_axi_rvalid  <= 1'b1;
                s_axi_rresp   <= 2'b00;
                case (s_axi_araddr[8:2])
                    7'h00: s_axi_rdata <= {8'd0, cfg_lo_mhz, cfg_ble_2m_en, cfg_br_promisc_en, cfg_br_max_err,
                                           cfg_br_edr_phase_en, cfg_br_capture_en, cfg_capture_en};
                    7'h01: s_axi_rdata <= {15'd0, cfg_env_thresh};
                    7'h02: s_axi_rdata <= cfg_ch_enable;
                    7'h03: s_axi_rdata <= {24'd0, cfg_aa_enable};
                    7'h04: s_axi_rdata <= stat_pkt_cnt;
                    7'h05: s_axi_rdata <= stat_drop_cnt;
                    7'h06: s_axi_rdata <= stat_timestamp_ns[31:0];
                    7'h07: s_axi_rdata <= stat_timestamp_ns[63:32];
                    7'h08: s_axi_rdata <= cfg_aa_slot0;
                    7'h09: s_axi_rdata <= cfg_aa_slot1;
                    7'h0A: s_axi_rdata <= cfg_aa_slot2;
                    7'h0B: s_axi_rdata <= cfg_aa_slot3;
                    7'h0C: s_axi_rdata <= cfg_aa_slot4;
                    7'h0D: s_axi_rdata <= cfg_aa_slot5;
                    7'h0E: s_axi_rdata <= cfg_aa_slot6;
                    7'h0F: s_axi_rdata <= cfg_aa_slot7;
                    7'h10: s_axi_rdata <= VERSION_ID;
                    7'h11: s_axi_rdata <= {28'd0, cfg_br_slot_enable};
                    7'h12: s_axi_rdata <= stat_br_pkt_cnt;
                    7'h13: s_axi_rdata <= stat_br_drop_cnt;
                    7'h14: s_axi_rdata <= cfg_br_sw0[31:0];
                    7'h15: s_axi_rdata <= cfg_br_sw0[63:32];
                    7'h16: s_axi_rdata <= cfg_br_sw1[31:0];
                    7'h17: s_axi_rdata <= cfg_br_sw1[63:32];
                    7'h18: s_axi_rdata <= cfg_br_sw2[31:0];
                    7'h19: s_axi_rdata <= cfg_br_sw2[63:32];
                    7'h1A: s_axi_rdata <= cfg_br_sw3[31:0];
                    7'h1B: s_axi_rdata <= cfg_br_sw3[63:32];
                    7'h1C: s_axi_rdata <= {8'd0, cfg_br_lap0};
                    7'h1D: s_axi_rdata <= {8'd0, cfg_br_lap1};
                    7'h1E: s_axi_rdata <= {8'd0, cfg_br_lap2};
                    7'h1F: s_axi_rdata <= {8'd0, cfg_br_lap3};
                    7'h20: s_axi_rdata <= {16'd0, cfg_ch_enable_hi};
                    7'h21: s_axi_rdata <= {cfg_hop_lead_us, cfg_hop_blank_us, 5'd0, cfg_hop_force_prof,
                                           cfg_hop_target_only, cfg_hop_holdoff_en, cfg_hop_drift_lock_en,
                                           cfg_hop_sweep_en, cfg_hop_pin_shift, cfg_hop_afh_en,
                                           cfg_hop_pin_en, cfg_hop_en};
                    7'h22: s_axi_rdata <= {4'd0, cfg_hop_uap_lap};
                    7'h23: s_axi_rdata <= {cfg_hop_lo_p1, cfg_hop_lo_p0};
                    7'h24: s_axi_rdata <= {cfg_hop_sweep_dwell_ms, 1'b0, cfg_hop_p1_hyst_min, 1'b0, cfg_hop_p0_hyst_max};
                    7'h25: s_axi_rdata <= {5'd0, cfg_anchor_clk27};
                    7'h26: s_axi_rdata <= cfg_anchor_ts_ns[31:0];
                    7'h27: s_axi_rdata <= cfg_anchor_ts_ns[63:32];
                    7'h28: s_axi_rdata <= cfg_afh_bitmap[31:0];
                    7'h29: s_axi_rdata <= cfg_afh_bitmap[63:32];
                    7'h2A: s_axi_rdata <= {9'd0, cfg_afh_used_cnt, 1'b0, cfg_afh_bitmap[78:64]};
                    7'h2B: s_axi_rdata <= {1'b0, cfg_afh_pend_en, 3'd0, cfg_afh_instant};
                    7'h2C: s_axi_rdata <= cfg_afh_pend_bitmap[31:0];
                    7'h2D: s_axi_rdata <= cfg_afh_pend_bitmap[63:32];
                    7'h2E: s_axi_rdata <= {9'd0, cfg_afh_pend_used_cnt, 1'b0, cfg_afh_pend_bitmap[78:64]};
                    7'h30: s_axi_rdata <= {4'd0, stat_hop_eff_lo_mhz, stat_hop_cur_pred_ch,
                                           stat_hop_holdoff_active, stat_hop_blanking, stat_hop_cur_prof};
                    7'h31: s_axi_rdata <= {stat_hop_locked, 4'd0, stat_hop_cur_clk27};
                    7'h32: s_axi_rdata <= stat_hop_sw_cnt;
                    7'h33: s_axi_rdata <= stat_hop_hold_cnt;
                    7'h34: s_axi_rdata <= {stat_hop_miss_cnt, stat_hop_hit_cnt};
                    7'h35: s_axi_rdata <= stat_hop_drift_ns;
                    7'h36: s_axi_rdata <= {7'd0, cfg_id_fast_end_en, cfg_page_hold_ms, 2'd0,
                                           cfg_page_clk_b, cfg_page_clk_a, cfg_page_clk_valid,
                                           cfg_pair_only, cfg_page_watch_en};
                    7'h37: s_axi_rdata <= {4'd0, cfg_page_peer_uap_lap};
                    7'h38: s_axi_rdata <= {stat_page_lock_cnt, stat_page_hit_is_b, 1'b0,
                                           stat_page_hit_ch, stat_page_band_locked,
                                           stat_page_ch_b, 1'b0, stat_page_ch_a};
                    7'h39: s_axi_rdata <= {22'd0, cfg_br_edr_iq_en, cfg_hop_ppm_en, cfg_ble_aa_max_err,
                                           cfg_adj_suppress_mode, cfg_snr_shift, cfg_rel_rssi_end_en, cfg_cfo_freeze_en};
                    7'h3A: s_axi_rdata <= {stat_adj_suppressed_cnt, stat_br_pool_peak, stat_hop_ppm_q12};
                    7'h3B: s_axi_rdata <= {5'd0, cfg_page_phase_b, 5'd0, cfg_page_phase_a};
                    7'h40: s_axi_rdata <= {8'd0, cfg_ble_hop_lead_us, cfg_ble_hop_blank_us, 1'b0,
                                           cfg_ble_hop_focus, cfg_ble_hop_holdoff_en, cfg_ble_hop_drift_en,
                                           cfg_ble_hop_pin_shift, cfg_ble_hop_chsel, cfg_ble_hop_pin_en, cfg_ble_hop_en};
                    7'h41: s_axi_rdata <= cfg_ble_hop_aa;
                    7'h42: s_axi_rdata <= cfg_ble_hop_chm[31:0];
                    7'h43: s_axi_rdata <= {11'd0, cfg_ble_hop_inc, 2'd0, cfg_ble_hop_used_cnt, 3'd0, cfg_ble_hop_chm[36:32]};
                    7'h44: s_axi_rdata <= {cfg_ble_hop_winoff, cfg_ble_hop_intv};
                    7'h45: s_axi_rdata <= {10'd0, cfg_ble_hop_p1_min, 2'd0, cfg_ble_hop_p0_max, cfg_ble_hop_winsz};
                    7'h46: s_axi_rdata <= cfg_ble_hop_anchor_ts[31:0];
                    7'h47: s_axi_rdata <= cfg_ble_hop_anchor_ts[63:32];
                    7'h4C: s_axi_rdata <= {4'd0, stat_ble_eff_lo_mhz, stat_ble_holdoff_active, stat_ble_blanking,
                                           stat_ble_cur_pred_ch, stat_ble_state, stat_ble_cur_prof[1:0]};
                    7'h4D: s_axi_rdata <= {stat_ble_hit_cnt, stat_ble_cur_ev_cnt};
                    7'h4E: s_axi_rdata <= {stat_ble_miss_cnt, stat_ble_sw_cnt};
                    7'h4F: s_axi_rdata <= stat_ble_2m_pkt_cnt;
                    default: s_axi_rdata <= 32'd0;
                endcase
            end else begin
                s_axi_arready <= 1'b0;
                if (s_axi_rvalid && s_axi_rready)
                    s_axi_rvalid <= 1'b0;
            end
        end
    end

endmodule
