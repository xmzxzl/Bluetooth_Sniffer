`timescale 1ns / 1ps
// =============================================================================
// Module: bt_sniffer_48ch_engine
// Description:
//   [Stage 6 - 48-Channel Dual-Mode BLE + Classic BR/EDR Top Wrapper for BD]
//   Drops cleanly behind `polyphase_channelizer_48ch_top` at 125 MHz PL clock
//   (48 MSPS wideband IQ -> 48 ch x 2 MSPS = 96 MSPS TDM, 76.8% duty cycle):
//     - tdm_cordic_gfsk_demod    (48-ch TDM CORDIC atan2 + phase + CFO + noise)
//     - tdm_ble_sync_framer      (48-ch TDM BLE AA sync, 8 ns timestamp, 4 BRAM)
//     - tdm_bredr_sync_framer    (48-ch TDM Classic BR/EDR + All-MAC BCH, 72 BRAM)
//     - pfb_sniffer_ctrl_axilite (PS AXI4-Lite control/status, ver="SNF6", LO=2422)
// =============================================================================
module bt_sniffer_48ch_engine (
    input  wire               clk,
    input  wire               rst_n,

    // Input from polyphase_channelizer_48ch_top (ch_idx 0..47, 1 MHz / 2 MSPS)
    input  wire        [31:0] s_axis_tdata,
    input  wire        [5:0]  s_axis_ch_idx,
    input  wire               s_axis_tvalid,
    input  wire               s_axis_tlast,
    output wire               s_axis_tready,

    // Input from polyphase_channelizer_24ch_top (ch_idx 0..23, 2 MHz / 4 MSPS BLE 2M PHY)
    input  wire        [31:0] s_axis_2m_tdata,
    input  wire        [4:0]  s_axis_2m_ch_idx,
    input  wire               s_axis_2m_tvalid,
    input  wire               s_axis_2m_tlast,
    output wire               s_axis_2m_tready,

    // AXI4-Lite Slave (connect to axi_cpu_interconnect @ 0x43C00000, 512B decoded)
    input  wire        [8:0]  s_axi_awaddr,
    input  wire               s_axi_awvalid,
    output wire               s_axi_awready,
    input  wire        [31:0] s_axi_wdata,
    input  wire        [3:0]  s_axi_wstrb,
    input  wire               s_axi_wvalid,
    output wire               s_axi_wready,
    output wire        [1:0]  s_axi_bresp,
    output wire               s_axi_bvalid,
    input  wire               s_axi_bready,
    input  wire        [8:0]  s_axi_araddr,
    input  wire               s_axi_arvalid,
    output wire               s_axi_arready,
    output wire        [31:0] s_axi_rdata,
    output wire        [1:0]  s_axi_rresp,
    output wire               s_axi_rvalid,
    input  wire               s_axi_rready,

    // 64-bit DMA FIFO write interface -> axi_ad9361_adc_dma
    output wire               dma_fifo_wr_en,
    output wire        [63:0] dma_fifo_wr_din,
    output wire               dma_fifo_wr_sync,

    // Stage 7 Hardware Fast-Lock Pin Control -> AD9361 CTRL_IN[3:0] via system_top
    output wire               pl_hop_pin_en,
    output wire        [3:0]  pl_hop_ctl_o,

    // Live debug monitors (ch_idx=28 = 2402 MHz BLE Ch37 / BR Ch0 @ LO=2422)
    output wire               dbg_pkt_pulse,
    output wire        [5:0]  dbg_pkt_ch,
    output wire        [8:0]  dbg_pkt_len,
    output wire        [31:0] dbg_pkt_cnt,
    output reg  signed [15:0] dbg_ch28_dphi,
    output reg         [16:0] dbg_ch28_env
);

    assign s_axis_tready    = 1'b1;
    assign s_axis_2m_tready = 1'b1;

    // BLE & Shared Control wires
    wire        cfg_capture_en;
    wire        cfg_ble_2m_en;
    wire [15:0] cfg_lo_mhz;
    wire [16:0] cfg_env_thresh;
    wire [31:0] cfg_ch_enable_lo;
    wire [15:0] cfg_ch_enable_hi;
    wire [47:0] cfg_ch_enable_48 = {cfg_ch_enable_hi, cfg_ch_enable_lo};
    wire [7:0]  cfg_aa_enable;
    wire [31:0] cfg_aa_slot0, cfg_aa_slot1, cfg_aa_slot2, cfg_aa_slot3;
    wire [31:0] cfg_aa_slot4, cfg_aa_slot5, cfg_aa_slot6, cfg_aa_slot7;

    // Classic BR/EDR Control wires
    wire        cfg_br_capture_en;
    wire        cfg_br_edr_phase_en;
    wire        cfg_br_promisc_en;
    wire [2:0]  cfg_br_max_err;
    wire [3:0]  cfg_br_slot_enable;
    wire [63:0] cfg_br_sw0, cfg_br_sw1, cfg_br_sw2, cfg_br_sw3;
    wire [23:0] cfg_br_lap0, cfg_br_lap1, cfg_br_lap2, cfg_br_lap3;

    wire [63:0] stat_timestamp_ns;
    wire [31:0] stat_1m_pkt_cnt, stat_1m_drop_cnt;
    wire [31:0] stat_2m_pkt_cnt, stat_2m_drop_cnt;
    wire [31:0] stat_pkt_cnt  = stat_1m_pkt_cnt + stat_2m_pkt_cnt;
    wire [31:0] stat_drop_cnt = stat_1m_drop_cnt + stat_2m_drop_cnt;
    wire [31:0] stat_br_pkt_cnt;
    wire [31:0] stat_br_drop_cnt;
    assign dbg_pkt_cnt = stat_pkt_cnt + stat_br_pkt_cnt;

    // Stage 7 PL Hopping Controller wires
    wire        cfg_hop_en, cfg_hop_pin_en, cfg_hop_afh_en, cfg_hop_pin_shift;
    wire        cfg_hop_sweep_en, cfg_hop_drift_lock_en, cfg_hop_holdoff_en, cfg_hop_target_only;
    wire [2:0]  cfg_hop_force_prof;
    wire [7:0]  cfg_hop_blank_us, cfg_hop_lead_us;
    wire [31:0] cfg_hop_uap_lap;
    wire [15:0] cfg_hop_lo_p0, cfg_hop_lo_p1;
    wire [6:0]  cfg_hop_p0_hyst_max, cfg_hop_p1_hyst_min;
    wire [15:0] cfg_hop_sweep_dwell_ms;
    wire        cfg_anchor_arm;
    wire [26:0] cfg_anchor_clk27;
    wire [63:0] cfg_anchor_ts_ns;
    wire        cfg_afh_map_wr;
    wire [78:0] cfg_afh_bitmap;
    wire [6:0]  cfg_afh_used_cnt;
    wire        cfg_afh_pend_arm, cfg_afh_pend_en;
    wire [26:0] cfg_afh_instant;
    wire [78:0] cfg_afh_pend_bitmap;
    wire [6:0]  cfg_afh_pend_used_cnt;

    wire [2:0]  stat_hop_cur_prof;
    wire        stat_hop_blanking, stat_hop_holdoff_active;
    wire [6:0]  stat_hop_cur_pred_ch;
    wire [15:0] stat_hop_eff_lo_mhz;
    wire [26:0] stat_hop_cur_clk27;
    wire        stat_hop_locked;
    wire [31:0] stat_hop_sw_cnt, stat_hop_hold_cnt;
    wire [15:0] stat_hop_hit_cnt, stat_hop_miss_cnt;
    wire [31:0] stat_hop_drift_ns;

    wire [15:0] eff_lo_mhz;
    wire        eff_hop_blanking;
    wire        eff_br_target_only;
    wire [15:0] br_eff_lo_mhz, ble_eff_lo_mhz;
    wire        br_hop_blanking, ble_hop_blanking;
    wire        br_hop_pin_en, ble_hop_pin_en;
    wire [3:0]  br_hop_ctl_o, ble_hop_ctl_o;
    wire        br_eff_target_only;
    wire        br_target_capturing;
    wire        br_target_ac_pulse;
    wire [6:0]  br_target_rf_ch;

    // Stage 9 Dual-MAC Page Watch & Pair-Only Filter wires ("SNF9")
    wire        cfg_page_watch_en, cfg_pair_only, cfg_page_clk_wr, cfg_id_fast_end_en;
    wire [1:0]  cfg_page_clk_valid;
    wire [4:0]  cfg_page_clk_a, cfg_page_clk_b;
    wire [10:0] cfg_page_phase_a, cfg_page_phase_b;
    wire [7:0]  cfg_page_hold_ms;
    wire [27:0] cfg_page_peer_uap_lap;
    wire        br_pair_candidate, br_pair_ac_pulse, br_pair_hit_is_b;
    wire [6:0]  br_pair_rf_ch;
    wire [6:0]  stat_page_ch_a, stat_page_ch_b, stat_page_hit_ch, stat_page_lock_cnt;
    wire        stat_page_band_locked, stat_page_hit_is_b;

    // Stage 8 BLE Hop Controller wires
    wire        cfg_ble_hop_en, cfg_ble_hop_pin_en, cfg_ble_hop_chsel, cfg_ble_hop_pin_shift;
    wire        cfg_ble_hop_drift_en, cfg_ble_hop_holdoff_en, cfg_ble_hop_focus, cfg_ble_hop_arm;
    wire [7:0]  cfg_ble_hop_blank_us, cfg_ble_hop_lead_us;
    wire [31:0] cfg_ble_hop_aa;
    wire [36:0] cfg_ble_hop_chm;
    wire [5:0]  cfg_ble_hop_used_cnt;
    wire [4:0]  cfg_ble_hop_inc;
    wire [15:0] cfg_ble_hop_intv, cfg_ble_hop_winoff;
    wire [7:0]  cfg_ble_hop_winsz;
    wire [5:0]  cfg_ble_hop_p0_max, cfg_ble_hop_p1_min;
    wire [63:0] cfg_ble_hop_anchor_ts;
    wire        cfg_ble_pend_chm_arm, cfg_ble_pend_upd_arm;
    wire [36:0] cfg_ble_pend_chm;
    wire [5:0]  cfg_ble_pend_used_cnt;
    wire [15:0] cfg_ble_pend_chm_instant, cfg_ble_pend_intv, cfg_ble_pend_winoff, cfg_ble_pend_upd_instant;
    wire [7:0]  cfg_ble_pend_winsz;

    wire [2:0]  stat_ble_cur_prof;
    wire [1:0]  stat_ble_state;
    wire        stat_ble_holdoff_active;
    wire [5:0]  stat_ble_cur_pred_ch;
    wire [15:0] stat_ble_cur_ev_cnt, stat_ble_hit_cnt, stat_ble_miss_cnt, stat_ble_sw_cnt;

    wire        ble1m_target_cap, ble1m_aa_pulse;
    wire [5:0]  ble1m_ble_ch;
    wire [63:0] ble1m_aa_ts;
    wire        ble2m_target_cap, ble2m_aa_pulse;
    wire [5:0]  ble2m_ble_ch;
    wire [63:0] ble2m_aa_ts;

    wire        ble_target_capturing = ble1m_target_cap | ble2m_target_cap;
    wire        ble_target_aa_pulse  = ble1m_aa_pulse   | ble2m_aa_pulse;
    wire [5:0]  ble_target_ble_ch    = ble2m_aa_pulse ? ble2m_ble_ch : ble1m_ble_ch;
    wire [63:0] ble_target_aa_ts     = ble2m_aa_pulse ? ble2m_aa_ts  : ble1m_aa_ts;

    assign eff_lo_mhz         = cfg_ble_hop_en ? ble_eff_lo_mhz   : br_eff_lo_mhz;
    assign eff_hop_blanking   = cfg_ble_hop_en ? ble_hop_blanking : br_hop_blanking;
    assign pl_hop_pin_en      = cfg_ble_hop_en ? ble_hop_pin_en   : br_hop_pin_en;
    assign pl_hop_ctl_o       = cfg_ble_hop_en ? ble_hop_ctl_o    : br_hop_ctl_o;
    assign eff_br_target_only = !cfg_ble_hop_en && br_eff_target_only;

    // Shared 1M + 2M Demod -> Framers wires
    wire               cfg_cfo_freeze_en, cfg_rel_rssi_end_en, cfg_hop_ppm_en, cfg_br_edr_iq_en;
    wire        [1:0]  cfg_snr_shift, cfg_adj_suppress_mode, cfg_ble_aa_max_err;
    wire signed [15:0] stat_hop_ppm_q12;
    wire        [7:0]  stat_br_pool_peak, stat_adj_suppressed_cnt;

    wire        [47:0] ble1m_ch_cap_mask, br_ch_cap_mask;
    wire        [23:0] ble2m_ch_cap_mask;
    wire        [47:0] ch1m_locked_mask = ble1m_ch_cap_mask | br_ch_cap_mask;

    wire               demod_valid;
    wire        [5:0]  demod_ch_idx;
    wire               demod_bit;
    wire signed [15:0] demod_dphi_corr;
    wire signed [15:0] demod_cfo;
    wire        [16:0] demod_env;
    wire        [16:0] demod_noise;
    wire signed [15:0] demod_phi;
    wire signed [15:0] demod_i;
    wire signed [15:0] demod_q;
    wire               demod_snr_ok;
    wire               demod_adj_ok;

    wire               demod2m_valid;
    wire        [4:0]  demod2m_ch_idx;
    wire               demod2m_bit;
    wire signed [15:0] demod2m_dphi_corr;
    wire signed [15:0] demod2m_cfo;
    wire        [16:0] demod2m_env;
    wire        [16:0] demod2m_noise;
    wire signed [15:0] demod2m_phi;
    wire signed [15:0] demod2m_i;
    wire signed [15:0] demod2m_q;
    wire               demod2m_snr_ok;
    wire               demod2m_adj_ok;

    // Monitor Ch37 / BR Ch0 (ch_idx = 28 -> 2422 + 28 - 48 = 2402 MHz)
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            dbg_ch28_dphi <= 16'sd0;
            dbg_ch28_env  <= 17'd0;
        end else if (demod_valid && (demod_ch_idx == 6'd28)) begin
            dbg_ch28_dphi <= demod_dphi_corr;
            dbg_ch28_env  <= demod_env;
        end
    end

    // Packet-atomic 3-way round-robin DMA arbiter ("PFBS-1M" <-> "PFBS-2M" <-> "PFBR")
    wire        ble_dma_req,   ble_dma_busy,   ble_wr_en,   ble_wr_sync;
    wire [63:0] ble_wr_din;
    wire        ble2m_dma_req, ble2m_dma_busy, ble2m_wr_en, ble2m_wr_sync;
    wire [63:0] ble2m_wr_din;
    wire        br_dma_req,    br_dma_busy,    br_wr_en,    br_wr_sync;
    wire [63:0] br_wr_din;

    reg  [1:0]  arb_rr; // 0->BLE1M first, 1->BLE2M first, 2->BR first
    wire        any_dma_busy = ble_dma_busy || ble2m_dma_busy || br_dma_busy;
    reg         ble_dma_gnt, ble2m_dma_gnt, br_dma_gnt;

    always @(*) begin
        ble_dma_gnt   = 1'b0;
        ble2m_dma_gnt = 1'b0;
        br_dma_gnt    = 1'b0;
        if (!any_dma_busy) begin
            case (arb_rr)
                2'd0: begin
                    if      (ble_dma_req)   ble_dma_gnt   = 1'b1;
                    else if (ble2m_dma_req) ble2m_dma_gnt = 1'b1;
                    else if (br_dma_req)    br_dma_gnt    = 1'b1;
                end
                2'd1: begin
                    if      (ble2m_dma_req) ble2m_dma_gnt = 1'b1;
                    else if (br_dma_req)    br_dma_gnt    = 1'b1;
                    else if (ble_dma_req)   ble_dma_gnt   = 1'b1;
                end
                default: begin
                    if      (br_dma_req)    br_dma_gnt    = 1'b1;
                    else if (ble_dma_req)   ble_dma_gnt   = 1'b1;
                    else if (ble2m_dma_req) ble2m_dma_gnt = 1'b1;
                end
            endcase
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            arb_rr <= 2'd0;
        else if (ble_dma_gnt)
            arb_rr <= 2'd1;
        else if (ble2m_dma_gnt)
            arb_rr <= 2'd2;
        else if (br_dma_gnt)
            arb_rr <= 2'd0;
    end

    assign dma_fifo_wr_en   = ble_wr_en | ble2m_wr_en | br_wr_en;
    // Assert sync on every valid 64-bit DMA beat so ADI axi_dmac (SYNC_TRANSFER_START=1)
    // never drops packet tails at DDR3 ring segment boundaries.
    assign dma_fifo_wr_sync = dma_fifo_wr_en;
    assign dma_fifo_wr_din  = ble_wr_en   ? ble_wr_din   :
                              ble2m_wr_en ? ble2m_wr_din :
                                            br_wr_din;

    pfb_sniffer_ctrl_axilite #(
        .VERSION_ID     (32'h534E4641), // "SNFA" / SNF10 (Dynamic BRAM Pool + 16b Complex IQ + CFO Freeze + PPM)
        .DEFAULT_LO_MHZ (16'd2422)
    ) u_ctrl (
        .s_axi_aclk          (clk),
        .s_axi_aresetn       (rst_n),
        .s_axi_awaddr        (s_axi_awaddr),
        .s_axi_awvalid       (s_axi_awvalid),
        .s_axi_awready       (s_axi_awready),
        .s_axi_wdata         (s_axi_wdata),
        .s_axi_wstrb         (s_axi_wstrb),
        .s_axi_wvalid        (s_axi_wvalid),
        .s_axi_wready        (s_axi_wready),
        .s_axi_bresp         (s_axi_bresp),
        .s_axi_bvalid        (s_axi_bvalid),
        .s_axi_bready        (s_axi_bready),
        .s_axi_araddr        (s_axi_araddr),
        .s_axi_arvalid       (s_axi_arvalid),
        .s_axi_arready       (s_axi_arready),
        .s_axi_rdata         (s_axi_rdata),
        .s_axi_rresp         (s_axi_rresp),
        .s_axi_rvalid        (s_axi_rvalid),
        .s_axi_rready        (s_axi_rready),
        .cfg_capture_en      (cfg_capture_en),
        .cfg_ble_2m_en       (cfg_ble_2m_en),
        .cfg_lo_mhz          (cfg_lo_mhz),
        .cfg_env_thresh      (cfg_env_thresh),
        .cfg_ch_enable       (cfg_ch_enable_lo),
        .cfg_ch_enable_hi    (cfg_ch_enable_hi),
        .cfg_aa_enable       (cfg_aa_enable),
        .cfg_aa_slot0        (cfg_aa_slot0),
        .cfg_aa_slot1        (cfg_aa_slot1),
        .cfg_aa_slot2        (cfg_aa_slot2),
        .cfg_aa_slot3        (cfg_aa_slot3),
        .cfg_aa_slot4        (cfg_aa_slot4),
        .cfg_aa_slot5        (cfg_aa_slot5),
        .cfg_aa_slot6        (cfg_aa_slot6),
        .cfg_aa_slot7        (cfg_aa_slot7),
        .cfg_br_capture_en   (cfg_br_capture_en),
        .cfg_br_edr_phase_en (cfg_br_edr_phase_en),
        .cfg_br_promisc_en   (cfg_br_promisc_en),
        .cfg_br_max_err      (cfg_br_max_err),
        .cfg_br_slot_enable  (cfg_br_slot_enable),
        .cfg_br_sw0          (cfg_br_sw0),
        .cfg_br_sw1          (cfg_br_sw1),
        .cfg_br_sw2          (cfg_br_sw2),
        .cfg_br_sw3          (cfg_br_sw3),
        .cfg_br_lap0         (cfg_br_lap0),
        .cfg_br_lap1         (cfg_br_lap1),
        .cfg_br_lap2         (cfg_br_lap2),
        .cfg_br_lap3         (cfg_br_lap3),
        .stat_pkt_cnt        (stat_pkt_cnt),
        .stat_drop_cnt       (stat_drop_cnt),
        .stat_timestamp_ns   (stat_timestamp_ns),
        .stat_br_pkt_cnt     (stat_br_pkt_cnt),
        .stat_br_drop_cnt    (stat_br_drop_cnt),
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
        .stat_hop_cur_prof      (stat_hop_cur_prof),
        .stat_hop_blanking      (stat_hop_blanking),
        .stat_hop_holdoff_active(stat_hop_holdoff_active),
        .stat_hop_cur_pred_ch   (stat_hop_cur_pred_ch),
        .stat_hop_eff_lo_mhz    (stat_hop_eff_lo_mhz),
        .stat_hop_cur_clk27     (stat_hop_cur_clk27),
        .stat_hop_locked        (stat_hop_locked),
        .stat_hop_sw_cnt        (stat_hop_sw_cnt),
        .stat_hop_hold_cnt      (stat_hop_hold_cnt),
        .stat_hop_hit_cnt       (stat_hop_hit_cnt),
        .stat_hop_miss_cnt      (stat_hop_miss_cnt),
        .stat_hop_drift_ns      (stat_hop_drift_ns),
        .cfg_page_watch_en      (cfg_page_watch_en),
        .cfg_pair_only          (cfg_pair_only),
        .cfg_page_clk_wr        (cfg_page_clk_wr),
        .cfg_page_clk_valid     (cfg_page_clk_valid),
        .cfg_page_clk_a         (cfg_page_clk_a),
        .cfg_page_clk_b         (cfg_page_clk_b),
        .cfg_page_phase_a       (cfg_page_phase_a),
        .cfg_page_phase_b       (cfg_page_phase_b),
        .cfg_page_hold_ms       (cfg_page_hold_ms),
        .cfg_id_fast_end_en     (cfg_id_fast_end_en),
        .cfg_page_peer_uap_lap  (cfg_page_peer_uap_lap),
        .stat_page_ch_a         (stat_page_ch_a),
        .stat_page_ch_b         (stat_page_ch_b),
        .stat_page_band_locked  (stat_page_band_locked),
        .stat_page_hit_ch       (stat_page_hit_ch),
        .stat_page_hit_is_b     (stat_page_hit_is_b),
        .stat_page_lock_cnt     (stat_page_lock_cnt),
        .cfg_cfo_freeze_en      (cfg_cfo_freeze_en),
        .cfg_rel_rssi_end_en    (cfg_rel_rssi_end_en),
        .cfg_snr_shift          (cfg_snr_shift),
        .cfg_adj_suppress_mode  (cfg_adj_suppress_mode),
        .cfg_ble_aa_max_err     (cfg_ble_aa_max_err),
        .cfg_hop_ppm_en         (cfg_hop_ppm_en),
        .cfg_br_edr_iq_en       (cfg_br_edr_iq_en),
        .stat_hop_ppm_q12       (stat_hop_ppm_q12),
        .stat_br_pool_peak      (stat_br_pool_peak),
        .stat_adj_suppressed_cnt(stat_adj_suppressed_cnt),
        .cfg_ble_hop_en         (cfg_ble_hop_en),
        .cfg_ble_hop_pin_en     (cfg_ble_hop_pin_en),
        .cfg_ble_hop_chsel      (cfg_ble_hop_chsel),
        .cfg_ble_hop_pin_shift  (cfg_ble_hop_pin_shift),
        .cfg_ble_hop_drift_en   (cfg_ble_hop_drift_en),
        .cfg_ble_hop_holdoff_en (cfg_ble_hop_holdoff_en),
        .cfg_ble_hop_focus      (cfg_ble_hop_focus),
        .cfg_ble_hop_blank_us   (cfg_ble_hop_blank_us),
        .cfg_ble_hop_lead_us    (cfg_ble_hop_lead_us),
        .cfg_ble_hop_arm        (cfg_ble_hop_arm),
        .cfg_ble_hop_aa         (cfg_ble_hop_aa),
        .cfg_ble_hop_chm        (cfg_ble_hop_chm),
        .cfg_ble_hop_used_cnt   (cfg_ble_hop_used_cnt),
        .cfg_ble_hop_inc        (cfg_ble_hop_inc),
        .cfg_ble_hop_intv       (cfg_ble_hop_intv),
        .cfg_ble_hop_winoff     (cfg_ble_hop_winoff),
        .cfg_ble_hop_winsz      (cfg_ble_hop_winsz),
        .cfg_ble_hop_p0_max     (cfg_ble_hop_p0_max),
        .cfg_ble_hop_p1_min     (cfg_ble_hop_p1_min),
        .cfg_ble_hop_anchor_ts  (cfg_ble_hop_anchor_ts),
        .cfg_ble_pend_chm_arm   (cfg_ble_pend_chm_arm),
        .cfg_ble_pend_chm       (cfg_ble_pend_chm),
        .cfg_ble_pend_used_cnt  (cfg_ble_pend_used_cnt),
        .cfg_ble_pend_chm_instant (cfg_ble_pend_chm_instant),
        .cfg_ble_pend_upd_arm   (cfg_ble_pend_upd_arm),
        .cfg_ble_pend_intv      (cfg_ble_pend_intv),
        .cfg_ble_pend_winoff    (cfg_ble_pend_winoff),
        .cfg_ble_pend_winsz     (cfg_ble_pend_winsz),
        .cfg_ble_pend_upd_instant (cfg_ble_pend_upd_instant),
        .stat_ble_cur_prof      (stat_ble_cur_prof),
        .stat_ble_state         (stat_ble_state),
        .stat_ble_blanking      (ble_hop_blanking),
        .stat_ble_holdoff_active(stat_ble_holdoff_active),
        .stat_ble_cur_pred_ch   (stat_ble_cur_pred_ch),
        .stat_ble_eff_lo_mhz    (ble_eff_lo_mhz),
        .stat_ble_cur_ev_cnt    (stat_ble_cur_ev_cnt),
        .stat_ble_hit_cnt       (stat_ble_hit_cnt),
        .stat_ble_miss_cnt      (stat_ble_miss_cnt),
        .stat_ble_sw_cnt        (stat_ble_sw_cnt),
        .stat_ble_2m_pkt_cnt    (stat_2m_pkt_cnt)
    );

    pl_bt_hop_controller #(
        .CLK_PERIOD_NS (8),
        .SLOT_CLKS     (78125)
    ) u_hop (
        .clk                    (clk),
        .rst_n                  (rst_n),
        .stat_timestamp_ns      (stat_timestamp_ns),
        .cfg_hop_en             (cfg_hop_en && !cfg_ble_hop_en),
        .cfg_hop_pin_en         (cfg_hop_pin_en && !cfg_ble_hop_en),
        .cfg_hop_afh_en         (cfg_hop_afh_en),
        .cfg_hop_pin_shift      (cfg_hop_pin_shift),
        .cfg_hop_sweep_en       (cfg_hop_sweep_en),
        .cfg_hop_drift_lock_en  (cfg_hop_drift_lock_en),
        .cfg_hop_holdoff_en     (cfg_hop_holdoff_en),
        .cfg_hop_target_only    (cfg_hop_target_only),
        .cfg_hop_force_prof     (cfg_hop_force_prof),
        .cfg_hop_blank_us       (cfg_hop_blank_us),
        .cfg_hop_lead_us        (cfg_hop_lead_us),
        .cfg_hop_uap_lap        (cfg_hop_uap_lap[27:0]),
        .cfg_hop_lo_p0          (cfg_hop_lo_p0),
        .cfg_hop_lo_p1          (cfg_hop_lo_p1),
        .cfg_hop_p0_hyst_max    (cfg_hop_p0_hyst_max),
        .cfg_hop_p1_hyst_min    (cfg_hop_p1_hyst_min),
        .cfg_hop_sweep_dwell_ms (cfg_hop_sweep_dwell_ms),
        .cfg_fallback_lo_mhz    (cfg_lo_mhz),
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
        .cfg_page_hold_ms       (cfg_page_hold_ms),
        .cfg_page_peer_uap_lap  (cfg_page_peer_uap_lap),
        .br_pair_candidate      (br_pair_candidate),
        .br_pair_ac_pulse       (br_pair_ac_pulse),
        .br_pair_hit_is_b       (br_pair_hit_is_b),
        .br_pair_rf_ch          (br_pair_rf_ch),
        .stat_page_ch_a         (stat_page_ch_a),
        .stat_page_ch_b         (stat_page_ch_b),
        .stat_page_band_locked  (stat_page_band_locked),
        .stat_page_hit_ch       (stat_page_hit_ch),
        .stat_page_hit_is_b     (stat_page_hit_is_b),
        .stat_page_lock_cnt     (stat_page_lock_cnt),
        .pl_hop_pin_en          (br_hop_pin_en),
        .pl_hop_ctl_o           (br_hop_ctl_o),
        .eff_lo_mhz             (br_eff_lo_mhz),
        .hop_blanking           (br_hop_blanking),
        .eff_target_only        (br_eff_target_only),
        .stat_cur_prof          (stat_hop_cur_prof),
        .stat_blanking          (stat_hop_blanking),
        .stat_holdoff_active    (stat_hop_holdoff_active),
        .stat_cur_pred_ch       (stat_hop_cur_pred_ch),
        .stat_eff_lo_mhz        (stat_hop_eff_lo_mhz),
        .stat_cur_clk27         (stat_hop_cur_clk27),
        .stat_locked            (stat_hop_locked),
        .stat_sw_cnt            (stat_hop_sw_cnt),
        .stat_hold_cnt          (stat_hop_hold_cnt),
        .stat_hit_cnt           (stat_hop_hit_cnt),
        .stat_miss_cnt          (stat_hop_miss_cnt),
        .stat_drift_ns          (stat_hop_drift_ns),
        .cfg_hop_ppm_en         (cfg_hop_ppm_en),
        .stat_ppm_q12           (stat_hop_ppm_q12)
    );

    pl_ble_hop_controller #(
        .CLK_PERIOD_NS (8)
    ) u_ble_hop (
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
        .cfg_lo_p0             (cfg_hop_lo_p0),
        .cfg_lo_p1             (cfg_hop_lo_p1),
        .cfg_fallback_lo_mhz   (cfg_lo_mhz),
        .cfg_pend_chm_arm      (cfg_ble_pend_chm_arm),
        .cfg_pend_chm          (cfg_ble_pend_chm),
        .cfg_pend_used_cnt     (cfg_ble_pend_used_cnt),
        .cfg_pend_chm_instant  (cfg_ble_pend_chm_instant),
        .cfg_pend_upd_arm      (cfg_ble_pend_upd_arm),
        .cfg_pend_intv         (cfg_ble_pend_intv),
        .cfg_pend_winoff       (cfg_ble_pend_winoff),
        .cfg_pend_winsz        (cfg_ble_pend_winsz),
        .cfg_pend_upd_instant  (cfg_ble_pend_upd_instant),
        .ble_target_capturing  (ble_target_capturing),
        .ble_target_aa_pulse   (ble_target_aa_pulse),
        .ble_target_ble_ch     (ble_target_ble_ch),
        .ble_target_aa_ts      (ble_target_aa_ts),
        .pl_hop_pin_en         (ble_hop_pin_en),
        .pl_hop_ctl_o          (ble_hop_ctl_o),
        .eff_lo_mhz            (ble_eff_lo_mhz),
        .hop_blanking          (ble_hop_blanking),
        .stat_cur_prof         (stat_ble_cur_prof),
        .stat_cur_pred_ch      (stat_ble_cur_pred_ch),
        .stat_cur_ev_cnt       (stat_ble_cur_ev_cnt),
        .stat_state            (stat_ble_state),
        .stat_holdoff_active   (stat_ble_holdoff_active),
        .stat_sw_cnt           (stat_ble_sw_cnt),
        .stat_hit_cnt          (stat_ble_hit_cnt),
        .stat_miss_cnt         (stat_ble_miss_cnt),
        .stat_drift_ns         ()
    );

    tdm_cordic_gfsk_demod #(
        .NUM_CH    (48),
        .CH_W      (6),
        .MEM_DEPTH (64)
    ) u_demod (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .cfg_env_thresh        (cfg_env_thresh),
        .cfg_cfo_freeze_en     (cfg_cfo_freeze_en),
        .cfg_snr_shift         (cfg_snr_shift),
        .cfg_adj_suppress_mode (cfg_adj_suppress_mode),
        .in_ch_locked          (ch1m_locked_mask),
        .s_axis_tdata          (s_axis_tdata),
        .s_axis_ch_idx         (s_axis_ch_idx),
        .s_axis_tvalid         (s_axis_tvalid),
        .out_valid             (demod_valid),
        .out_ch_idx            (demod_ch_idx),
        .out_bit               (demod_bit),
        .out_dphi_corr         (demod_dphi_corr),
        .out_cfo               (demod_cfo),
        .out_env               (demod_env),
        .out_noise             (demod_noise),
        .out_phi               (demod_phi),
        .out_i                 (demod_i),
        .out_q                 (demod_q),
        .out_snr_ok            (demod_snr_ok),
        .out_adj_ok            (demod_adj_ok)
    );

    tdm_ble_sync_framer #(
        .NUM_CH        (48),
        .CH_W          (6),
        .MEM_DEPTH     (64),
        .CLK_PERIOD_NS (8), // 125 MHz -> exact 8 ns tick
        .CH_STEP_MHZ   (1),
        .PHY_CODE      (4'h0)
    ) u_framer (
        .clk                  (clk),
        .rst_n                (rst_n),
        .cfg_capture_en       (cfg_capture_en && !eff_hop_blanking && !eff_br_target_only && !cfg_pair_only),
        .cfg_rel_rssi_end_en  (cfg_rel_rssi_end_en),
        .cfg_aa_max_err       (cfg_ble_aa_max_err),
        .cfg_lo_mhz           (eff_lo_mhz),
        .cfg_env_thresh       (cfg_env_thresh),
        .cfg_ch_enable        (cfg_ch_enable_48),
        .cfg_aa_enable        ((cfg_ble_hop_en && cfg_ble_hop_focus) ? (cfg_aa_enable & 8'hFE) : cfg_aa_enable),
        .cfg_aa_slot0         (cfg_aa_slot0),
        .cfg_aa_slot1         (cfg_aa_slot1),
        .cfg_aa_slot2         (cfg_aa_slot2),
        .cfg_aa_slot3         (cfg_aa_slot3),
        .cfg_aa_slot4         (cfg_aa_slot4),
        .cfg_aa_slot5         (cfg_aa_slot5),
        .cfg_aa_slot6         (cfg_aa_slot6),
        .cfg_aa_slot7         (cfg_aa_slot7),
        .in_valid             (demod_valid),
        .in_ch_idx            (demod_ch_idx),
        .in_bit               (demod_bit),
        .in_cfo               (demod_cfo),
        .in_env               (demod_env),
        .in_noise             (demod_noise),
        .in_snr_ok            (demod_snr_ok),
        .in_adj_ok            (demod_adj_ok),
        .ch_capturing_mask    (ble1m_ch_cap_mask),
        .dma_gnt              (ble_dma_gnt),
        .dma_req              (ble_dma_req),
        .dma_busy             (ble_dma_busy),
        .dma_fifo_wr_en       (ble_wr_en),
        .dma_fifo_wr_din      (ble_wr_din),
        .dma_fifo_wr_sync     (ble_wr_sync),
        .cfg_target_aa        (cfg_ble_hop_en ? cfg_ble_hop_aa : 32'd0),
        .ble_target_capturing (ble1m_target_cap),
        .ble_target_aa_pulse  (ble1m_aa_pulse),
        .ble_target_ble_ch    (ble1m_ble_ch),
        .ble_target_aa_ts     (ble1m_aa_ts),
        .stat_timestamp_ns    (stat_timestamp_ns),
        .stat_pkt_cnt         (stat_1m_pkt_cnt),
        .stat_drop_cnt        (stat_1m_drop_cnt),
        .dbg_pkt_pulse        (dbg_pkt_pulse),
        .dbg_pkt_ch           (dbg_pkt_ch),
        .dbg_pkt_len          (dbg_pkt_len)
    );

    // Parallel BLE LE 2M PHY Demodulator & Framer (24 ch @ 4 MSPS = 2 sps for 2 Mbps)
    tdm_cordic_gfsk_demod #(
        .NUM_CH    (24),
        .CH_W      (5),
        .MEM_DEPTH (32)
    ) u_demod_2m (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .cfg_env_thresh        (cfg_env_thresh),
        .cfg_cfo_freeze_en     (cfg_cfo_freeze_en),
        .cfg_snr_shift         (cfg_snr_shift),
        .cfg_adj_suppress_mode (cfg_adj_suppress_mode),
        .in_ch_locked          (ble2m_ch_cap_mask),
        .s_axis_tdata          (s_axis_2m_tdata),
        .s_axis_ch_idx         (s_axis_2m_ch_idx),
        .s_axis_tvalid         (s_axis_2m_tvalid),
        .out_valid             (demod2m_valid),
        .out_ch_idx            (demod2m_ch_idx),
        .out_bit               (demod2m_bit),
        .out_dphi_corr         (demod2m_dphi_corr),
        .out_cfo               (demod2m_cfo),
        .out_env               (demod2m_env),
        .out_noise             (demod2m_noise),
        .out_phi               (demod2m_phi),
        .out_i                 (demod2m_i),
        .out_q                 (demod2m_q),
        .out_snr_ok            (demod2m_snr_ok),
        .out_adj_ok            (demod2m_adj_ok)
    );

    tdm_ble_sync_framer #(
        .NUM_CH        (24),
        .CH_W          (5),
        .MEM_DEPTH     (32),
        .CLK_PERIOD_NS (8),
        .CH_STEP_MHZ   (2),
        .PHY_CODE      (4'h2)
    ) u_framer_2m (
        .clk                  (clk),
        .rst_n                (rst_n),
        .cfg_capture_en       (cfg_capture_en && cfg_ble_2m_en && !eff_hop_blanking && !eff_br_target_only && !cfg_pair_only),
        .cfg_rel_rssi_end_en  (cfg_rel_rssi_end_en),
        .cfg_aa_max_err       (cfg_ble_aa_max_err),
        .cfg_lo_mhz           (eff_lo_mhz),
        .cfg_env_thresh       (cfg_env_thresh),
        .cfg_ch_enable        (24'hFF_FFFF),
        .cfg_aa_enable        (cfg_aa_enable & 8'hFE),
        .cfg_aa_slot0         (cfg_aa_slot0),
        .cfg_aa_slot1         (cfg_aa_slot1),
        .cfg_aa_slot2         (cfg_aa_slot2),
        .cfg_aa_slot3         (cfg_aa_slot3),
        .cfg_aa_slot4         (cfg_aa_slot4),
        .cfg_aa_slot5         (cfg_aa_slot5),
        .cfg_aa_slot6         (cfg_aa_slot6),
        .cfg_aa_slot7         (cfg_aa_slot7),
        .in_valid             (demod2m_valid),
        .in_ch_idx            (demod2m_ch_idx),
        .in_bit               (demod2m_bit),
        .in_cfo               (demod2m_cfo),
        .in_env               (demod2m_env),
        .in_noise             (demod2m_noise),
        .in_snr_ok            (demod2m_snr_ok),
        .in_adj_ok            (demod2m_adj_ok),
        .ch_capturing_mask    (ble2m_ch_cap_mask),
        .dma_gnt              (ble2m_dma_gnt),
        .dma_req              (ble2m_dma_req),
        .dma_busy             (ble2m_dma_busy),
        .dma_fifo_wr_en       (ble2m_wr_en),
        .dma_fifo_wr_din      (ble2m_wr_din),
        .dma_fifo_wr_sync     (ble2m_wr_sync),
        .cfg_target_aa        (cfg_ble_hop_en ? cfg_ble_hop_aa : 32'd0),
        .ble_target_capturing (ble2m_target_cap),
        .ble_target_aa_pulse  (ble2m_aa_pulse),
        .ble_target_ble_ch    (ble2m_ble_ch),
        .ble_target_aa_ts     (ble2m_aa_ts),
        .stat_timestamp_ns    (),
        .stat_pkt_cnt         (stat_2m_pkt_cnt),
        .stat_drop_cnt        (stat_2m_drop_cnt),
        .dbg_pkt_pulse        (),
        .dbg_pkt_ch           (),
        .dbg_pkt_len          ()
    );

    tdm_bredr_sync_framer #(
        .NUM_CH    (48),
        .CH_W      (6),
        .MEM_DEPTH (64)
    ) u_bredr_framer (
        .clk                     (clk),
        .rst_n                   (rst_n),
        .cfg_capture_en          (cfg_br_capture_en && !(cfg_ble_hop_en && cfg_ble_hop_focus)),
        .cfg_edr_phase_en        (cfg_br_edr_phase_en),
        .cfg_edr_iq_en           (cfg_br_edr_iq_en),
        .cfg_rel_rssi_end_en     (cfg_rel_rssi_end_en),
        .cfg_promisc_en          (cfg_br_promisc_en),
        .cfg_max_err             (cfg_br_max_err),
        .cfg_lo_mhz              (eff_lo_mhz),
        .cfg_env_thresh          (cfg_env_thresh),
        .cfg_ch_enable           (cfg_ch_enable_48),
        .cfg_slot_enable         (cfg_br_slot_enable),
        .cfg_sw0                 (cfg_br_sw0),
        .cfg_sw1                 (cfg_br_sw1),
        .cfg_sw2                 (cfg_br_sw2),
        .cfg_sw3                 (cfg_br_sw3),
        .cfg_lap0                (cfg_br_lap0),
        .cfg_lap1                (cfg_br_lap1),
        .cfg_lap2                (cfg_br_lap2),
        .cfg_lap3                (cfg_br_lap3),
        .hop_blanking            (eff_hop_blanking),
        .cfg_target_only         (eff_br_target_only),
        .cfg_target_lap          (cfg_hop_uap_lap[23:0]),
        .cfg_pair_only           (cfg_pair_only),
        .cfg_id_fast_end_en      (cfg_id_fast_end_en),
        .hop_locked              (stat_hop_locked),
        .hop_cur_clk6            (stat_hop_cur_clk27[5:0]),
        .hop_uap                 (cfg_hop_uap_lap[31:24]),
        .br_target_capturing     (br_target_capturing),
        .br_target_ac_pulse      (br_target_ac_pulse),
        .br_target_rf_ch         (br_target_rf_ch),
        .br_pair_candidate       (br_pair_candidate),
        .br_pair_ac_pulse        (br_pair_ac_pulse),
        .br_pair_hit_is_b        (br_pair_hit_is_b),
        .br_pair_rf_ch           (br_pair_rf_ch),
        .ch_capturing_mask       (br_ch_cap_mask),
        .shared_timestamp_ns     (stat_timestamp_ns),
        .in_valid                (demod_valid),
        .in_ch_idx               (demod_ch_idx),
        .in_bit                  (demod_bit),
        .in_cfo                  (demod_cfo),
        .in_env                  (demod_env),
        .in_noise                (demod_noise),
        .in_phi                  (demod_phi),
        .in_i                    (demod_i),
        .in_q                    (demod_q),
        .in_snr_ok               (demod_snr_ok),
        .in_adj_ok               (demod_adj_ok),
        .dma_gnt                 (br_dma_gnt),
        .dma_req                 (br_dma_req),
        .dma_busy                (br_dma_busy),
        .dma_fifo_wr_en          (br_wr_en),
        .dma_fifo_wr_din         (br_wr_din),
        .dma_fifo_wr_sync        (br_wr_sync),
        .stat_pkt_cnt            (stat_br_pkt_cnt),
        .stat_drop_cnt           (stat_br_drop_cnt),
        .stat_pool_peak          (stat_br_pool_peak),
        .stat_adj_suppressed_cnt (stat_adj_suppressed_cnt)
    );

endmodule
