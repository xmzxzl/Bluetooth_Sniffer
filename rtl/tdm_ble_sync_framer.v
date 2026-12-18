`timescale 1ns / 1ps
// =============================================================================
// Module: tdm_ble_sync_framer
// Description:
//   [Stage 2 - Synthesizable, 32-Channel Parallel TDM BLE 1M Packet Engine]
//   Processes all 32 PFB channels simultaneously at 100 MHz (1 ch/clk):
//   1. Maintains dual-phase (2 sps) 40-bit shift registers per channel.
//   2. Matches Preamble + 32-bit Access Address against 8 configurable AA slots
//      (Slot 0 defaults to BLE Adv AA 0x8E89BED6; Slots 1..7 for Stage 3
//      dynamic connection AA tracking).
//   3. On AA match: stamps 64-bit hardware nanosecond timestamp (10 ns tick),
//      initializes BLE 7-bit de-whitening LFSR for that channel's logical BLE
//      channel (computed from cfg_lo_mhz + ch_idx), reads 2-byte PDU Header
//      to get exact PDU length (up to 255 bytes), collects PDU + 3B CRC into
//      per-channel BRAM packet buffer, and queues packet for 64-bit DMA output.
//   4. Arbiter drains completed packets into unified 32-byte header ("PFBS")
//      + 8-byte aligned payload frames on `dma_fifo_wr_*` (64-bit).
// =============================================================================
module tdm_ble_sync_framer #(
    parameter integer NUM_CH        = 32,
    parameter integer CH_W          = 5,
    parameter integer MEM_DEPTH     = 32,
    parameter integer CLK_PERIOD_NS = 10,
    parameter integer CH_STEP_MHZ   = 1,
    parameter [3:0]   PHY_CODE      = 4'h0
) (
    input  wire               clk,
    input  wire               rst_n,

    // Runtime configuration from AXI-Lite control block
    input  wire               cfg_capture_en,
    input  wire               cfg_rel_rssi_end_en,
    input  wire        [1:0]  cfg_aa_max_err,    // 0=exact 32b AA, 1..2=Hamming bit tolerance
    input  wire        [15:0] cfg_lo_mhz,       // Default 2417 (32-ch) / 2422 (48-ch)
    input  wire        [16:0] cfg_env_thresh,   // Minimum envelope to allow AA match
    input  wire [NUM_CH-1:0]  cfg_ch_enable,    // Channel enable mask
    input  wire        [7:0]  cfg_aa_enable,    // 8-bit AA slot enable (bit0=1 default)
    input  wire        [31:0] cfg_aa_slot0,
    input  wire        [31:0] cfg_aa_slot1,
    input  wire        [31:0] cfg_aa_slot2,
    input  wire        [31:0] cfg_aa_slot3,
    input  wire        [31:0] cfg_aa_slot4,
    input  wire        [31:0] cfg_aa_slot5,
    input  wire        [31:0] cfg_aa_slot6,
    input  wire        [31:0] cfg_aa_slot7,

    // Input from tdm_cordic_gfsk_demod
    input  wire               in_valid,
    input  wire [CH_W-1:0]    in_ch_idx,
    input  wire               in_bit,
    input  wire signed [15:0] in_cfo,
    input  wire        [16:0] in_env,
    input  wire        [16:0] in_noise,
    input  wire               in_snr_ok,
    input  wire               in_adj_ok,

    // Active capture state per channel (for CFO freeze in demodulator)
    output reg  [NUM_CH-1:0]  ch_capturing_mask,

    // 64-bit DMA FIFO write interface (axi_ad9361_adc_dma) + Dual-Mode Arbiter
    input  wire               dma_gnt,
    output wire               dma_req,
    output wire               dma_busy,
    output reg                dma_fifo_wr_en,
    output reg         [63:0] dma_fifo_wr_din,
    output reg                dma_fifo_wr_sync,

    // Live status & debug monitors
    input  wire        [31:0] cfg_target_aa,
    output wire               ble_target_capturing,
    output reg                ble_target_aa_pulse,
    output reg         [5:0]  ble_target_ble_ch,
    output reg         [63:0] ble_target_aa_ts,

    output reg         [63:0] stat_timestamp_ns,
    output reg         [31:0] stat_pkt_cnt,
    output reg         [31:0] stat_drop_cnt,
    output reg                dbg_pkt_pulse,
    output reg  [CH_W-1:0]    dbg_pkt_ch,
    output reg         [8:0]  dbg_pkt_len
);

    localparam [31:0] PKT_MAGIC   = 32'h50464253; // "PFBS"
    localparam [63:0] CLK_STEP_NS = CLK_PERIOD_NS;

    localparam [1:0] ST_SEARCH    = 2'd0;
    localparam [1:0] ST_RECV_HDR  = 2'd1;
    localparam [1:0] ST_RECV_BODY = 2'd2;

    // -------------------------------------------------------------------------
    // Free-running 64-bit hardware nanosecond timestamp (+10 ns @100M, +8 ns @125M)
    // -------------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            stat_timestamp_ns <= 64'd0;
        else
            stat_timestamp_ns <= stat_timestamp_ns + CLK_STEP_NS;
    end

    // -------------------------------------------------------------------------
    // Helper: Convert (lo_mhz, ch_idx) -> {is_ble_valid, rf_ch[5:0], ble_ch[5:0]}
    // -------------------------------------------------------------------------
    localparam signed [16:0] HALF_CH_S = NUM_CH / 2;
    localparam signed [16:0] NUM_CH_S  = NUM_CH;
    localparam signed [16:0] CH_STEP_S = CH_STEP_MHZ;

    function [12:0] map_pfb_to_ble;
        input [15:0]     lo_mhz;
        input [CH_W-1:0] ch_idx;
        reg signed [16:0] ch_ext;
        reg signed [16:0] offset_mhz;
        reg signed [16:0] freq_mhz;
        reg [6:0]         rf_ch;
        reg [5:0]         ble_ch;
        reg               valid_ble;
        begin
            ch_ext     = $signed({{(17-CH_W){1'b0}}, ch_idx});
            offset_mhz = (ch_ext < HALF_CH_S) ? ch_ext : (ch_ext - NUM_CH_S);
            freq_mhz   = $signed({1'b0, lo_mhz}) + (offset_mhz * CH_STEP_S);
            if ((freq_mhz >= 17'sd2402) && (freq_mhz <= 17'sd2480) && (freq_mhz[0] == 1'b0)) begin
                valid_ble = 1'b1;
                rf_ch     = (freq_mhz - 17'sd2402) >> 1; // 0..39
                if (rf_ch == 7'd0)
                    ble_ch = 6'd37;
                else if (rf_ch == 7'd12)
                    ble_ch = 6'd38;
                else if (rf_ch == 7'd39)
                    ble_ch = 6'd39;
                else if (rf_ch <= 7'd11)
                    ble_ch = rf_ch[5:0] - 6'd1;
                else
                    ble_ch = rf_ch[5:0] - 6'd2;
            end else begin
                valid_ble = 1'b0;
                rf_ch     = 7'd0;
                ble_ch    = 6'd0;
            end
            map_pfb_to_ble = {valid_ble, rf_ch[5:0], ble_ch};
        end
    endfunction

    // -------------------------------------------------------------------------
    // Per-channel TDM state tables (MEM_DEPTH entries each, distributed RAM)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg        [1:0]  st_mem          [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg               phase_tog_mem   [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg               lock_phase_mem  [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [39:0] sr_even_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [39:0] sr_odd_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [6:0]  lfsr_mem        [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [7:0]  cur_byte_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [2:0]  bit_cnt_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [8:0]  byte_cnt_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [8:0]  target_len_mem  [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [2:0]  aa_slot_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [31:0] aa_val_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [63:0] pkt_ts_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg signed [15:0] pkt_cfo_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [15:0] pkt_noise_mem   [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [23:0] rssi_acc_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [8:0]  rssi_cnt_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [5:0]  low_env_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [16:0] pkt_ref_env_mem [0:MEM_DEPTH-1];

    // Packet payload storage: MEM_DEPTH channels x 32 x 64-bit words = 256 bytes/ch
    // Pure power-of-2 Simple Dual-Port BRAM (2x RAMB36E1 @ 32ch, 4x RAMB36E1 @ 48ch)
    (* ram_style = "block" *) reg [63:0] pkt_word_ram [0:(MEM_DEPTH*32)-1];
    // Per-channel 64-bit assembly register (flushed to BRAM every 8 bytes / end of pkt)
    (* ram_style = "distributed" *) reg [63:0] word_asm_mem [0:MEM_DEPTH-1];

    integer init_i;
    initial begin
        for (init_i = 0; init_i < MEM_DEPTH; init_i = init_i + 1) begin
            st_mem[init_i]          = ST_SEARCH;
            phase_tog_mem[init_i]   = 1'b0;
            lock_phase_mem[init_i]  = 1'b0;
            sr_even_mem[init_i]     = 40'd0;
            sr_odd_mem[init_i]      = 40'd0;
            lfsr_mem[init_i]        = 7'd0;
            cur_byte_mem[init_i]    = 8'd0;
            bit_cnt_mem[init_i]     = 3'd0;
            byte_cnt_mem[init_i]    = 9'd0;
            target_len_mem[init_i]  = 9'd0;
            aa_slot_mem[init_i]     = 3'd0;
            aa_val_mem[init_i]      = 32'd0;
            pkt_ts_mem[init_i]      = 64'd0;
            pkt_cfo_mem[init_i]     = 16'sd0;
            pkt_noise_mem[init_i]   = 16'd0;
            rssi_acc_mem[init_i]    = 24'd0;
            rssi_cnt_mem[init_i]    = 9'd0;
            low_env_mem[init_i]     = 6'd0;
            pkt_ref_env_mem[init_i] = 17'd0;
            word_asm_mem[init_i]    = 64'd0;
        end
    end

    // 8-bit popcount helper for BLE AA Hamming distance
    function [3:0] pop8;
        input [7:0] v;
        begin
            pop8 = {3'd0, v[0]} + {3'd0, v[1]} + {3'd0, v[2]} + {3'd0, v[3]}
                 + {3'd0, v[4]} + {3'd0, v[5]} + {3'd0, v[6]} + {3'd0, v[7]};
        end
    endfunction

    // -------------------------------------------------------------------------
    // Packet Ready Descriptor FIFO (32-deep) between TDM Framer & DMA Arbiter
    // -------------------------------------------------------------------------
    localparam DESC_Q_DEPTH = 32;
    reg [CH_W-1:0]    q_ch      [0:DESC_Q_DEPTH-1];
    reg [5:0]         q_rf_ch   [0:DESC_Q_DEPTH-1];
    reg [5:0]         q_ble_ch  [0:DESC_Q_DEPTH-1];
    reg [2:0]         q_aa_slot [0:DESC_Q_DEPTH-1];
    reg [31:0]        q_aa_val  [0:DESC_Q_DEPTH-1];
    reg [63:0]        q_ts      [0:DESC_Q_DEPTH-1];
    reg [15:0]        q_rssi    [0:DESC_Q_DEPTH-1];
    reg [15:0]        q_noise   [0:DESC_Q_DEPTH-1];
    reg signed [15:0] q_cfo     [0:DESC_Q_DEPTH-1];
    reg [8:0]         q_len     [0:DESC_Q_DEPTH-1];

    reg [4:0] q_wr_ptr;
    reg [4:0] q_rd_ptr;
    reg [5:0] q_count;
    wire      q_full  = (q_count == 6'd32);
    wire      q_empty = (q_count == 6'd0);

    // -------------------------------------------------------------------------
    // Stage 0A -> 0B -> 1: Shift Register + 2-Stage 8x 32-bit AA Hamming Matcher
    // -------------------------------------------------------------------------
    wire [12:0] s0_ble_map   = map_pfb_to_ble(cfg_lo_mhz, in_ch_idx);
    wire        s0_ch_is_ble = s0_ble_map[12];
    wire [5:0]  s0_rf_idx    = s0_ble_map[11:6];
    wire [5:0]  s0_ble_idx   = s0_ble_map[5:0];

    wire        s0_phase     = phase_tog_mem[in_ch_idx];
    wire [39:0] s0_sr_raw    = s0_phase ? sr_odd_mem[in_ch_idx] : sr_even_mem[in_ch_idx];
    wire [39:0] s0_next_sr   = {in_bit, s0_sr_raw[39:1]};

    wire [31:0] cand_aa      = s0_next_sr[39:8];
    wire [7:0]  cand_pre     = s0_next_sr[7:0];
    wire [7:0]  exp_pre0     = cfg_aa_slot0[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre1     = cfg_aa_slot1[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre2     = cfg_aa_slot2[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre3     = cfg_aa_slot3[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre4     = cfg_aa_slot4[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre5     = cfg_aa_slot5[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre6     = cfg_aa_slot6[0] ? 8'h55 : 8'hAA;
    wire [7:0]  exp_pre7     = cfg_aa_slot7[0] ? 8'h55 : 8'hAA;

    wire s0_ch_allow = cfg_capture_en && s0_ch_is_ble && cfg_ch_enable[in_ch_idx] &&
                       in_snr_ok && in_adj_ok;

    wire [31:0] ax0 = cand_aa ^ cfg_aa_slot0;
    wire [31:0] ax1 = cand_aa ^ cfg_aa_slot1;
    wire [31:0] ax2 = cand_aa ^ cfg_aa_slot2;
    wire [31:0] ax3 = cand_aa ^ cfg_aa_slot3;
    wire [31:0] ax4 = cand_aa ^ cfg_aa_slot4;
    wire [31:0] ax5 = cand_aa ^ cfg_aa_slot5;
    wire [31:0] ax6 = cand_aa ^ cfg_aa_slot6;
    wire [31:0] ax7 = cand_aa ^ cfg_aa_slot7;

    wire [7:0] s0_pre_ok = {
        (cand_pre[7:4] == exp_pre7[7:4]),
        (cand_pre[7:4] == exp_pre6[7:4]),
        (cand_pre[7:4] == exp_pre5[7:4]),
        (cand_pre[7:4] == exp_pre4[7:4]),
        (cand_pre[7:4] == exp_pre3[7:4]),
        (cand_pre[7:4] == exp_pre2[7:4]),
        (cand_pre[7:4] == exp_pre1[7:4]),
        (cand_pre[7:4] == exp_pre0[7:4])
    };

    // Dedicated Stage 0A shift-register LUTRAM update (zero conflict with Stage 1 FSM)
    always @(posedge clk) begin
        if (in_valid) begin
            phase_tog_mem[in_ch_idx] <= ~s0_phase;
            if (s0_phase == 1'b0)
                sr_even_mem[in_ch_idx] <= s0_next_sr;
            else
                sr_odd_mem[in_ch_idx]  <= s0_next_sr;
        end
    end

    // Stage 0A -> Stage 0B pipeline registers (16-bit partial popcounts)
    reg               s0b_valid;
    reg  [CH_W-1:0]   s0b_ch_idx;
    reg               s0b_phase;
    reg               s0b_bit;
    reg signed [15:0] s0b_cfo;
    reg        [16:0] s0b_env;
    reg        [16:0] s0b_noise;
    reg        [5:0]  s0b_rf_idx;
    reg        [5:0]  s0b_ble_idx;
    reg               s0b_ch_allow;
    reg        [7:0]  s0b_pre_ok;
    reg        [4:0]  s0b_p0_lo, s0b_p0_hi, s0b_p1_lo, s0b_p1_hi;
    reg        [4:0]  s0b_p2_lo, s0b_p2_hi, s0b_p3_lo, s0b_p3_hi;
    reg        [4:0]  s0b_p4_lo, s0b_p4_hi, s0b_p5_lo, s0b_p5_hi;
    reg        [4:0]  s0b_p6_lo, s0b_p6_hi, s0b_p7_lo, s0b_p7_hi;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s0b_valid <= 1'b0; s0b_ch_idx <= {CH_W{1'b0}}; s0b_phase <= 1'b0; s0b_bit <= 1'b0;
            s0b_cfo <= 16'sd0; s0b_env <= 17'd0; s0b_noise <= 17'd0;
            s0b_rf_idx <= 6'd0; s0b_ble_idx <= 6'd0; s0b_ch_allow <= 1'b0; s0b_pre_ok <= 8'd0;
            s0b_p0_lo <= 5'd0; s0b_p0_hi <= 5'd0; s0b_p1_lo <= 5'd0; s0b_p1_hi <= 5'd0;
            s0b_p2_lo <= 5'd0; s0b_p2_hi <= 5'd0; s0b_p3_lo <= 5'd0; s0b_p3_hi <= 5'd0;
            s0b_p4_lo <= 5'd0; s0b_p4_hi <= 5'd0; s0b_p5_lo <= 5'd0; s0b_p5_hi <= 5'd0;
            s0b_p6_lo <= 5'd0; s0b_p6_hi <= 5'd0; s0b_p7_lo <= 5'd0; s0b_p7_hi <= 5'd0;
        end else begin
            s0b_valid    <= in_valid;
            s0b_ch_idx   <= in_ch_idx;
            s0b_phase    <= s0_phase;
            s0b_bit      <= in_bit;
            s0b_cfo      <= in_cfo;
            s0b_env      <= in_env;
            s0b_noise    <= in_noise;
            s0b_rf_idx   <= s0_rf_idx;
            s0b_ble_idx  <= s0_ble_idx;
            s0b_ch_allow <= s0_ch_allow;
            s0b_pre_ok   <= s0_pre_ok;
            s0b_p0_lo <= {1'b0, pop8(ax0[15:8])} + {1'b0, pop8(ax0[7:0])};
            s0b_p0_hi <= {1'b0, pop8(ax0[31:24])} + {1'b0, pop8(ax0[23:16])};
            s0b_p1_lo <= {1'b0, pop8(ax1[15:8])} + {1'b0, pop8(ax1[7:0])};
            s0b_p1_hi <= {1'b0, pop8(ax1[31:24])} + {1'b0, pop8(ax1[23:16])};
            s0b_p2_lo <= {1'b0, pop8(ax2[15:8])} + {1'b0, pop8(ax2[7:0])};
            s0b_p2_hi <= {1'b0, pop8(ax2[31:24])} + {1'b0, pop8(ax2[23:16])};
            s0b_p3_lo <= {1'b0, pop8(ax3[15:8])} + {1'b0, pop8(ax3[7:0])};
            s0b_p3_hi <= {1'b0, pop8(ax3[31:24])} + {1'b0, pop8(ax3[23:16])};
            s0b_p4_lo <= {1'b0, pop8(ax4[15:8])} + {1'b0, pop8(ax4[7:0])};
            s0b_p4_hi <= {1'b0, pop8(ax4[31:24])} + {1'b0, pop8(ax4[23:16])};
            s0b_p5_lo <= {1'b0, pop8(ax5[15:8])} + {1'b0, pop8(ax5[7:0])};
            s0b_p5_hi <= {1'b0, pop8(ax5[31:24])} + {1'b0, pop8(ax5[23:16])};
            s0b_p6_lo <= {1'b0, pop8(ax6[15:8])} + {1'b0, pop8(ax6[7:0])};
            s0b_p6_hi <= {1'b0, pop8(ax6[31:24])} + {1'b0, pop8(ax6[23:16])};
            s0b_p7_lo <= {1'b0, pop8(ax7[15:8])} + {1'b0, pop8(ax7[7:0])};
            s0b_p7_hi <= {1'b0, pop8(ax7[31:24])} + {1'b0, pop8(ax7[23:16])};
        end
    end

    wire [5:0] err0 = {1'b0, s0b_p0_lo} + {1'b0, s0b_p0_hi};
    wire [5:0] err1 = {1'b0, s0b_p1_lo} + {1'b0, s0b_p1_hi};
    wire [5:0] err2 = {1'b0, s0b_p2_lo} + {1'b0, s0b_p2_hi};
    wire [5:0] err3 = {1'b0, s0b_p3_lo} + {1'b0, s0b_p3_hi};
    wire [5:0] err4 = {1'b0, s0b_p4_lo} + {1'b0, s0b_p4_hi};
    wire [5:0] err5 = {1'b0, s0b_p5_lo} + {1'b0, s0b_p5_hi};
    wire [5:0] err6 = {1'b0, s0b_p6_lo} + {1'b0, s0b_p6_hi};
    wire [5:0] err7 = {1'b0, s0b_p7_lo} + {1'b0, s0b_p7_hi};

    wire m0 = s0b_ch_allow && cfg_aa_enable[0] && s0b_pre_ok[0] && (err0 <= {4'd0, cfg_aa_max_err});
    wire m1 = s0b_ch_allow && cfg_aa_enable[1] && s0b_pre_ok[1] && (err1 <= {4'd0, cfg_aa_max_err});
    wire m2 = s0b_ch_allow && cfg_aa_enable[2] && s0b_pre_ok[2] && (err2 <= {4'd0, cfg_aa_max_err});
    wire m3 = s0b_ch_allow && cfg_aa_enable[3] && s0b_pre_ok[3] && (err3 <= {4'd0, cfg_aa_max_err});
    wire m4 = s0b_ch_allow && cfg_aa_enable[4] && s0b_pre_ok[4] && (err4 <= {4'd0, cfg_aa_max_err});
    wire m5 = s0b_ch_allow && cfg_aa_enable[5] && s0b_pre_ok[5] && (err5 <= {4'd0, cfg_aa_max_err});
    wire m6 = s0b_ch_allow && cfg_aa_enable[6] && s0b_pre_ok[6] && (err6 <= {4'd0, cfg_aa_max_err});
    wire m7 = s0b_ch_allow && cfg_aa_enable[7] && s0b_pre_ok[7] && (err7 <= {4'd0, cfg_aa_max_err});

    // Pre-read Stage-1 relative low-envelope threshold and compare in parallel in Stage 0B
    // (TDM channel spacing >= 24 cycles, zero read-after-write hazard with Stage 1)
    wire [16:0] s0b_ref_env      = pkt_ref_env_mem[s0b_ch_idx];
    wire [16:0] s0b_rel_low_thr  = {2'b00, s0b_ref_env[16:2]};
    wire [16:0] s0b_base_low_thr = {1'b0, cfg_env_thresh[16:1]};
    wire        s0b_ble_env_low  = cfg_rel_rssi_end_en &&
                                   ((s0b_env < s0b_base_low_thr) || (s0b_env < s0b_rel_low_thr));

    // Stage 0B -> Stage 1 pipeline registers
    reg               s1_valid;
    reg  [CH_W-1:0]   s1_ch_idx;
    reg               s1_phase;
    reg               s1_bit;
    reg signed [15:0] s1_cfo;
    reg        [16:0] s1_env;
    reg        [16:0] s1_noise;
    reg        [7:0]  s1_m;
    reg        [5:0]  s1_rf_idx;
    reg        [5:0]  s1_ble_idx;
    reg               s1_ble_env_low;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s1_valid       <= 1'b0;
            s1_ch_idx      <= {CH_W{1'b0}};
            s1_phase       <= 1'b0;
            s1_bit         <= 1'b0;
            s1_cfo         <= 16'sd0;
            s1_env         <= 17'd0;
            s1_noise       <= 17'd0;
            s1_m           <= 8'd0;
            s1_rf_idx      <= 6'd0;
            s1_ble_idx     <= 6'd0;
            s1_ble_env_low <= 1'b0;
        end else begin
            s1_valid       <= s0b_valid;
            s1_ch_idx      <= s0b_ch_idx;
            s1_phase       <= s0b_phase;
            s1_bit         <= s0b_bit;
            s1_cfo         <= s0b_cfo;
            s1_env         <= s0b_env;
            s1_noise       <= s0b_noise;
            s1_m           <= {m7, m6, m5, m4, m3, m2, m1, m0};
            s1_rf_idx      <= s0b_rf_idx;
            s1_ble_idx     <= s0b_ble_idx;
            s1_ble_env_low <= s0b_ble_env_low;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 1: AA Priority Mux + Channel State FSM + BRAM Write
    // -------------------------------------------------------------------------
    wire any_match = |s1_m;

    reg [2:0]  match_slot;
    reg [31:0] match_aa;
    always @(*) begin
        if      (s1_m[0]) begin match_slot = 3'd0; match_aa = cfg_aa_slot0; end
        else if (s1_m[1]) begin match_slot = 3'd1; match_aa = cfg_aa_slot1; end
        else if (s1_m[2]) begin match_slot = 3'd2; match_aa = cfg_aa_slot2; end
        else if (s1_m[3]) begin match_slot = 3'd3; match_aa = cfg_aa_slot3; end
        else if (s1_m[4]) begin match_slot = 3'd4; match_aa = cfg_aa_slot4; end
        else if (s1_m[5]) begin match_slot = 3'd5; match_aa = cfg_aa_slot5; end
        else if (s1_m[6]) begin match_slot = 3'd6; match_aa = cfg_aa_slot6; end
        else              begin match_slot = 3'd7; match_aa = cfg_aa_slot7; end
    end

    wire [1:0] cur_st    = st_mem[s1_ch_idx];
    wire       cur_lock  = lock_phase_mem[s1_ch_idx];

    // De-whitening LFSR step for active receive states
    wire [6:0] cur_lfsr  = lfsr_mem[s1_ch_idx];
    wire       w_bit     = cur_lfsr[6];
    wire [6:0] next_lfsr = {cur_lfsr[5], cur_lfsr[4], cur_lfsr[3] ^ w_bit,
                            cur_lfsr[2], cur_lfsr[1], cur_lfsr[0], w_bit};
    wire       dewh_bit  = s1_bit ^ w_bit;

    wire [7:0] cur_byte  = cur_byte_mem[s1_ch_idx];
    wire [7:0] next_byte = {dewh_bit, cur_byte[7:1]};
    wire [2:0] cur_bcnt  = bit_cnt_mem[s1_ch_idx];
    wire [8:0] cur_bycnt = byte_cnt_mem[s1_ch_idx];
    wire [8:0] cur_tlen  = target_len_mem[s1_ch_idx];

    wire [63:0] cur_wasm = word_asm_mem[s1_ch_idx];
    reg  [63:0] next_wasm;
    always @(*) begin
        next_wasm = cur_wasm;
        case (cur_bycnt[2:0])
            3'd0: next_wasm = {56'd0, next_byte};
            3'd1: next_wasm[15:8]  = next_byte;
            3'd2: next_wasm[23:16] = next_byte;
            3'd3: next_wasm[31:24] = next_byte;
            3'd4: next_wasm[39:32] = next_byte;
            3'd5: next_wasm[47:40] = next_byte;
            3'd6: next_wasm[55:48] = next_byte;
            3'd7: next_wasm[63:56] = next_byte;
        endcase
    end

    // Pure power-of-2 BRAM write address: {ch_idx[CH_W-1:0], word_idx[4:0]} (0 adders!)
    wire [4:0]      wr_word_idx = cur_bycnt[7:3];
    wire [CH_W+4:0] wr_ram_addr = {s1_ch_idx, wr_word_idx};

    // Dedicated synchronous BRAM write process (NO async rst_n -> textbook RAMB36E1 inference!)
    wire ram_we = s1_valid && (cur_st == ST_RECV_BODY) && (s1_phase == cur_lock) &&
                  (cur_bcnt == 3'd7) &&
                  ((cur_bycnt[2:0] == 3'd7) || (cur_bycnt + 9'd1 == cur_tlen));

    always @(posedge clk) begin
        if (ram_we) begin
            pkt_word_ram[wr_ram_addr] <= next_wasm;
        end
    end

    // Signals from TDM writer to queue
    reg             push_desc;
    reg [CH_W-1:0]  push_ch;
    reg [5:0]  push_rf_ch;
    reg [5:0]  push_ble_ch;
    reg [2:0]  push_aa_slot;
    reg [31:0] push_aa_val;
    reg [63:0] push_ts;
    reg [15:0] push_rssi;
    reg [15:0] push_noise;
    reg signed [15:0] push_cfo;
    reg [8:0]  push_len;

    // -------------------------------------------------------------------------
    // Main TDM Channel FSM + State Memory Update (pure synchronous -> LUTRAM!)
    // -------------------------------------------------------------------------
    wire [23:0] cur_racc     = rssi_acc_mem[s1_ch_idx];
    wire [8:0]  cur_rcnt     = rssi_cnt_mem[s1_ch_idx];
    wire [23:0] next_racc    = cur_racc + {7'd0, s1_env};
    wire [5:0]  cur_lowenv   = low_env_mem[s1_ch_idx];
    wire [5:0]  next_lowenv  = s1_ble_env_low ? ((cur_lowenv < 6'd32) ? (cur_lowenv + 6'd1) : 6'd32) : 6'd0;
    wire        lowenv_hit32 = s1_ble_env_low && (cur_lowenv[5] || (&cur_lowenv[4:0]));

    wire pkt_complete_now = s1_valid && (cur_st == ST_RECV_BODY) &&
                            (s1_phase == cur_lock) && (cur_bcnt == 3'd7) &&
                            (cur_bycnt + 9'd1 == cur_tlen);
    wire ble_silence_abort = s1_valid && (cur_st == ST_RECV_BODY) && (cur_bycnt >= 9'd4) &&
                             lowenv_hit32 && !pkt_complete_now;

    // Pure synchronous block for MEM_DEPTH-entry LUTRAM state tables (NO negedge rst_n!)
    always @(posedge clk) begin
        if (s1_valid) begin
            case (cur_st)
                ST_SEARCH: begin
                    if (any_match) begin
                        st_mem[s1_ch_idx]          <= ST_RECV_HDR;
                        lock_phase_mem[s1_ch_idx]  <= s1_phase;
                        lfsr_mem[s1_ch_idx]        <= {s1_ble_idx[0], s1_ble_idx[1],
                                                       s1_ble_idx[2], s1_ble_idx[3],
                                                       s1_ble_idx[4], s1_ble_idx[5], 1'b1};
                        cur_byte_mem[s1_ch_idx]    <= 8'd0;
                        bit_cnt_mem[s1_ch_idx]     <= 3'd0;
                        byte_cnt_mem[s1_ch_idx]    <= 9'd0;
                        word_asm_mem[s1_ch_idx]    <= 64'd0;
                        aa_slot_mem[s1_ch_idx]     <= match_slot;
                        aa_val_mem[s1_ch_idx]      <= match_aa;
                        pkt_ts_mem[s1_ch_idx]      <= stat_timestamp_ns;
                        pkt_cfo_mem[s1_ch_idx]     <= s1_cfo;
                        pkt_noise_mem[s1_ch_idx]   <= s1_noise[16:1];
                        rssi_acc_mem[s1_ch_idx]    <= {7'd0, s1_env};
                        rssi_cnt_mem[s1_ch_idx]    <= 9'd1;
                        low_env_mem[s1_ch_idx]     <= 6'd0;
                        pkt_ref_env_mem[s1_ch_idx] <= s1_env;
                    end
                end

                ST_RECV_HDR: begin
                    low_env_mem[s1_ch_idx] <= 6'd0;
                    if (s1_phase == cur_lock) begin
                        lfsr_mem[s1_ch_idx]     <= next_lfsr;
                        cur_byte_mem[s1_ch_idx] <= next_byte;
                        if (cur_rcnt < 9'd16) begin
                            rssi_acc_mem[s1_ch_idx] <= next_racc;
                            rssi_cnt_mem[s1_ch_idx] <= cur_rcnt + 9'd1;
                            if (cur_rcnt == 9'd15)
                                pkt_ref_env_mem[s1_ch_idx] <= next_racc[20:4];
                        end

                        if (cur_bcnt == 3'd7) begin
                            bit_cnt_mem[s1_ch_idx]  <= 3'd0;
                            word_asm_mem[s1_ch_idx] <= next_wasm;

                            if (cur_bycnt == 9'd0) begin
                                byte_cnt_mem[s1_ch_idx] <= 9'd1;
                            end else begin
                                if ((next_byte > 8'd251) || ((aa_slot_mem[s1_ch_idx] == 3'd0) && (next_byte < 8'd6))) begin
                                    st_mem[s1_ch_idx] <= ST_SEARCH;
                                end else begin
                                    byte_cnt_mem[s1_ch_idx]   <= 9'd2;
                                    target_len_mem[s1_ch_idx] <= 9'd5 + {1'b0, next_byte};
                                    st_mem[s1_ch_idx]         <= ST_RECV_BODY;
                                end
                            end
                        end else begin
                            bit_cnt_mem[s1_ch_idx] <= cur_bcnt + 3'd1;
                        end
                    end
                end

                ST_RECV_BODY: begin
                    low_env_mem[s1_ch_idx] <= next_lowenv;
                    if (ble_silence_abort) begin
                        st_mem[s1_ch_idx] <= ST_SEARCH;
                    end else if (s1_phase == cur_lock) begin
                        lfsr_mem[s1_ch_idx]     <= next_lfsr;
                        cur_byte_mem[s1_ch_idx] <= next_byte;

                        if (cur_bcnt == 3'd7) begin
                            bit_cnt_mem[s1_ch_idx]  <= 3'd0;
                            word_asm_mem[s1_ch_idx] <= next_wasm;

                            if (cur_bycnt + 9'd1 == cur_tlen) begin
                                st_mem[s1_ch_idx] <= ST_SEARCH;
                            end else begin
                                byte_cnt_mem[s1_ch_idx] <= cur_bycnt + 9'd1;
                            end
                        end else begin
                            bit_cnt_mem[s1_ch_idx] <= cur_bcnt + 3'd1;
                        end
                    end
                end

                default: st_mem[s1_ch_idx] <= ST_SEARCH;
            endcase
        end
    end

    // Separate resettable registers for descriptor push, target AA pulse, ch_capturing_mask & debug pulse
    reg [NUM_CH-1:0] target_busy_vec;
    assign ble_target_capturing = |target_busy_vec;

    wire aa_matched_any        = s1_valid && (cur_st == ST_SEARCH) && any_match;
    wire target_aa_matched_now = aa_matched_any && (cfg_target_aa != 32'd0) && (match_aa == cfg_target_aa);
    wire target_abort_hdr = s1_valid && (cur_st == ST_RECV_HDR) && (s1_phase == cur_lock) &&
                            (cur_bcnt == 3'd7) && (cur_bycnt != 9'd0) &&
                            ((next_byte > 8'd251) || ((aa_slot_mem[s1_ch_idx] == 3'd0) && (next_byte < 8'd6)));

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            push_desc           <= 1'b0;
            push_ch             <= {CH_W{1'b0}};
            push_rf_ch          <= 6'd0;
            push_ble_ch         <= 6'd0;
            push_aa_slot        <= 3'd0;
            push_aa_val         <= 32'd0;
            push_ts             <= 64'd0;
            push_rssi           <= 16'd0;
            push_noise          <= 16'd0;
            push_cfo            <= 16'sd0;
            push_len            <= 9'd0;
            dbg_pkt_pulse       <= 1'b0;
            dbg_pkt_ch          <= {CH_W{1'b0}};
            dbg_pkt_len         <= 9'd0;
            ch_capturing_mask   <= {NUM_CH{1'b0}};
            target_busy_vec     <= {NUM_CH{1'b0}};
            ble_target_aa_pulse <= 1'b0;
            ble_target_ble_ch   <= 6'd0;
            ble_target_aa_ts    <= 64'd0;
        end else begin
            push_desc           <= 1'b0;
            dbg_pkt_pulse       <= 1'b0;
            ble_target_aa_pulse <= 1'b0;

            if (aa_matched_any)
                ch_capturing_mask[s1_ch_idx] <= 1'b1;
            else if (pkt_complete_now || target_abort_hdr || ble_silence_abort)
                ch_capturing_mask[s1_ch_idx] <= 1'b0;

            if (cfg_target_aa == 32'd0) begin
                target_busy_vec <= {NUM_CH{1'b0}};
            end else begin
                if (target_aa_matched_now) begin
                    target_busy_vec[s1_ch_idx] <= 1'b1;
                    ble_target_aa_pulse        <= 1'b1;
                    ble_target_ble_ch          <= s1_ble_idx;
                    ble_target_aa_ts           <= stat_timestamp_ns;
                end else if (pkt_complete_now || target_abort_hdr || ble_silence_abort) begin
                    target_busy_vec[s1_ch_idx] <= 1'b0;
                end
            end

            if (pkt_complete_now) begin
                push_desc     <= 1'b1;
                push_ch       <= s1_ch_idx;
                push_rf_ch    <= s1_rf_idx;
                push_ble_ch   <= s1_ble_idx;
                push_aa_slot  <= aa_slot_mem[s1_ch_idx];
                push_aa_val   <= aa_val_mem[s1_ch_idx];
                push_ts       <= pkt_ts_mem[s1_ch_idx];
                push_rssi     <= cur_racc[20:5];
                push_noise    <= pkt_noise_mem[s1_ch_idx];
                push_cfo      <= pkt_cfo_mem[s1_ch_idx];
                push_len      <= cur_tlen;

                dbg_pkt_pulse <= 1'b1;
                dbg_pkt_ch    <= s1_ch_idx;
                dbg_pkt_len   <= cur_tlen;
            end
        end
    end

    // -------------------------------------------------------------------------
    // Descriptor Queue + 64-bit DMA Packet Drain Arbiter
    // -------------------------------------------------------------------------
    localparam [2:0] ARB_IDLE    = 3'd0;
    localparam [2:0] ARB_HDR0    = 3'd1;
    localparam [2:0] ARB_HDR1    = 3'd2;
    localparam [2:0] ARB_HDR2    = 3'd3;
    localparam [2:0] ARB_HDR3    = 3'd4;
    localparam [2:0] ARB_PAY_RD  = 3'd5;
    localparam [2:0] ARB_PAY_OUT = 3'd6;

    reg [2:0]         arb_st;
    reg [CH_W-1:0]    arb_ch;
    reg [5:0]         arb_rf_ch;
    reg [5:0]         arb_ble_ch;
    reg [2:0]         arb_aa_slot;
    reg [31:0]        arb_aa_val;
    reg [63:0]        arb_ts;
    reg [15:0]        arb_rssi;
    reg [15:0]        arb_noise;
    reg signed [15:0] arb_cfo;
    reg [8:0]         arb_len;
    reg [5:0]         arb_word_idx;
    reg [5:0]         arb_num_words;
    reg [63:0]        arb_ram_dout;
    reg               pop_desc;

    wire [CH_W+4:0] rd_ram_addr = {arb_ch, arb_word_idx[4:0]};

    always @(posedge clk) begin
        arb_ram_dout <= pkt_word_ram[rd_ram_addr];
    end

    // Queue management
    wire do_push = push_desc && !q_full;
    wire do_pop  = pop_desc && !q_empty;

    // Queue memory writes (pure synchronous -> LUTRAM!)
    always @(posedge clk) begin
        if (do_push) begin
            q_ch[q_wr_ptr]      <= push_ch;
            q_rf_ch[q_wr_ptr]   <= push_rf_ch;
            q_ble_ch[q_wr_ptr]  <= push_ble_ch;
            q_aa_slot[q_wr_ptr] <= push_aa_slot;
            q_aa_val[q_wr_ptr]  <= push_aa_val;
            q_ts[q_wr_ptr]      <= push_ts;
            q_rssi[q_wr_ptr]    <= push_rssi;
            q_noise[q_wr_ptr]   <= push_noise;
            q_cfo[q_wr_ptr]     <= push_cfo;
            q_len[q_wr_ptr]     <= push_len;
        end
    end

    // Queue pointer/counter management
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            q_wr_ptr      <= 5'd0;
            q_rd_ptr      <= 5'd0;
            q_count       <= 6'd0;
            stat_drop_cnt <= 32'd0;
        end else begin
            if (push_desc && q_full)
                stat_drop_cnt <= stat_drop_cnt + 32'd1;

            if (do_push)
                q_wr_ptr <= q_wr_ptr + 5'd1;

            if (do_pop)
                q_rd_ptr <= q_rd_ptr + 5'd1;

            case ({do_push, do_pop})
                2'b10: q_count <= q_count + 6'd1;
                2'b01: q_count <= q_count - 6'd1;
                default: ;
            endcase
        end
    end

    // DMA Frame Output FSM (32-byte header + ceil(len/8)*8 bytes payload)
    wire [8:0] len_plus7 = q_len[q_rd_ptr] + 9'd7;
    assign dma_req  = !q_empty;
    assign dma_busy = (arb_st != ARB_IDLE);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            arb_st           <= ARB_IDLE;
            pop_desc         <= 1'b0;
            dma_fifo_wr_en   <= 1'b0;
            dma_fifo_wr_din  <= 64'd0;
            dma_fifo_wr_sync <= 1'b0;
            stat_pkt_cnt     <= 32'd0;
            arb_ch           <= {CH_W{1'b0}};
            arb_rf_ch        <= 6'd0;
            arb_ble_ch       <= 6'd0;
            arb_aa_slot      <= 3'd0;
            arb_aa_val       <= 32'd0;
            arb_ts           <= 64'd0;
            arb_rssi         <= 16'd0;
            arb_noise        <= 16'd0;
            arb_cfo          <= 16'sd0;
            arb_len          <= 9'd0;
            arb_word_idx     <= 6'd0;
            arb_num_words    <= 6'd0;
        end else begin
            pop_desc         <= 1'b0;
            dma_fifo_wr_en   <= 1'b0;
            dma_fifo_wr_sync <= 1'b0;

            case (arb_st)
                ARB_IDLE: begin
                    if (!q_empty && dma_gnt) begin
                        arb_ch        <= q_ch[q_rd_ptr];
                        arb_rf_ch     <= q_rf_ch[q_rd_ptr];
                        arb_ble_ch    <= q_ble_ch[q_rd_ptr];
                        arb_aa_slot   <= q_aa_slot[q_rd_ptr];
                        arb_aa_val    <= q_aa_val[q_rd_ptr];
                        arb_ts        <= q_ts[q_rd_ptr];
                        arb_rssi      <= q_rssi[q_rd_ptr];
                        arb_noise     <= q_noise[q_rd_ptr];
                        arb_cfo       <= q_cfo[q_rd_ptr];
                        arb_len       <= q_len[q_rd_ptr];
                        arb_num_words <= len_plus7[8:3];
                        arb_word_idx  <= 6'd0;
                        pop_desc      <= 1'b1;
                        arb_st        <= ARB_HDR0;
                    end
                end

                ARB_HDR0: begin
                    // Word 0: [31:0]=Magic, [47:32]={ver=2,phy=PHY_CODE,flags,slot}, [55:48]=rf_ch, [63:56]=ble_ch
                    dma_fifo_wr_en   <= 1'b1;
                    dma_fifo_wr_sync <= 1'b1;
                    dma_fifo_wr_din  <= {2'b00, arb_ble_ch, 2'b00, arb_rf_ch,
                                         4'h2, PHY_CODE[3:0], 5'd0, arb_aa_slot,
                                         PKT_MAGIC};
                    arb_st           <= ARB_HDR1;
                end

                ARB_HDR1: begin
                    // Word 1: 64-bit hardware nanosecond timestamp
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= arb_ts;
                    arb_st          <= ARB_HDR2;
                end

                ARB_HDR2: begin
                    // Word 2: [15:0]=rssi, [31:16]=noise, [47:32]=cfo, [63:48]=payload_len
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= {7'd0, arb_len, arb_cfo, arb_noise, arb_rssi};
                    arb_st          <= ARB_HDR3;
                end

                ARB_HDR3: begin
                    // Word 3: [31:0]=access_addr, [63:32]=seq_num
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= {stat_pkt_cnt, arb_aa_val};
                    stat_pkt_cnt    <= stat_pkt_cnt + 32'd1;
                    arb_word_idx    <= 6'd0;
                    arb_st          <= ARB_PAY_RD;
                end

                ARB_PAY_RD: begin
                    // 1-cycle BRAM read latency
                    arb_st <= ARB_PAY_OUT;
                end

                ARB_PAY_OUT: begin
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= arb_ram_dout;
                    if (arb_word_idx + 6'd1 >= arb_num_words) begin
                        arb_st <= ARB_IDLE;
                    end else begin
                        arb_word_idx <= arb_word_idx + 6'd1;
                        arb_st       <= ARB_PAY_RD;
                    end
                end

                default: arb_st <= ARB_IDLE;
            endcase
        end
    end

endmodule
