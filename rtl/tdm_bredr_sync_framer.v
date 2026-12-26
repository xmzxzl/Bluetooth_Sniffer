`timescale 1ns / 1ps
// =============================================================================
// Module: tdm_bredr_sync_framer
// Description:
//   [Stage 5 - Synthesizable Classic Bluetooth BR/EDR Extension, 0 DSP48E1]
//   32-channel Time-Division Multiplexed (TDM) Classic Bluetooth BR/EDR
//   64-bit Sync Word Correlator & Hybrid BR-Bitstream / EDR-Phase Framer.
//
//   Key Architecture Features:
//     - Covers up to 31 simultaneous 1 MHz Classic BR/EDR RF channels
//       (e.g., LO=2417 MHz -> RF Ch 0..30 = 2402..2432 MHz).
//     - 4 hot-updatable 64-bit Sync Word slots via AXI4-Lite:
//         Slot 0: GIAC (LAP 0x9E8B33, SW 0x4E7A2CCE331A3AE2) - Inquiry / FHS / EIR
//         Slot 1: LIAC (LAP 0x9E8B00, SW 0x4E7A2C01EB45C348) - Limited Inquiry
//         Slot 2..3: Dynamic Target CAC/DAC (loaded from discovered FHS or MAC)
//     - 2-stage pipelined 64-bit Hamming correlator with configurable error
//       tolerance (cfg_max_err = 0..7 bits) -> clean >100 MHz timing closure.
//     - 8192-byte/channel BRAM packet buffer (32768 x 64-bit = 64 x RAMB36E1):
//         * Mode 0 (BR Bitstream, cfg_edr_phase_en=0): captures up to 512 bytes
//           (4b trailer + 54b FEC-1/3 header + 4038 bits = 4.03 ms, covers full
//           5-slot DH5/DM5) with 16 us silent early-end.
//         * Mode 1 (EDR Hybrid, cfg_edr_phase_en=1): captures first 8 bytes
//           as 1 Mbps GFSK (trailer + 54b header), then bytes 8..5999 as 2-sps
//           8-bit CORDIC phase `in_phi[15:8]` (2996 us -> covers 100% of full
//           2-DH1/3-DH1, 2-DH3/3-DH3 (552 B), and 2-DH5/3-DH5 (1021 B) bursts
//           for coherent pi/4-DQPSK & 8DPSK demodulation on PS/PC!) with
//           adaptive -12 dB 16 us silent early-end so NULL/POLL stop at ~40 B.
//     - Emits 64-bit aligned `"PFBR"` (0x50464252) frames sharing the unified
//       32-byte metadata header format with BLE `"PFBS"`.
// =============================================================================
module tdm_bredr_sync_framer #(
    parameter integer NUM_CH    = 32,
    parameter integer CH_W      = 5,
    parameter integer MEM_DEPTH = 32
) (
    input  wire               clk,
    input  wire               rst_n,

    // Runtime configuration from pfb_sniffer_ctrl_axilite
    input  wire               cfg_capture_en,
    input  wire               cfg_edr_phase_en,   // 0=BR bitstream, 1=EDR hybrid (IQ or Phase)
    input  wire               cfg_edr_iq_en,      // 1=16b AGC Complex IQ (phy=5), 0=8b Phase (phy=3)
    input  wire               cfg_rel_rssi_end_en,// 1=early-end uses -12dB relative to pkt header RSSI
    input  wire               cfg_promisc_en,     // 1=Hardware BCH(64,30) All-MAC blind capture!
    input  wire        [2:0]  cfg_max_err,        // Max bit errors in 64-bit Sync Word (default 2)
    input  wire        [15:0] cfg_lo_mhz,
    input  wire        [16:0] cfg_env_thresh,
    input  wire [NUM_CH-1:0]  cfg_ch_enable,
    input  wire        [3:0]  cfg_slot_enable,
    input  wire        [63:0] cfg_sw0,
    input  wire        [63:0] cfg_sw1,
    input  wire        [63:0] cfg_sw2,
    input  wire        [63:0] cfg_sw3,
    input  wire        [23:0] cfg_lap0,
    input  wire        [23:0] cfg_lap1,
    input  wire        [23:0] cfg_lap2,
    input  wire        [23:0] cfg_lap3,

    // Stage 7/9 PL Hopping Control, Pair-Only Filtering & ID Fast-End Tagging
    input  wire               hop_blanking,
    input  wire               cfg_target_only,
    input  wire        [23:0] cfg_target_lap,
    input  wire               cfg_pair_only,
    input  wire               cfg_id_fast_end_en,
    input  wire               hop_locked,
    input  wire        [5:0]  hop_cur_clk6,
    input  wire        [7:0]  hop_uap,
    output reg                br_target_capturing,
    output reg                br_target_ac_pulse,
    output reg         [6:0]  br_target_rf_ch,
    output reg                br_pair_candidate, // pair AC allocated: short sweep guard only
    output reg                br_pair_ac_pulse,
    output reg                br_pair_hit_is_b,
    output reg         [6:0]  br_pair_rf_ch,
    output reg  [NUM_CH-1:0]  ch_capturing_mask,

    // Shared 64-bit hardware timestamp from BLE framer
    input  wire        [63:0] shared_timestamp_ns,

    // Input from tdm_cordic_gfsk_demod (NUM_CH channels @ 2 MSPS/ch)
    input  wire               in_valid,
    input  wire [CH_W-1:0]    in_ch_idx,
    input  wire               in_bit,
    input  wire signed [15:0] in_cfo,
    input  wire        [16:0] in_env,
    input  wire        [16:0] in_noise,
    input  wire signed [15:0] in_phi,
    input  wire signed [15:0] in_i,
    input  wire signed [15:0] in_q,
    input  wire               in_snr_ok,
    input  wire               in_adj_ok,

    // 64-bit DMA FIFO write interface + Dual-Mode Arbiter handshake
    input  wire               dma_gnt,
    output wire               dma_req,
    output wire               dma_busy,
    output reg                dma_fifo_wr_en,
    output reg         [63:0] dma_fifo_wr_din,
    output reg                dma_fifo_wr_sync,

    // Status counters
    output reg         [31:0] stat_pkt_cnt,
    output reg         [31:0] stat_drop_cnt,
    output reg         [7:0]  stat_pool_peak,
    output reg         [7:0]  stat_adj_suppressed_cnt
);

    localparam [31:0] PKT_MAGIC        = 32'h50464252; // "PFBR" (Classic BR/EDR)
    localparam [13:0] BR_MAX_BYTES     = 14'd512;      // 4.096 ms @ 1 Mbps (covers 5-slot DH5)
    localparam [13:0] EDR_MAX_BYTES    = 14'd6000;     // 8B BR hdr + 5992B 8b phase (phy=3)
    localparam [13:0] EDR_IQ_MAX_BYTES = 14'd12008;    // 8B BR hdr + 6000 x 16b Complex IQ (phy=5, 3.000 ms)

    localparam [0:0] ST_SEARCH  = 1'b0;
    localparam [0:0] ST_CAPTURE = 1'b1;

    // -------------------------------------------------------------------------
    // Helper 1: Map (LO_MHz, pfb_ch_idx) -> {is_valid_br[7], rf_ch[6:0]}
    // Classic BT: RF Ch 0..78 = 2402..2480 MHz (1 MHz grid)
    // -------------------------------------------------------------------------
    localparam integer HALF_CH = NUM_CH / 2;

    function [7:0] map_pfb_to_bredr;
        input [15:0]     lo_mhz;
        input [CH_W-1:0] ch_idx;
        integer freq_mhz;
        integer rf;
        begin
            if (ch_idx < HALF_CH)
                freq_mhz = lo_mhz + ch_idx;
            else
                freq_mhz = lo_mhz + ch_idx - NUM_CH;

            if (freq_mhz >= 2402 && freq_mhz <= 2480) begin
                rf = freq_mhz - 2402;
                map_pfb_to_bredr = {1'b1, rf[6:0]};
            end else begin
                map_pfb_to_bredr = 8'd0;
            end
        end
    endfunction

    // Helper 2: 8-bit popcount (0..8 -> 4 bits)
    function [3:0] pop8;
        input [7:0] v;
        begin
            pop8 = {3'd0, v[0]} + {3'd0, v[1]} + {3'd0, v[2]} + {3'd0, v[3]}
                 + {3'd0, v[4]} + {3'd0, v[5]} + {3'd0, v[6]} + {3'd0, v[7]};
        end
    endfunction

    // Helper 2b: Returns 1 iff popcount(v[5:0]) >= 2 (maps to a single LUT6)
    function has_ge2_6;
        input [5:0] v;
        begin
            has_ge2_6 = (v != 6'd0) && ((v & (v - 6'd1)) != 6'd0);
        end
    endfunction

    // Helper 3: Exact Bluetooth SIG BCH(64,30) 34-bit Parity Generator (0 DSP, ~120 LUT6)
    // For any valid Classic BT Sync Word SW of ANY of the 16,777,216 possible LAPs:
    //   sw_nopn = SW ^ 64'h83848D96BBCC54FC
    //   calc_bch34(sw_nopn[63:34]) == sw_nopn[33:0]  AND  SW[63:58] == (SW[57] ? 6'h13 : 6'h2C)
    function [33:0] calc_bch34;
        input [29:0] x;
        begin
            calc_bch34[ 0] = x[0] ^ x[2] ^ x[3] ^ x[4] ^ x[7] ^ x[8] ^ x[9] ^ x[11] ^ x[13] ^ x[16] ^ x[20] ^ x[21] ^ x[22] ^ x[23] ^ x[24] ^ x[26] ^ x[29];
            calc_bch34[ 1] = x[1] ^ x[3] ^ x[4] ^ x[5] ^ x[8] ^ x[9] ^ x[10] ^ x[12] ^ x[14] ^ x[17] ^ x[21] ^ x[22] ^ x[23] ^ x[24] ^ x[25] ^ x[27];
            calc_bch34[ 2] = x[2] ^ x[4] ^ x[5] ^ x[6] ^ x[9] ^ x[10] ^ x[11] ^ x[13] ^ x[15] ^ x[18] ^ x[22] ^ x[23] ^ x[24] ^ x[25] ^ x[26] ^ x[28];
            calc_bch34[ 3] = x[0] ^ x[2] ^ x[4] ^ x[5] ^ x[6] ^ x[8] ^ x[9] ^ x[10] ^ x[12] ^ x[13] ^ x[14] ^ x[19] ^ x[20] ^ x[21] ^ x[22] ^ x[25] ^ x[27];
            calc_bch34[ 4] = x[1] ^ x[3] ^ x[5] ^ x[6] ^ x[7] ^ x[9] ^ x[10] ^ x[11] ^ x[13] ^ x[14] ^ x[15] ^ x[20] ^ x[21] ^ x[22] ^ x[23] ^ x[26] ^ x[28];
            calc_bch34[ 5] = x[0] ^ x[3] ^ x[6] ^ x[9] ^ x[10] ^ x[12] ^ x[13] ^ x[14] ^ x[15] ^ x[20] ^ x[26] ^ x[27];
            calc_bch34[ 6] = x[1] ^ x[4] ^ x[7] ^ x[10] ^ x[11] ^ x[13] ^ x[14] ^ x[15] ^ x[16] ^ x[21] ^ x[27] ^ x[28];
            calc_bch34[ 7] = x[0] ^ x[3] ^ x[4] ^ x[5] ^ x[7] ^ x[9] ^ x[12] ^ x[13] ^ x[14] ^ x[15] ^ x[17] ^ x[20] ^ x[21] ^ x[23] ^ x[24] ^ x[26] ^ x[28];
            calc_bch34[ 8] = x[0] ^ x[1] ^ x[2] ^ x[3] ^ x[5] ^ x[6] ^ x[7] ^ x[9] ^ x[10] ^ x[11] ^ x[14] ^ x[15] ^ x[18] ^ x[20] ^ x[23] ^ x[25] ^ x[26] ^ x[27];
            calc_bch34[ 9] = x[1] ^ x[2] ^ x[3] ^ x[4] ^ x[6] ^ x[7] ^ x[8] ^ x[10] ^ x[11] ^ x[12] ^ x[15] ^ x[16] ^ x[19] ^ x[21] ^ x[24] ^ x[26] ^ x[27] ^ x[28];
            calc_bch34[10] = x[0] ^ x[5] ^ x[12] ^ x[17] ^ x[21] ^ x[23] ^ x[24] ^ x[25] ^ x[26] ^ x[27] ^ x[28];
            calc_bch34[11] = x[0] ^ x[1] ^ x[2] ^ x[3] ^ x[4] ^ x[6] ^ x[7] ^ x[8] ^ x[9] ^ x[11] ^ x[16] ^ x[18] ^ x[20] ^ x[21] ^ x[23] ^ x[25] ^ x[27] ^ x[28];
            calc_bch34[12] = x[0] ^ x[1] ^ x[5] ^ x[10] ^ x[11] ^ x[12] ^ x[13] ^ x[16] ^ x[17] ^ x[19] ^ x[20] ^ x[23] ^ x[28];
            calc_bch34[13] = x[0] ^ x[1] ^ x[3] ^ x[4] ^ x[6] ^ x[7] ^ x[8] ^ x[9] ^ x[12] ^ x[14] ^ x[16] ^ x[17] ^ x[18] ^ x[22] ^ x[23] ^ x[26];
            calc_bch34[14] = x[1] ^ x[2] ^ x[4] ^ x[5] ^ x[7] ^ x[8] ^ x[9] ^ x[10] ^ x[13] ^ x[15] ^ x[17] ^ x[18] ^ x[19] ^ x[23] ^ x[24] ^ x[27];
            calc_bch34[15] = x[2] ^ x[3] ^ x[5] ^ x[6] ^ x[8] ^ x[9] ^ x[10] ^ x[11] ^ x[14] ^ x[16] ^ x[18] ^ x[19] ^ x[20] ^ x[24] ^ x[25] ^ x[28];
            calc_bch34[16] = x[0] ^ x[2] ^ x[6] ^ x[8] ^ x[10] ^ x[12] ^ x[13] ^ x[15] ^ x[16] ^ x[17] ^ x[19] ^ x[22] ^ x[23] ^ x[24] ^ x[25];
            calc_bch34[17] = x[1] ^ x[3] ^ x[7] ^ x[9] ^ x[11] ^ x[13] ^ x[14] ^ x[16] ^ x[17] ^ x[18] ^ x[20] ^ x[23] ^ x[24] ^ x[25] ^ x[26];
            calc_bch34[18] = x[2] ^ x[4] ^ x[8] ^ x[10] ^ x[12] ^ x[14] ^ x[15] ^ x[17] ^ x[18] ^ x[19] ^ x[21] ^ x[24] ^ x[25] ^ x[26] ^ x[27];
            calc_bch34[19] = x[3] ^ x[5] ^ x[9] ^ x[11] ^ x[13] ^ x[15] ^ x[16] ^ x[18] ^ x[19] ^ x[20] ^ x[22] ^ x[25] ^ x[26] ^ x[27] ^ x[28];
            calc_bch34[20] = x[0] ^ x[2] ^ x[3] ^ x[6] ^ x[7] ^ x[8] ^ x[9] ^ x[10] ^ x[11] ^ x[12] ^ x[13] ^ x[14] ^ x[17] ^ x[19] ^ x[22] ^ x[24] ^ x[27] ^ x[28];
            calc_bch34[21] = x[0] ^ x[1] ^ x[2] ^ x[10] ^ x[12] ^ x[14] ^ x[15] ^ x[16] ^ x[18] ^ x[21] ^ x[22] ^ x[24] ^ x[25] ^ x[26] ^ x[28];
            calc_bch34[22] = x[0] ^ x[1] ^ x[4] ^ x[7] ^ x[8] ^ x[9] ^ x[15] ^ x[17] ^ x[19] ^ x[20] ^ x[21] ^ x[24] ^ x[25] ^ x[27];
            calc_bch34[23] = x[1] ^ x[2] ^ x[5] ^ x[8] ^ x[9] ^ x[10] ^ x[16] ^ x[18] ^ x[20] ^ x[21] ^ x[22] ^ x[25] ^ x[26] ^ x[28];
            calc_bch34[24] = x[0] ^ x[4] ^ x[6] ^ x[7] ^ x[8] ^ x[10] ^ x[13] ^ x[16] ^ x[17] ^ x[19] ^ x[20] ^ x[24] ^ x[27];
            calc_bch34[25] = x[1] ^ x[5] ^ x[7] ^ x[8] ^ x[9] ^ x[11] ^ x[14] ^ x[17] ^ x[18] ^ x[20] ^ x[21] ^ x[25] ^ x[28];
            calc_bch34[26] = x[0] ^ x[3] ^ x[4] ^ x[6] ^ x[7] ^ x[10] ^ x[11] ^ x[12] ^ x[13] ^ x[15] ^ x[16] ^ x[18] ^ x[19] ^ x[20] ^ x[23] ^ x[24];
            calc_bch34[27] = x[1] ^ x[4] ^ x[5] ^ x[7] ^ x[8] ^ x[11] ^ x[12] ^ x[13] ^ x[14] ^ x[16] ^ x[17] ^ x[19] ^ x[20] ^ x[21] ^ x[24] ^ x[25];
            calc_bch34[28] = x[2] ^ x[5] ^ x[6] ^ x[8] ^ x[9] ^ x[12] ^ x[13] ^ x[14] ^ x[15] ^ x[17] ^ x[18] ^ x[20] ^ x[21] ^ x[22] ^ x[25] ^ x[26];
            calc_bch34[29] = x[3] ^ x[6] ^ x[7] ^ x[9] ^ x[10] ^ x[13] ^ x[14] ^ x[15] ^ x[16] ^ x[18] ^ x[19] ^ x[21] ^ x[22] ^ x[23] ^ x[26] ^ x[27];
            calc_bch34[30] = x[4] ^ x[7] ^ x[8] ^ x[10] ^ x[11] ^ x[14] ^ x[15] ^ x[16] ^ x[17] ^ x[19] ^ x[20] ^ x[22] ^ x[23] ^ x[24] ^ x[27] ^ x[28];
            calc_bch34[31] = x[0] ^ x[2] ^ x[3] ^ x[4] ^ x[5] ^ x[7] ^ x[12] ^ x[13] ^ x[15] ^ x[17] ^ x[18] ^ x[22] ^ x[25] ^ x[26] ^ x[28];
            calc_bch34[32] = x[0] ^ x[1] ^ x[2] ^ x[5] ^ x[6] ^ x[7] ^ x[9] ^ x[11] ^ x[14] ^ x[18] ^ x[19] ^ x[20] ^ x[21] ^ x[22] ^ x[24] ^ x[27];
            calc_bch34[33] = x[1] ^ x[2] ^ x[3] ^ x[6] ^ x[7] ^ x[8] ^ x[10] ^ x[12] ^ x[15] ^ x[19] ^ x[20] ^ x[21] ^ x[22] ^ x[23] ^ x[25] ^ x[28];
        end
    endfunction

    // Helper 4: Classic BT Header FEC-1/3 + Whitening + HEC CRC-8 (for exact NULL/POLL fast-end)
    function [17:0] fec13_decode18;
        input [53:0] raw54;
        integer i;
        reg a, b, c;
        begin
            for (i = 0; i < 18; i = i + 1) begin
                a = raw54[3*i];
                b = raw54[3*i + 1];
                c = raw54[3*i + 2];
                fec13_decode18[i] = (a & b) | (a & c) | (b & c);
            end
        end
    endfunction

    function [17:0] calc_bt_whiten18;
        input [5:0] clk6;
        reg [6:0] st;
        reg       out_b;
        reg [6:0] ns;
        integer   i;
        begin
            st = {1'b1, clk6};
            for (i = 0; i < 18; i = i + 1) begin
                out_b = st[6];
                calc_bt_whiten18[i] = out_b;
                ns = {st[5:0], out_b};
                if (out_b)
                    ns[4] = ~ns[4];
                st = ns;
            end
        end
    endfunction

    function [7:0] calc_bt_hec8;
        input [9:0] hdr10;
        input [7:0] uap;
        reg [7:0] r;
        reg       fb;
        integer   i;
        begin
            r = uap;
            for (i = 0; i < 10; i = i + 1) begin
                fb = r[7] ^ hdr10[i];
                r  = {r[6:0], 1'b0};
                if (fb)
                    r = r ^ 8'hA7;
            end
            for (i = 0; i < 8; i = i + 1)
                calc_bt_hec8[i] = r[7 - i];
        end
    endfunction

    // -------------------------------------------------------------------------
    // Per-channel 64-bit+4-bit shift registers & capture state (LUTRAM)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg        phase_tog_mem  [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [67:0] sr_even_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [67:0] sr_odd_mem     [0:MEM_DEPTH-1];

    (* ram_style = "distributed" *) reg        lock_phase_mem  [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [1:0]  edr_mode_mem    [0:MEM_DEPTH-1]; // 0=BR, 1=Phase, 2=ComplexIQ
    (* ram_style = "distributed" *) reg [3:0]  iq_shift_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [3:0]  ch_pool_slot_mem[0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [16:0] pkt_ref_env_mem [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [7:0]  cur_byte_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [2:0]  bit_cnt_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [13:0] byte_cnt_mem    [0:MEM_DEPTH-1]; // 0..12008
    (* ram_style = "distributed" *) reg [5:0]  low_env_mem     [0:MEM_DEPTH-1]; // burst-end silence counter
    (* ram_style = "distributed" *) reg [1:0]  slot_mem        [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        promisc_mem     [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [2:0]  ac_err_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [23:0] lap_mem         [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [6:0]  rf_ch_mem       [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [63:0] pkt_ts_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg signed [15:0] pkt_cfo_mem   [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [15:0] pkt_noise_mem   [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [23:0] rssi_acc_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [4:0]  rssi_cnt_mem    [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg [63:0] word_asm_mem    [0:MEM_DEPTH-1];

    integer init_i;
    initial begin
        for (init_i = 0; init_i < MEM_DEPTH; init_i = init_i + 1) begin
            phase_tog_mem[init_i]    = 1'b0;
            sr_even_mem[init_i]      = 68'd0;
            sr_odd_mem[init_i]       = 68'd0;
            lock_phase_mem[init_i]   = 1'b0;
            edr_mode_mem[init_i]     = 2'd0;
            iq_shift_mem[init_i]     = 4'd4;
            ch_pool_slot_mem[init_i] = 4'd0;
            pkt_ref_env_mem[init_i]  = 17'd0;
            cur_byte_mem[init_i]     = 8'd0;
            bit_cnt_mem[init_i]      = 3'd0;
            byte_cnt_mem[init_i]     = 14'd0;
            low_env_mem[init_i]      = 6'd0;
            slot_mem[init_i]         = 2'd0;
            promisc_mem[init_i]      = 1'b0;
            ac_err_mem[init_i]       = 3'd0;
            lap_mem[init_i]          = 24'd0;
            rf_ch_mem[init_i]        = 7'd0;
            pkt_ts_mem[init_i]       = 64'd0;
            pkt_cfo_mem[init_i]      = 16'sd0;
            pkt_noise_mem[init_i]    = 16'd0;
            rssi_acc_mem[init_i]     = 24'd0;
            rssi_cnt_mem[init_i]     = 5'd0;
            word_asm_mem[init_i]     = 64'd0;
        end
    end

    function [3:0] calc_iq_shift;
        input [16:0] avg_env;
        begin
            if      (avg_env >= 17'd24576) calc_iq_shift = 4'd9;
            else if (avg_env >= 17'd12288) calc_iq_shift = 4'd8;
            else if (avg_env >= 17'd6144)  calc_iq_shift = 4'd7;
            else if (avg_env >= 17'd3072)  calc_iq_shift = 4'd6;
            else if (avg_env >= 17'd1536)  calc_iq_shift = 4'd5;
            else if (avg_env >= 17'd768)   calc_iq_shift = 4'd4;
            else if (avg_env >= 17'd384)   calc_iq_shift = 4'd3;
            else if (avg_env >= 17'd192)   calc_iq_shift = 4'd2;
            else if (avg_env >= 17'd96)    calc_iq_shift = 4'd1;
            else                           calc_iq_shift = 4'd0;
        end
    endfunction

    // -------------------------------------------------------------------------
    // Pipeline Stage 0: Shift register update + 4 x 64-bit byte popcounts
    // -------------------------------------------------------------------------
    wire        s0_phase  = phase_tog_mem[in_ch_idx];
    wire [67:0] s0_sr_raw = s0_phase ? sr_odd_mem[in_ch_idx] : sr_even_mem[in_ch_idx];
    wire [67:0] s0_sr_nxt = {in_bit, s0_sr_raw[67:1]};
    wire [63:0] s0_cand   = s0_sr_nxt[67:4];
    wire [3:0]  s0_pre    = s0_sr_nxt[3:0];

    always @(posedge clk) begin
        if (in_valid) begin
            phase_tog_mem[in_ch_idx] <= ~s0_phase;
            if (s0_phase == 1'b0)
                sr_even_mem[in_ch_idx] <= s0_sr_nxt;
            else
                sr_odd_mem[in_ch_idx]  <= s0_sr_nxt;
        end
    end

    wire [63:0] x0 = s0_cand ^ cfg_sw0;
    wire [63:0] x1 = s0_cand ^ cfg_sw1;
    wire [63:0] x2 = s0_cand ^ cfg_sw2;
    wire [63:0] x3 = s0_cand ^ cfg_sw3;

    // Classic BT Preamble: transmitted 0,1,0,1 if sw[0]==0 (-> right-shift 4'b1010),
    // else 1,0,1,0 (-> right-shift 4'b0101). Check trailing 3 bits (tolerates 1st edge).
    wire [3:0] exp_pre0 = cfg_sw0[0] ? 4'b0101 : 4'b1010;
    wire [3:0] exp_pre1 = cfg_sw1[0] ? 4'b0101 : 4'b1010;
    wire [3:0] exp_pre2 = cfg_sw2[0] ? 4'b0101 : 4'b1010;
    wire [3:0] exp_pre3 = cfg_sw3[0] ? 4'b0101 : 4'b1010;

    // Allow >= 2 of 3 trailing preamble bits to match (tolerates 1-bit flip during PA ramp/PFB transient)
    wire [2:0] pre_diff0 = s0_pre[3:1] ^ exp_pre0[3:1];
    wire [2:0] pre_diff1 = s0_pre[3:1] ^ exp_pre1[3:1];
    wire [2:0] pre_diff2 = s0_pre[3:1] ^ exp_pre2[3:1];
    wire [2:0] pre_diff3 = s0_pre[3:1] ^ exp_pre3[3:1];

    wire [3:0] s0_pre_ok = {
        ((pre_diff3 & (pre_diff3 - 3'd1)) == 3'd0),
        ((pre_diff2 & (pre_diff2 - 3'd1)) == 3'd0),
        ((pre_diff1 & (pre_diff1 - 3'd1)) == 3'd0),
        ((pre_diff0 & (pre_diff0 - 3'd1)) == 3'd0)
    };

    // Promiscuous All-MAC BCH(64,30) blind detector (Stage 0 combinational):
    // Checks Preamble(3b) + Barker(6b) + 34-bit BCH parity syndrome against ANY unknown LAP!
    wire [63:0] s0_sw_nopn     = s0_cand ^ 64'h8384_8D96_BBCC_54FC;
    wire [33:0] s0_bch_diff    = calc_bch34(s0_sw_nopn[63:34]) ^ s0_sw_nopn[33:0];
    wire        s0_barker_ok   = s0_cand[57] ? (s0_cand[63:58] == 6'h13) : (s0_cand[63:58] == 6'h2C);
    wire        s0_prom_pre_ok = (s0_pre[3:1] == (s0_cand[0] ? 3'b010 : 3'b101));

    // Group each 64-bit XOR into 4 x 16-bit partial popcounts (5-bit each: 0..16)
    reg             s1_valid;
    reg [CH_W-1:0]  s1_ch_idx;
    reg        s1_phase;
    reg        s1_bit;
    reg signed [15:0] s1_cfo;
    reg [16:0] s1_env;
    reg [16:0] s1_noise;
    reg [7:0]  s1_phi8;
    reg signed [15:0] s1_i;
    reg signed [15:0] s1_q;
    reg        s1_snr_ok;
    reg        s1_adj_ok;
    reg [3:0]  s1_pre_ok;
    reg        s1_prom_ok;
    reg [23:0] s1_prom_lap;
    reg [33:0] s1_bch_diff;

    reg [4:0] s1_p0_0, s1_p0_1, s1_p0_2, s1_p0_3;
    reg [4:0] s1_p1_0, s1_p1_1, s1_p1_2, s1_p1_3;
    reg [4:0] s1_p2_0, s1_p2_1, s1_p2_2, s1_p2_3;
    reg [4:0] s1_p3_0, s1_p3_1, s1_p3_2, s1_p3_3;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s1_valid  <= 1'b0;
            s1_ch_idx <= {CH_W{1'b0}};
            s1_phase  <= 1'b0;
            s1_bit    <= 1'b0;
            s1_cfo    <= 16'sd0;
            s1_env    <= 17'd0;
            s1_noise  <= 17'd0;
            s1_phi8   <= 8'd0;
            s1_i      <= 16'sd0;
            s1_q      <= 16'sd0;
            s1_snr_ok <= 1'b0;
            s1_adj_ok <= 1'b1;
            s1_pre_ok <= 4'd0;
            s1_prom_ok  <= 1'b0;
            s1_prom_lap <= 24'd0;
            s1_bch_diff <= 34'd0;
            s1_p0_0 <= 5'd0; s1_p0_1 <= 5'd0; s1_p0_2 <= 5'd0; s1_p0_3 <= 5'd0;
            s1_p1_0 <= 5'd0; s1_p1_1 <= 5'd0; s1_p1_2 <= 5'd0; s1_p1_3 <= 5'd0;
            s1_p2_0 <= 5'd0; s1_p2_1 <= 5'd0; s1_p2_2 <= 5'd0; s1_p2_3 <= 5'd0;
            s1_p3_0 <= 5'd0; s1_p3_1 <= 5'd0; s1_p3_2 <= 5'd0; s1_p3_3 <= 5'd0;
        end else begin
            s1_valid  <= in_valid;
            s1_ch_idx <= in_ch_idx;
            s1_phase  <= s0_phase;
            s1_bit    <= in_bit;
            s1_cfo    <= in_cfo;
            s1_env    <= in_env;
            s1_noise  <= in_noise;
            s1_phi8     <= in_phi[15:8];
            s1_i        <= in_i;
            s1_q        <= in_q;
            s1_snr_ok   <= in_snr_ok;
            s1_adj_ok   <= in_adj_ok;
            s1_pre_ok   <= s0_pre_ok;
            s1_prom_ok  <= s0_prom_pre_ok && s0_barker_ok;
            s1_prom_lap <= s0_cand[57:34];
            s1_bch_diff <= s0_bch_diff;

            s1_p0_0 <= {1'b0, pop8(x0[15:8])}  + {1'b0, pop8(x0[7:0])};
            s1_p0_1 <= {1'b0, pop8(x0[31:24])} + {1'b0, pop8(x0[23:16])};
            s1_p0_2 <= {1'b0, pop8(x0[47:40])} + {1'b0, pop8(x0[39:32])};
            s1_p0_3 <= {1'b0, pop8(x0[63:56])} + {1'b0, pop8(x0[55:48])};

            s1_p1_0 <= {1'b0, pop8(x1[15:8])}  + {1'b0, pop8(x1[7:0])};
            s1_p1_1 <= {1'b0, pop8(x1[31:24])} + {1'b0, pop8(x1[23:16])};
            s1_p1_2 <= {1'b0, pop8(x1[47:40])} + {1'b0, pop8(x1[39:32])};
            s1_p1_3 <= {1'b0, pop8(x1[63:56])} + {1'b0, pop8(x1[55:48])};

            s1_p2_0 <= {1'b0, pop8(x2[15:8])}  + {1'b0, pop8(x2[7:0])};
            s1_p2_1 <= {1'b0, pop8(x2[31:24])} + {1'b0, pop8(x2[23:16])};
            s1_p2_2 <= {1'b0, pop8(x2[47:40])} + {1'b0, pop8(x2[39:32])};
            s1_p2_3 <= {1'b0, pop8(x2[63:56])} + {1'b0, pop8(x2[55:48])};

            s1_p3_0 <= {1'b0, pop8(x3[15:8])}  + {1'b0, pop8(x3[7:0])};
            s1_p3_1 <= {1'b0, pop8(x3[31:24])} + {1'b0, pop8(x3[23:16])};
            s1_p3_2 <= {1'b0, pop8(x3[47:40])} + {1'b0, pop8(x3[39:32])};
            s1_p3_3 <= {1'b0, pop8(x3[63:56])} + {1'b0, pop8(x3[55:48])};
        end
    end

    // -------------------------------------------------------------------------
    // Pipeline Stage 1: Final Hamming sum + Match Decision -> Stage 2 Latch
    // -------------------------------------------------------------------------
    wire [6:0] err0 = {2'd0, s1_p0_0} + {2'd0, s1_p0_1} + {2'd0, s1_p0_2} + {2'd0, s1_p0_3};
    wire [6:0] err1 = {2'd0, s1_p1_0} + {2'd0, s1_p1_1} + {2'd0, s1_p1_2} + {2'd0, s1_p1_3};
    wire [6:0] err2 = {2'd0, s1_p2_0} + {2'd0, s1_p2_1} + {2'd0, s1_p2_2} + {2'd0, s1_p2_3};
    wire [6:0] err3 = {2'd0, s1_p3_0} + {2'd0, s1_p3_1} + {2'd0, s1_p3_2} + {2'd0, s1_p3_3};

    wire [7:0] br_map   = map_pfb_to_bredr(cfg_lo_mhz, s1_ch_idx);
    wire       ch_is_br = br_map[7];
    wire [6:0] ch_rf    = br_map[6:0];

    // Known 64-bit Sync Words have P_FA <= 2.4e-15 for err <= 3 without preamble gating;
    // for err >= 4, require >= 2/3 trailing preamble bits to match (tolerates 1-bit PA-ramp flip).
    wire m0 = cfg_slot_enable[0] && ((err0 <= 7'd3) || s1_pre_ok[0]) && (err0 <= {4'd0, cfg_max_err});
    wire m1 = cfg_slot_enable[1] && ((err1 <= 7'd3) || s1_pre_ok[1]) && (err1 <= {4'd0, cfg_max_err});
    wire m2 = cfg_slot_enable[2] && ((err2 <= 7'd3) || s1_pre_ok[2]) && (err2 <= {4'd0, cfg_max_err});
    wire m3 = cfg_slot_enable[3] && ((err3 <= 7'd3) || s1_pre_ok[3]) && (err3 <= {4'd0, cfg_max_err});

    // Promiscuous BCH(64,30) match: 0 or 1 parity error + exact Preamble & Barker
    // False alarm rate ~ 4e-12 (virtually zero on quiet channels!), captures ALL unknown MACs!
    // 2-level LUT6 group popcount check replaces 34-bit Stage-0 popcount + Stage-1 adders
    wire [5:0] bch_g_any = {|s1_bch_diff[33:30], |s1_bch_diff[29:24], |s1_bch_diff[23:18],
                            |s1_bch_diff[17:12], |s1_bch_diff[11:6],  |s1_bch_diff[5:0]};
    wire [5:0] bch_g_ge2 = {has_ge2_6({2'b00, s1_bch_diff[33:30]}), has_ge2_6(s1_bch_diff[29:24]),
                            has_ge2_6(s1_bch_diff[23:18]),          has_ge2_6(s1_bch_diff[17:12]),
                            has_ge2_6(s1_bch_diff[11:6]),           has_ge2_6(s1_bch_diff[5:0])};
    wire       bch_le1   = (bch_g_ge2 == 6'd0) && !has_ge2_6(bch_g_any);
    wire       bch_is1   = |bch_g_any;
    wire       m_promisc = cfg_promisc_en && s1_prom_ok && bch_le1;

    wire match_base = (m0 | m1 | m2 | m3 | m_promisc) && cfg_capture_en && ch_is_br &&
                      cfg_ch_enable[s1_ch_idx] && s1_snr_ok;
    wire any_match  = match_base && s1_adj_ok;
    wire adj_suppr  = match_base && !s1_adj_ok;

    reg [1:0]  match_slot;
    reg        match_promisc;
    reg [2:0]  match_err;
    reg [23:0] match_lap;
    always @(*) begin
        if      (m0) begin match_slot = 2'd0; match_promisc = 1'b0; match_err = err0[2:0];    match_lap = cfg_lap0; end
        else if (m1) begin match_slot = 2'd1; match_promisc = 1'b0; match_err = err1[2:0];    match_lap = cfg_lap1; end
        else if (m2) begin match_slot = 2'd2; match_promisc = 1'b0; match_err = err2[2:0];    match_lap = cfg_lap2; end
        else if (m3) begin match_slot = 2'd3; match_promisc = 1'b0; match_err = err3[2:0];    match_lap = cfg_lap3; end
        else         begin match_slot = 2'd3; match_promisc = 1'b1; match_err = {2'd0, bch_is1}; match_lap = s1_prom_lap; end
    end

    wire t0_eq    = (cfg_lap0    == cfg_target_lap);
    wire t1_eq    = (cfg_lap1    == cfg_target_lap);
    wire t2_eq    = (cfg_lap2    == cfg_target_lap);
    wire t3_eq    = (cfg_lap3    == cfg_target_lap);
    wire tprom_eq = (s1_prom_lap == cfg_target_lap);
    wire match_is_target = m0 ? t0_eq : m1 ? t1_eq : m2 ? t2_eq : m3 ? t3_eq : tprom_eq;
    wire match_is_pair   = (!match_promisc) && ((match_slot == 2'd2) || (match_slot == 2'd3));

    // Pre-read Stage-2 LUTRAM thresholds & AGC IQ shift in parallel in Stage 1
    // (TDM channel spacing >= 32 cycles, zero read-after-write hazard with Stage 2)
    wire [1:0]         s1_edr_mode     = edr_mode_mem[s1_ch_idx];
    wire [16:0]        s1_ref_env      = pkt_ref_env_mem[s1_ch_idx];
    wire [3:0]         s1_iq_shift     = iq_shift_mem[s1_ch_idx];
    wire [16:0]        s1_base_low_thr = (s1_edr_mode != 2'd0) ? {2'b00, cfg_env_thresh[16:2]} : {1'b0, cfg_env_thresh[16:1]};
    wire [16:0]        s1_dyn_noise_thr= s1_noise[16] ? 17'h1FFFF : {s1_noise[15:0], 1'b0}; // 2x per-ch dynamic noise floor (+6 dB)
    wire [16:0]        s1_eff_low_thr  = (s1_dyn_noise_thr > s1_base_low_thr) ? s1_dyn_noise_thr : s1_base_low_thr;
    wire [16:0]        s1_rel_low_thr  = {2'b00, s1_ref_env[16:2]} + {3'b000, s1_ref_env[16:3]}; // 3/8 (-8.5 dB)
    wire               s1_env_is_low   = (s1_env < s1_eff_low_thr) ||
                                         (cfg_rel_rssi_end_en && (s1_env < s1_rel_low_thr));

    // Exact NULL/POLL (TYPE 0/1) header-end fast-terminate when PL hop tracker is locked:
    // At byte_cnt == 8 (126 us), verify FEC-1/3 + de-whitened HEC against known CLK[6:1] & UAP.
    // Prevents co-channel Wi-Fi interference from stretching 126 us NULL/POLL into multi-slot holdoff.
    wire [13:0]        s1_bycnt        = byte_cnt_mem[s1_ch_idx];
    wire [23:0]        s1_cap_lap      = lap_mem[s1_ch_idx];
    wire [63:0]        s1_wasm         = word_asm_mem[s1_ch_idx];
    wire [17:0]        s1_hdr18_w      = fec13_decode18(s1_wasm[57:4]);
    wire [17:0]        s1_hdr18_u      = s1_hdr18_w ^ calc_bt_whiten18(hop_cur_clk6);
    wire [7:0]         s1_hdr_hec_calc = calc_bt_hec8(s1_hdr18_u[9:0], hop_uap);
    wire               s1_np_fast_end  = hop_locked && (s1_cap_lap == cfg_target_lap) &&
                                         (s1_bycnt == 14'd8) &&
                                         (s1_hdr_hec_calc == s1_hdr18_u[17:10]) &&
                                         (s1_hdr18_u[6:4] == 3'b000);

    wire signed [15:0] s1_i_shifted = $signed(s1_i) >>> s1_iq_shift;
    wire signed [15:0] s1_q_shifted = $signed(s1_q) >>> s1_iq_shift;
    wire               s1_i_ovf_pos = (!s1_i_shifted[15]) && (|s1_i_shifted[14:7]);
    wire               s1_i_ovf_neg = s1_i_shifted[15] && ((~(&s1_i_shifted[14:7])) || (s1_i_shifted[6:0] == 7'd0));
    wire               s1_q_ovf_pos = (!s1_q_shifted[15]) && (|s1_q_shifted[14:7]);
    wire               s1_q_ovf_neg = s1_q_shifted[15] && ((~(&s1_q_shifted[14:7])) || (s1_q_shifted[6:0] == 7'd0));
    wire signed [7:0]  s1_i_clamped = s1_i_ovf_pos ?  8'sd127 : (s1_i_ovf_neg ? -8'sd127 : s1_i_shifted[7:0]);
    wire signed [7:0]  s1_q_clamped = s1_q_ovf_pos ?  8'sd127 : (s1_q_ovf_neg ? -8'sd127 : s1_q_shifted[7:0]);
    wire [15:0]        s1_iq16      = {s1_q_clamped, s1_i_clamped}; // little-endian I then Q

    // Stage 1 -> Stage 2 pipeline registers (cuts Hamming+BCH sum -> RAMS64E/WE path)
    reg               s2_valid;
    reg [CH_W-1:0]    s2_ch_idx;
    reg               s2_phase;
    reg               s2_bit;
    reg signed [15:0] s2_cfo;
    reg [16:0]        s2_env;
    reg [16:0]        s2_noise;
    reg [7:0]         s2_phi8;
    reg [3:0]         s2_iq_shift;
    reg [15:0]        s2_iq16;
    reg [6:0]         s2_rf_ch;
    reg               s2_any_match;
    reg               s2_adj_suppr;
    reg [1:0]         s2_match_slot;
    reg               s2_match_promisc;
    reg [2:0]         s2_match_err;
    reg [23:0]        s2_match_lap;
    reg               s2_is_target;
    reg               s2_is_pair;
    reg               s2_capturing;
    reg [1:0]         s2_edr_mode;
    reg               s2_env_is_low;
    reg               s2_np_fast_end;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s2_valid         <= 1'b0;
            s2_ch_idx        <= {CH_W{1'b0}};
            s2_phase         <= 1'b0;
            s2_bit           <= 1'b0;
            s2_cfo           <= 16'sd0;
            s2_env           <= 17'd0;
            s2_noise         <= 17'd0;
            s2_phi8          <= 8'd0;
            s2_iq_shift      <= 4'd4;
            s2_iq16          <= 16'd0;
            s2_rf_ch         <= 7'd0;
            s2_any_match     <= 1'b0;
            s2_adj_suppr     <= 1'b0;
            s2_match_slot    <= 2'd0;
            s2_match_promisc <= 1'b0;
            s2_match_err     <= 3'd0;
            s2_match_lap     <= 24'd0;
            s2_is_target     <= 1'b0;
            s2_is_pair       <= 1'b0;
            s2_capturing     <= 1'b0;
            s2_edr_mode      <= 2'd0;
            s2_env_is_low    <= 1'b0;
            s2_np_fast_end   <= 1'b0;
        end else begin
            s2_valid         <= s1_valid;
            s2_ch_idx        <= s1_ch_idx;
            s2_phase         <= s1_phase;
            s2_bit           <= s1_bit;
            s2_cfo           <= s1_cfo;
            s2_env           <= s1_env;
            s2_noise         <= s1_noise;
            s2_phi8          <= s1_phi8;
            s2_iq_shift      <= s1_iq_shift;
            s2_iq16          <= s1_iq16;
            s2_rf_ch         <= ch_rf;
            s2_any_match     <= any_match;
            s2_adj_suppr     <= adj_suppr;
            s2_match_slot    <= match_slot;
            s2_match_promisc <= match_promisc;
            s2_match_err     <= match_err;
            s2_match_lap     <= match_lap;
            s2_is_target     <= match_is_target;
            s2_is_pair       <= match_is_pair;
            // Same TDM read stage as edr_mode_mem. The resettable mask is the
            // sole owner bit; stale LUTRAM slot/data are ignored until allocation.
            s2_capturing     <= ch_capturing_mask[s1_ch_idx];
            s2_edr_mode      <= s1_edr_mode;
            s2_env_is_low    <= s1_env_is_low;
            s2_np_fast_end   <= s1_np_fast_end;
        end
    end

    // -------------------------------------------------------------------------
    // Pipeline Stage 2: Channel FSM + LUTRAM State Update + Dynamic Pool Write
    // -------------------------------------------------------------------------
    wire        cur_st        = s2_capturing ? ST_CAPTURE : ST_SEARCH;
    wire        cur_lock      = lock_phase_mem[s2_ch_idx];
    wire [1:0]  cur_edr_mode  = s2_edr_mode; // 0=BR, 1=Phase(phy3), 2=IQ(phy5)
    wire [3:0]  cur_iq_shift  = s2_iq_shift;
    wire [3:0]  cur_pool_slot = ch_pool_slot_mem[s2_ch_idx];
    wire [7:0]  cur_byte      = cur_byte_mem[s2_ch_idx];
    wire [2:0]  cur_bcnt      = bit_cnt_mem[s2_ch_idx];
    wire [13:0] cur_bycnt     = byte_cnt_mem[s2_ch_idx];
    wire [5:0]  cur_lowenv    = low_env_mem[s2_ch_idx];
    wire [23:0] cur_racc      = rssi_acc_mem[s2_ch_idx];
    wire [4:0]  cur_rcnt      = rssi_cnt_mem[s2_ch_idx];
    wire [63:0] cur_wasm      = word_asm_mem[s2_ch_idx];
    wire [1:0]  cur_slot      = slot_mem[s2_ch_idx];
    wire        cur_promisc   = promisc_mem[s2_ch_idx];
    wire [6:0]  cur_rf_ch     = rf_ch_mem[s2_ch_idx];
    wire        cur_is_pair   = (!cur_promisc) && ((cur_slot == 2'd2) || (cur_slot == 2'd3));
    wire [23:0] next_racc     = cur_racc + {7'd0, s2_env};

    // EDR phase/IQ mode engages after the first 8 bytes (trailer + 54-bit GFSK BR header)
    wire in_edr_region = (cur_edr_mode != 2'd0) && (cur_bycnt >= 14'd8);
    wire in_edr_iq     = (cur_edr_mode == 2'd2) && (cur_bycnt >= 14'd8);
    wire bit_tick      = (s2_phase == cur_lock);

    // AGC-normalized 8-bit signed I/Q for Complex IQ mode (phy=5), precomputed in Stage 1
    wire [15:0] commit_iq16 = s2_iq16;

    // Next byte assembled (BR 1M bits OR 8b CORDIC phase OR 16b Complex IQ)
    wire [7:0]  next_bit_byte = {s2_bit, cur_byte[7:1]};
    wire        byte_ready    = in_edr_region ? 1'b1 : (bit_tick && (cur_bcnt == 3'd7));
    wire [7:0]  commit_byte   = s2_phi8;
    wire        word_full_now = in_edr_iq ? (cur_bycnt[2:1] == 2'd3) : (cur_bycnt[2:0] == 3'd7);

    // Low-envelope burst-end detector (32 samples = 16 us of silence)
    // Threshold comparison already evaluated in Stage 1 (s2_env_is_low).
    // Keep strict hard-reset during ID check (< early_min_by), and use leaky -2 decay
    // after early_min_by so isolated co-channel Wi-Fi spikes cannot stall burst-end.
    wire [13:0] cur_max_last = (cur_edr_mode == 2'd2) ? (EDR_IQ_MAX_BYTES - 14'd2) :
                               (cur_edr_mode == 2'd1) ? (EDR_MAX_BYTES - 14'd1) :
                                                        (BR_MAX_BYTES - 14'd1);
    wire [13:0] early_min_by = (cur_edr_mode == 2'd2) ? 14'd24 :
                               (cur_edr_mode == 2'd1) ? 14'd16 : 14'd10;
    wire [5:0]  lowenv_decay = (cur_bycnt >= early_min_by)
                               ? ((cur_lowenv > 6'd2) ? (cur_lowenv - 6'd2) : 6'd0)
                               : 6'd0;
    wire [5:0]  next_lowenv  = s2_env_is_low ? ((cur_lowenv < 6'd32) ? (cur_lowenv + 6'd1) : 6'd32) : lowenv_decay;
    wire        lowenv_hit32 = s2_env_is_low && (cur_lowenv[5] || (&cur_lowenv[4:0]));
    // One decision at the 32nd quiet sample (~16 us), never on AC alone.
    // Disabling fast-end changes DMA framing, not the Page Watch ID criterion.
    wire        id_confirm   = (cur_bycnt <= 14'd3) && s2_env_is_low && (cur_lowenv == 6'd31);
    wire        id_fast_end  = cfg_id_fast_end_en && id_confirm;
    wire        np_fast_end  = s2_np_fast_end;
    wire        early_end    = (cur_bycnt >= early_min_by) && lowenv_hit32;
    wire        max_len_end  = byte_ready && (cur_bycnt == cur_max_last);
    wire        pkt_done_now = s2_valid && (cur_st == ST_CAPTURE) && (id_fast_end || np_fast_end || early_end || max_len_end);

    reg [63:0] next_wasm;
    always @(*) begin
        next_wasm = cur_wasm;
        if (in_edr_iq) begin
            case (cur_bycnt[2:1])
                2'd0: next_wasm = {48'd0, commit_iq16};
                2'd1: next_wasm[31:16] = commit_iq16;
                2'd2: next_wasm[47:32] = commit_iq16;
                2'd3: next_wasm[63:48] = commit_iq16;
            endcase
        end else begin
            case (cur_bycnt[2:0])
                3'd0: next_wasm = {56'd0, (in_edr_region ? commit_byte : next_bit_byte)};
                3'd1: next_wasm[15:8]  = in_edr_region ? commit_byte : next_bit_byte;
                3'd2: next_wasm[23:16] = in_edr_region ? commit_byte : next_bit_byte;
                3'd3: next_wasm[31:24] = in_edr_region ? commit_byte : next_bit_byte;
                3'd4: next_wasm[39:32] = in_edr_region ? commit_byte : next_bit_byte;
                3'd5: next_wasm[47:40] = in_edr_region ? commit_byte : next_bit_byte;
                3'd6: next_wasm[55:48] = in_edr_region ? commit_byte : next_bit_byte;
                3'd7: next_wasm[63:56] = in_edr_region ? commit_byte : next_bit_byte;
            endcase
        end
    end

    // 16-Slot x 16 KB Dynamic BRAM Pool (64 x RAMB36E1, zero address adders!)
    reg  [15:0] pool_used;
    reg  [4:0]  pool_used_cnt;
    wire        has_free_slot = ~(&pool_used);
    reg  [3:0]  free_slot_idx;
    always @(*) begin
        if      (!pool_used[ 0]) free_slot_idx = 4'd0;
        else if (!pool_used[ 1]) free_slot_idx = 4'd1;
        else if (!pool_used[ 2]) free_slot_idx = 4'd2;
        else if (!pool_used[ 3]) free_slot_idx = 4'd3;
        else if (!pool_used[ 4]) free_slot_idx = 4'd4;
        else if (!pool_used[ 5]) free_slot_idx = 4'd5;
        else if (!pool_used[ 6]) free_slot_idx = 4'd6;
        else if (!pool_used[ 7]) free_slot_idx = 4'd7;
        else if (!pool_used[ 8]) free_slot_idx = 4'd8;
        else if (!pool_used[ 9]) free_slot_idx = 4'd9;
        else if (!pool_used[10]) free_slot_idx = 4'd10;
        else if (!pool_used[11]) free_slot_idx = 4'd11;
        else if (!pool_used[12]) free_slot_idx = 4'd12;
        else if (!pool_used[13]) free_slot_idx = 4'd13;
        else if (!pool_used[14]) free_slot_idx = 4'd14;
        else                     free_slot_idx = 4'd15;
    end

    wire [10:0] wr_word_idx   = cur_bycnt[13:3];
    wire        flush_partial = early_end && (cur_bycnt[2:0] != 3'd0);
    wire        ram_we        = s2_valid && (cur_st == ST_CAPTURE) &&
                                ((byte_ready && (word_full_now || max_len_end)) || flush_partial);
    wire [63:0] ram_wdata     = byte_ready ? next_wasm : cur_wasm;

    wire s2_scope_ok     = cfg_pair_only ? s2_is_pair : (cfg_target_only ? s2_is_target : 1'b1);
    wire s2_trigger      = s2_valid && (cur_st == ST_SEARCH) && s2_any_match && !hop_blanking && s2_scope_ok;
    wire s2_alloc_ok     = s2_trigger && has_free_slot;
    wire s2_alloc_drop   = s2_trigger && !has_free_slot;
    wire s2_pair_id_done = s2_valid && (cur_st == ST_CAPTURE) && id_confirm && cur_is_pair;
    wire s2_adj_drop   = s2_valid && (cur_st == ST_SEARCH) && s2_adj_suppr && !hop_blanking && s2_scope_ok;
    wire [1:0] cfg_edr_mode_w = cfg_edr_phase_en ? (cfg_edr_iq_en ? 2'd2 : 2'd1) : 2'd0;

    reg [NUM_CH-1:0] ch_target_cap_mask;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ch_target_cap_mask      <= {NUM_CH{1'b0}};
            ch_capturing_mask       <= {NUM_CH{1'b0}};
            br_target_capturing     <= 1'b0;
            br_target_ac_pulse      <= 1'b0;
            br_target_rf_ch         <= 7'd0;
            br_pair_candidate       <= 1'b0;
            br_pair_ac_pulse        <= 1'b0;
            br_pair_hit_is_b        <= 1'b0;
            br_pair_rf_ch           <= 7'd0;
            stat_adj_suppressed_cnt <= 8'd0;
        end else begin
            br_target_ac_pulse  <= 1'b0;
            br_pair_candidate   <= s2_alloc_ok && s2_is_pair;
            br_pair_ac_pulse    <= 1'b0;
            if (s2_adj_drop)
                stat_adj_suppressed_cnt <= stat_adj_suppressed_cnt + 8'd1;
            if (s2_pair_id_done) begin
                br_pair_ac_pulse <= 1'b1;
                br_pair_hit_is_b <= (cur_slot == 2'd3);
                br_pair_rf_ch    <= cur_rf_ch;
            end
            if (s2_alloc_ok)
                ch_capturing_mask[s2_ch_idx] <= 1'b1;
            else if (pkt_done_now)
                ch_capturing_mask[s2_ch_idx] <= 1'b0;

            if (s2_alloc_ok && s2_is_target) begin
                ch_target_cap_mask[s2_ch_idx] <= 1'b1;
                br_target_ac_pulse            <= 1'b1;
                br_target_rf_ch               <= s2_rf_ch;
            end else if (pkt_done_now) begin
                ch_target_cap_mask[s2_ch_idx] <= 1'b0;
            end
            br_target_capturing <= |ch_target_cap_mask;
        end
    end

    // Pure synchronous update of all MEM_DEPTH LUTRAM state tables
    always @(posedge clk) begin
        if (s2_valid) begin
            case (cur_st)
                ST_SEARCH: begin
                    if (s2_alloc_ok) begin
                        lock_phase_mem[s2_ch_idx]   <= s2_phase;
                        edr_mode_mem[s2_ch_idx]     <= cfg_edr_mode_w;
                        iq_shift_mem[s2_ch_idx]     <= calc_iq_shift(s2_env);
                        ch_pool_slot_mem[s2_ch_idx] <= free_slot_idx;
                        pkt_ref_env_mem[s2_ch_idx]  <= s2_env;
                        cur_byte_mem[s2_ch_idx]     <= 8'd0;
                        bit_cnt_mem[s2_ch_idx]      <= 3'd0;
                        byte_cnt_mem[s2_ch_idx]     <= 14'd0;
                        low_env_mem[s2_ch_idx]      <= 6'd0;
                        slot_mem[s2_ch_idx]         <= s2_match_slot;
                        promisc_mem[s2_ch_idx]      <= s2_match_promisc;
                        ac_err_mem[s2_ch_idx]       <= s2_match_err;
                        lap_mem[s2_ch_idx]          <= s2_match_lap;
                        rf_ch_mem[s2_ch_idx]        <= s2_rf_ch;
                        pkt_ts_mem[s2_ch_idx]       <= shared_timestamp_ns;
                        pkt_cfo_mem[s2_ch_idx]      <= s2_cfo;
                        pkt_noise_mem[s2_ch_idx]    <= s2_noise[16:1];
                        rssi_acc_mem[s2_ch_idx]     <= {7'd0, s2_env};
                        rssi_cnt_mem[s2_ch_idx]     <= 5'd1;
                        word_asm_mem[s2_ch_idx]     <= 64'd0;
                    end
                end

                ST_CAPTURE: begin
                    low_env_mem[s2_ch_idx] <= next_lowenv;
                    if (cur_rcnt < 5'd16 && bit_tick) begin
                        rssi_acc_mem[s2_ch_idx] <= next_racc;
                        rssi_cnt_mem[s2_ch_idx] <= cur_rcnt + 5'd1;
                        if (cur_rcnt == 5'd15) begin
                            pkt_ref_env_mem[s2_ch_idx] <= next_racc[20:4];
                            iq_shift_mem[s2_ch_idx]    <= calc_iq_shift(next_racc[20:4]);
                        end
                    end

                    if (in_edr_iq) begin
                        word_asm_mem[s2_ch_idx] <= next_wasm;
                        byte_cnt_mem[s2_ch_idx] <= cur_bycnt + 14'd2;
                    end else if (in_edr_region) begin
                        word_asm_mem[s2_ch_idx] <= next_wasm;
                        byte_cnt_mem[s2_ch_idx] <= cur_bycnt + 14'd1;
                    end else if (bit_tick) begin
                        cur_byte_mem[s2_ch_idx] <= next_bit_byte;
                        if (cur_bcnt == 3'd7) begin
                            bit_cnt_mem[s2_ch_idx]  <= 3'd0;
                            word_asm_mem[s2_ch_idx] <= next_wasm;
                            byte_cnt_mem[s2_ch_idx] <= cur_bycnt + 14'd1;
                        end else begin
                            bit_cnt_mem[s2_ch_idx]  <= cur_bcnt + 3'd1;
                        end
                    end
                end
            endcase
        end
    end

    // Register descriptor push signals on packet completion
    reg            push_desc;
    reg [3:0]  push_pool_slot;
    reg [6:0]  push_rf_ch;
    reg [1:0]  push_slot;
    reg        push_promisc;
    reg [2:0]  push_ac_err;
    reg [1:0]  push_edr_mode;
    reg [3:0]  push_iq_shift;
    reg        push_is_id;
    reg [23:0] push_lap;
    reg [63:0] push_ts;
    reg [15:0] push_rssi;
    reg [15:0] push_noise;
    reg signed [15:0] push_cfo;
    reg [13:0] push_len;

    wire [13:0] full_len_w = (cur_edr_mode == 2'd2) ? EDR_IQ_MAX_BYTES :
                             (cur_edr_mode == 2'd1) ? EDR_MAX_BYTES : BR_MAX_BYTES;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            push_desc      <= 1'b0;
            push_pool_slot <= 4'd0;
            push_rf_ch     <= 7'd0;
            push_slot      <= 2'd0;
            push_promisc   <= 1'b0;
            push_ac_err    <= 3'd0;
            push_edr_mode  <= 2'd0;
            push_iq_shift  <= 4'd0;
            push_is_id     <= 1'b0;
            push_lap       <= 24'd0;
            push_ts        <= 64'd0;
            push_rssi      <= 16'd0;
            push_noise     <= 16'd0;
            push_cfo       <= 16'sd0;
            push_len       <= 14'd0;
        end else begin
            push_desc <= pkt_done_now;
            if (pkt_done_now) begin
                push_pool_slot <= cur_pool_slot;
                push_rf_ch     <= rf_ch_mem[s2_ch_idx];
                push_slot      <= slot_mem[s2_ch_idx];
                push_promisc   <= promisc_mem[s2_ch_idx];
                push_ac_err    <= ac_err_mem[s2_ch_idx];
                push_edr_mode  <= cur_edr_mode;
                push_iq_shift  <= cur_iq_shift;
                push_is_id     <= id_fast_end;
                push_lap       <= lap_mem[s2_ch_idx];
                push_ts        <= pkt_ts_mem[s2_ch_idx];
                push_rssi      <= cur_racc[20:5];
                push_noise     <= pkt_noise_mem[s2_ch_idx];
                push_cfo       <= pkt_cfo_mem[s2_ch_idx];
                push_len       <= id_fast_end ? 14'd0 : (max_len_end ? full_len_w : cur_bycnt);
            end
        end
    end

    // -------------------------------------------------------------------------
    // 32-deep Descriptor FIFO + `"PFBR"` Dynamic-Pool DMA Output Arbiter FSM
    // -------------------------------------------------------------------------
    localparam DESC_Q_DEPTH = 32;
    reg [3:0]         q_pool_slot[0:DESC_Q_DEPTH-1];
    reg [6:0]         q_rf_ch    [0:DESC_Q_DEPTH-1];
    reg [1:0]         q_slot     [0:DESC_Q_DEPTH-1];
    reg               q_promisc  [0:DESC_Q_DEPTH-1];
    reg [2:0]         q_ac_err   [0:DESC_Q_DEPTH-1];
    reg [1:0]         q_edr_mode [0:DESC_Q_DEPTH-1];
    reg [3:0]         q_iq_shift [0:DESC_Q_DEPTH-1];
    reg               q_is_id    [0:DESC_Q_DEPTH-1];
    reg [23:0]        q_lap      [0:DESC_Q_DEPTH-1];
    reg [63:0]        q_ts       [0:DESC_Q_DEPTH-1];
    reg [15:0]        q_rssi     [0:DESC_Q_DEPTH-1];
    reg [15:0]        q_noise    [0:DESC_Q_DEPTH-1];
    reg signed [15:0] q_cfo      [0:DESC_Q_DEPTH-1];
    reg [13:0]        q_len      [0:DESC_Q_DEPTH-1];

    reg [4:0] q_wr_ptr;
    reg [4:0] q_rd_ptr;
    reg [5:0] q_count;
    wire      q_full  = (q_count == 6'd32);
    wire      q_empty = (q_count == 6'd0);

    localparam [2:0] ARB_IDLE     = 3'd0;
    localparam [2:0] ARB_HDR0     = 3'd1;
    localparam [2:0] ARB_HDR1     = 3'd2;
    localparam [2:0] ARB_HDR2     = 3'd3;
    localparam [2:0] ARB_HDR3     = 3'd4;
    localparam [2:0] ARB_PAY_RD   = 3'd5;
    localparam [2:0] ARB_PAY_SEND = 3'd6;

    reg [2:0]         arb_st;
    reg [3:0]         arb_pool_slot;
    reg [6:0]         arb_rf_ch;
    reg [1:0]         arb_slot;
    reg               arb_promisc;
    reg [2:0]         arb_ac_err;
    reg [1:0]         arb_edr_mode;
    reg [3:0]         arb_iq_shift;
    reg               arb_is_id;
    reg [23:0]        arb_lap;
    reg [63:0]        arb_ts;
    reg [15:0]        arb_rssi;
    reg [15:0]        arb_noise;
    reg signed [15:0] arb_cfo;
    reg [13:0]        arb_len;
    reg [10:0]        arb_word_idx;
    reg [10:0]        arb_num_words;
    reg               pop_desc;

    // Unified 16-slot x 16 KB Simple Dual-Port BRAM Pool (32768 x 64-bit = 64 RAMB36E1)
    (* ram_style = "block" *) reg [63:0] pkt_pool_ram [0:32767];
    wire [14:0] wr_ram_addr = {cur_pool_slot, wr_word_idx};
    wire [14:0] rd_ram_addr = {arb_pool_slot, arb_word_idx};
    reg  [63:0] ram_rdata;

    // 1-cycle registered BRAM write pipeline (cuts long routing delay across 64 RAMB36E1 WEA pins)
    reg         ram_we_r;
    reg  [14:0] wr_ram_addr_r;
    reg  [63:0] ram_wdata_r;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ram_we_r      <= 1'b0;
            wr_ram_addr_r <= 15'd0;
            ram_wdata_r   <= 64'd0;
        end else begin
            ram_we_r      <= ram_we;
            wr_ram_addr_r <= wr_ram_addr;
            ram_wdata_r   <= ram_wdata;
        end
    end

    always @(posedge clk) begin
        if (ram_we_r) begin
            pkt_pool_ram[wr_ram_addr_r] <= ram_wdata_r;
        end
    end
    always @(posedge clk) begin
        ram_rdata <= pkt_pool_ram[rd_ram_addr];
    end

    wire do_push        = push_desc && !q_full;
    wire do_pop         = pop_desc && !q_empty;
    wire drop_free_fire = push_desc && q_full;
    wire arb_free_fire  = ((arb_st == ARB_HDR3) && (arb_num_words == 11'd0)) ||
                          ((arb_st == ARB_PAY_SEND) && (arb_word_idx + 11'd1 >= arb_num_words));

    wire [15:0] alloc_mask     = s2_alloc_ok    ? (16'd1 << free_slot_idx)  : 16'd0;
    wire [15:0] drop_free_mask = drop_free_fire ? (16'd1 << push_pool_slot) : 16'd0;
    wire [15:0] arb_free_mask  = arb_free_fire  ? (16'd1 << arb_pool_slot)  : 16'd0;
    wire [4:0]  pool_used_next = pool_used_cnt
                               + {4'd0, s2_alloc_ok}
                               - {4'd0, drop_free_fire}
                               - {4'd0, arb_free_fire};

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            pool_used      <= 16'd0;
            pool_used_cnt  <= 5'd0;
            stat_pool_peak <= 8'd0;
        end else begin
            pool_used     <= (pool_used & ~drop_free_mask & ~arb_free_mask) | alloc_mask;
            pool_used_cnt <= pool_used_next;
            if (pool_used_next > stat_pool_peak[4:0])
                stat_pool_peak <= {3'd0, pool_used_next};
        end
    end

    always @(posedge clk) begin
        if (do_push) begin
            q_pool_slot[q_wr_ptr] <= push_pool_slot;
            q_rf_ch[q_wr_ptr]     <= push_rf_ch;
            q_slot[q_wr_ptr]      <= push_slot;
            q_promisc[q_wr_ptr]   <= push_promisc;
            q_ac_err[q_wr_ptr]    <= push_ac_err;
            q_edr_mode[q_wr_ptr]  <= push_edr_mode;
            q_iq_shift[q_wr_ptr]  <= push_iq_shift;
            q_is_id[q_wr_ptr]     <= push_is_id;
            q_lap[q_wr_ptr]       <= push_lap;
            q_ts[q_wr_ptr]        <= push_ts;
            q_rssi[q_wr_ptr]      <= push_rssi;
            q_noise[q_wr_ptr]     <= push_noise;
            q_cfo[q_wr_ptr]       <= push_cfo;
            q_len[q_wr_ptr]       <= push_len;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            q_wr_ptr      <= 5'd0;
            q_rd_ptr      <= 5'd0;
            q_count       <= 6'd0;
            stat_drop_cnt <= 32'd0;
        end else begin
            if (s2_alloc_drop || drop_free_fire)
                stat_drop_cnt <= stat_drop_cnt + {31'd0, s2_alloc_drop} + {31'd0, drop_free_fire};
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

    wire [14:0] len_plus7 = {1'b0, q_len[q_rd_ptr]} + 15'd7;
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
            arb_pool_slot    <= 4'd0;
            arb_rf_ch        <= 7'd0;
            arb_slot         <= 2'd0;
            arb_promisc      <= 1'b0;
            arb_ac_err       <= 3'd0;
            arb_edr_mode     <= 2'd0;
            arb_iq_shift     <= 4'd0;
            arb_is_id        <= 1'b0;
            arb_lap          <= 24'd0;
            arb_ts           <= 64'd0;
            arb_rssi         <= 16'd0;
            arb_noise        <= 16'd0;
            arb_cfo          <= 16'sd0;
            arb_len          <= 14'd0;
            arb_word_idx     <= 11'd0;
            arb_num_words    <= 11'd0;
        end else begin
            pop_desc         <= 1'b0;
            dma_fifo_wr_en   <= 1'b0;
            dma_fifo_wr_sync <= 1'b0;

            case (arb_st)
                ARB_IDLE: begin
                    if (!q_empty && dma_gnt) begin
                        arb_pool_slot <= q_pool_slot[q_rd_ptr];
                        arb_rf_ch     <= q_rf_ch[q_rd_ptr];
                        arb_slot      <= q_slot[q_rd_ptr];
                        arb_promisc   <= q_promisc[q_rd_ptr];
                        arb_ac_err    <= q_ac_err[q_rd_ptr];
                        arb_edr_mode  <= q_edr_mode[q_rd_ptr];
                        arb_iq_shift  <= q_iq_shift[q_rd_ptr];
                        arb_is_id     <= q_is_id[q_rd_ptr];
                        arb_lap       <= q_lap[q_rd_ptr];
                        arb_ts        <= q_ts[q_rd_ptr];
                        arb_rssi      <= q_rssi[q_rd_ptr];
                        arb_noise     <= q_noise[q_rd_ptr];
                        arb_cfo       <= q_cfo[q_rd_ptr];
                        arb_len       <= q_len[q_rd_ptr];
                        arb_num_words <= len_plus7[13:3];
                        arb_word_idx  <= 11'd0;
                        pop_desc      <= 1'b1;
                        arb_st        <= ARB_HDR0;
                    end
                end

                ARB_HDR0: begin
                    // Word 0: [31:0]="PFBR", [47:32]={ver=5, phy=(is_id?4:(edr_mode==2?5:(edr_mode==1?3:2))), promisc, ac_err[2:0], 2'b0, slot[1:0]},
                    //         [55:48]=rf_ch (0..78), [63:56]=0xFF (Classic marker)
                    dma_fifo_wr_en   <= 1'b1;
                    dma_fifo_wr_sync <= 1'b1;
                    dma_fifo_wr_din  <= {8'hFF, 1'b0, arb_rf_ch,
                                         4'h5, (arb_is_id ? 4'h4 : (arb_edr_mode == 2'd2 ? 4'h5 : (arb_edr_mode == 2'd1 ? 4'h3 : 4'h2))),
                                         arb_promisc, arb_ac_err, 2'b00, arb_slot,
                                         PKT_MAGIC};
                    arb_st           <= ARB_HDR1;
                end

                ARB_HDR1: begin
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= arb_ts;
                    arb_st          <= ARB_HDR2;
                end

                ARB_HDR2: begin
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= {2'd0, arb_len, arb_cfo, arb_noise, arb_rssi};
                    arb_st          <= ARB_HDR3;
                end

                ARB_HDR3: begin
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= {stat_pkt_cnt, 4'd0, arb_iq_shift, arb_lap};
                    stat_pkt_cnt    <= stat_pkt_cnt + 32'd1;
                    arb_st          <= (arb_num_words > 11'd0) ? ARB_PAY_RD : ARB_IDLE;
                end

                ARB_PAY_RD: begin
                    arb_st <= ARB_PAY_SEND;
                end

                ARB_PAY_SEND: begin
                    dma_fifo_wr_en  <= 1'b1;
                    dma_fifo_wr_din <= ram_rdata;
                    if (arb_word_idx + 11'd1 >= arb_num_words) begin
                        arb_st <= ARB_IDLE;
                    end else begin
                        arb_word_idx <= arb_word_idx + 11'd1;
                        arb_st       <= ARB_PAY_RD;
                    end
                end

                default: arb_st <= ARB_IDLE;
            endcase
        end
    end

endmodule
