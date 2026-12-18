`timescale 1ns / 1ps
// =============================================================================
// Submodule: ifft16_sdf_bf2
// Description:
//   Single Radix-2^2 DIF Single-Path Delay Feedback (SDF) butterfly stage for
//   16-point IFFT. Shifts continuously every clock cycle; tags {valid, bank,
//   k1, t} travel alongside data so any inter-frame gap (0..inf cycles) works
//   with zero stalls or frame corruption.
// =============================================================================
module ifft16_sdf_bf2 #(
    parameter integer IN_WIDTH  = 18,
    parameter integer DELAY     = 8,
    parameter integer SEL_BIT   = 3,
    parameter integer IS_BF2II  = 0
) (
    input  wire                        clk,
    input  wire                        rst_n,

    input  wire                        in_valid,
    input  wire [1:0]                  in_bank,
    input  wire [1:0]                  in_k1,
    input  wire [3:0]                  in_t,
    input  wire signed [IN_WIDTH-1:0]  in_re,
    input  wire signed [IN_WIDTH-1:0]  in_im,

    output reg                         out_valid,
    output reg  [1:0]                  out_bank,
    output reg  [1:0]                  out_k1,
    output reg  [3:0]                  out_t,
    output reg  signed [IN_WIDTH:0]    out_re,
    output reg  signed [IN_WIDTH:0]    out_im
);

    localparam integer OUT_WIDTH = IN_WIDTH + 1;

    reg                        sr_vld  [0:DELAY-1];
    reg [1:0]                  sr_bank [0:DELAY-1];
    reg [1:0]                  sr_k1   [0:DELAY-1];
    reg [3:0]                  sr_t    [0:DELAY-1];
    reg signed [OUT_WIDTH-1:0] sr_re   [0:DELAY-1];
    reg signed [OUT_WIDTH-1:0] sr_im   [0:DELAY-1];

    wire bf_mode = in_valid && in_t[SEL_BIT];
    wire mul_j;
    generate
        if (IS_BF2II != 0) begin : gen_bf2ii
            assign mul_j = in_t[SEL_BIT + 1] && in_t[SEL_BIT];
        end else begin : gen_bf2i
            assign mul_j = 1'b0;
        end
    endgenerate

    wire signed [OUT_WIDTH-1:0] in_re_ext = {in_re[IN_WIDTH-1], in_re};
    wire signed [OUT_WIDTH-1:0] in_im_ext = {in_im[IN_WIDTH-1], in_im};

    // Multiply by +j for IFFT: (re + j*im) * j = -im + j*re
    wire signed [OUT_WIDTH-1:0] b_re = mul_j ? (-in_im_ext) : in_re_ext;
    wire signed [OUT_WIDTH-1:0] b_im = mul_j ?   in_re_ext  : in_im_ext;

    wire                        tail_vld  = sr_vld[DELAY-1];
    wire [1:0]                  tail_bank = sr_bank[DELAY-1];
    wire [1:0]                  tail_k1   = sr_k1[DELAY-1];
    wire [3:0]                  tail_t    = sr_t[DELAY-1];
    wire signed [OUT_WIDTH-1:0] tail_re   = sr_re[DELAY-1];
    wire signed [OUT_WIDTH-1:0] tail_im   = sr_im[DELAY-1];

    wire signed [OUT_WIDTH-1:0] sum_re = tail_re + b_re;
    wire signed [OUT_WIDTH-1:0] sum_im = tail_im + b_im;
    wire signed [OUT_WIDTH-1:0] dif_re = tail_re - b_re;
    wire signed [OUT_WIDTH-1:0] dif_im = tail_im - b_im;

    wire                        push_vld  = bf_mode ? tail_vld  : in_valid;
    wire [1:0]                  push_bank = bf_mode ? tail_bank : in_bank;
    wire [1:0]                  push_k1   = bf_mode ? tail_k1   : in_k1;
    wire [3:0]                  push_t    = in_t;
    wire signed [OUT_WIDTH-1:0] push_re   = bf_mode ? dif_re    : in_re_ext;
    wire signed [OUT_WIDTH-1:0] push_im   = bf_mode ? dif_im    : in_im_ext;

    integer idx;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            out_valid <= 1'b0;
            out_bank  <= 2'd0;
            out_k1    <= 2'd0;
            out_t     <= 4'd0;
            out_re    <= {OUT_WIDTH{1'b0}};
            out_im    <= {OUT_WIDTH{1'b0}};
            for (idx = 0; idx < DELAY; idx = idx + 1) begin
                sr_vld[idx]  <= 1'b0;
                sr_bank[idx] <= 2'd0;
                sr_k1[idx]   <= 2'd0;
                sr_t[idx]    <= 4'd0;
                sr_re[idx]   <= {OUT_WIDTH{1'b0}};
                sr_im[idx]   <= {OUT_WIDTH{1'b0}};
            end
        end else begin
            out_valid <= tail_vld;
            out_bank  <= tail_bank;
            out_k1    <= tail_k1;
            out_t     <= tail_t;
            out_re    <= bf_mode ? sum_re : tail_re;
            out_im    <= bf_mode ? sum_im : tail_im;

            for (idx = DELAY - 1; idx > 0; idx = idx - 1) begin
                sr_vld[idx]  <= sr_vld[idx - 1];
                sr_bank[idx] <= sr_bank[idx - 1];
                sr_k1[idx]   <= sr_k1[idx - 1];
                sr_t[idx]    <= sr_t[idx - 1];
                sr_re[idx]   <= sr_re[idx - 1];
                sr_im[idx]   <= sr_im[idx - 1];
            end
            sr_vld[0]  <= push_vld;
            sr_bank[0] <= push_bank;
            sr_k1[0]   <= push_k1;
            sr_t[0]    <= push_t;
            sr_re[0]   <= push_re;
            sr_im[0]   <= push_im;
        end
    end

endmodule


// =============================================================================
// Module: ifft48_pfa
// Description:
//   Pure-Verilog synthesizable 48-point Scaled IFFT (div 32, sat16) using the
//   Prime-Factor Algorithm (48 = 3 x 16, gcd(3, 16) = 1):
//     - Stage A: Input Ruritanian ping-pong (n1 = n mod 3, n2 = 11*n mod 16)
//     - Stage B: 16 x 3-pt Winograd IFFT (2 DSP48E1, sqrt(3)/2 constant mult)
//     - Stage C: 3 x 16-pt Radix-2^2 DIF SDF IFFT (4 DSP48E1, 0 BRAM)
//     - Stage D: CRT output permutation (k = (16*k1 + 33*k2) mod 48) + div 32
//   Supports full 100% back-to-back 48-cycle frames & AXI4-Stream backpressure.
// =============================================================================
module ifft48_pfa (
    input  wire        aclk,
    input  wire        aresetn,

    // AXI4-Stream slave input: 48-pt frame {I[15:0], Q[15:0]}
    input  wire [31:0] s_axis_data_tdata,
    input  wire        s_axis_data_tvalid,
    output wire        s_axis_data_tready,
    input  wire        s_axis_data_tlast,

    // AXI4-Stream master output: 48-pt frame {I[15:0], Q[15:0]}
    output reg  [31:0] m_axis_data_tdata,
    output reg         m_axis_data_tvalid,
    input  wire        m_axis_data_tready,
    output reg         m_axis_data_tlast,

    // Frame sync monitors
    output reg         event_tlast_unexpected,
    output reg         event_tlast_missing
);

    // -------------------------------------------------------------------------
    // Stage A: Input Ruritanian Ping-Pong Buffer (2 banks x 3 rows x 16 cols)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg signed [15:0] in_b0_re [0:31];
    (* ram_style = "distributed" *) reg signed [15:0] in_b0_im [0:31];
    (* ram_style = "distributed" *) reg signed [15:0] in_b1_re [0:31];
    (* ram_style = "distributed" *) reg signed [15:0] in_b1_im [0:31];
    (* ram_style = "distributed" *) reg signed [15:0] in_b2_re [0:31];
    (* ram_style = "distributed" *) reg signed [15:0] in_b2_im [0:31];

    reg [1:0] in_full;
    reg       wr_in_bank;
    reg [5:0] in_cnt;
    reg [1:0] in_n1;
    reg [3:0] in_n2;

    wire s_fire = s_axis_data_tvalid && s_axis_data_tready;
    assign s_axis_data_tready = ~in_full[wr_in_bank];

    wire signed [15:0] s_re = $signed(s_axis_data_tdata[31:16]);
    wire signed [15:0] s_im = $signed(s_axis_data_tdata[15:0]);
    wire               wr_in_done = s_fire && (in_cnt == 6'd47);

    // -------------------------------------------------------------------------
    // Stage B: 16 x 3-Point Winograd IFFT -> Mid Ping-Pong Buffer (18-bit)
    // -------------------------------------------------------------------------
    localparam signed [16:0] S3_Q15 = 17'sd28378; // round(sqrt(3)/2 * 32768)

    (* ram_style = "distributed" *) reg signed [17:0] mid_b0_re [0:31];
    (* ram_style = "distributed" *) reg signed [17:0] mid_b0_im [0:31];
    (* ram_style = "distributed" *) reg signed [17:0] mid_b1_re [0:31];
    (* ram_style = "distributed" *) reg signed [17:0] mid_b1_im [0:31];
    (* ram_style = "distributed" *) reg signed [17:0] mid_b2_re [0:31];
    (* ram_style = "distributed" *) reg signed [17:0] mid_b2_im [0:31];

    reg [1:0] mid_full;
    reg       rd_in_bank;
    reg       b_active;
    reg [3:0] b_n2;
    reg       wr_mid_bank;

    reg               b_p1_valid;
    reg               b_p1_bank;
    reg [3:0]         b_p1_n2;
    reg signed [15:0] b_p1_a0_re, b_p1_a0_im;
    reg signed [16:0] b_p1_ts_re, b_p1_ts_im;
    reg signed [16:0] b_p1_td_re, b_p1_td_im;

    reg               b_p2_valid;
    reg               b_p2_bank;
    reg [3:0]         b_p2_n2;
    (* use_dsp = "yes" *) reg signed [32:0] b_p2_pq;
    (* use_dsp = "yes" *) reg signed [32:0] b_p2_pi;
    reg signed [17:0] b_p2_m0_re, b_p2_m0_im;
    reg signed [17:0] b_p2_h_re,  b_p2_h_im;

    wire b_rd_done    = b_active && (b_n2 == 4'd15);
    wire b_wr_done    = b_p2_valid && (b_p2_n2 == 4'd15);
    wire b_pipe_idle  = !b_active && !b_p1_valid && !b_p2_valid;
    wire b_start      = b_pipe_idle && in_full[rd_in_bank] && !mid_full[wr_mid_bank];

    wire [4:0] b_rd_addr = {rd_in_bank, b_n2};
    wire signed [15:0] a0_re = in_b0_re[b_rd_addr];
    wire signed [15:0] a0_im = in_b0_im[b_rd_addr];
    wire signed [15:0] a1_re = in_b1_re[b_rd_addr];
    wire signed [15:0] a1_im = in_b1_im[b_rd_addr];
    wire signed [15:0] a2_re = in_b2_re[b_rd_addr];
    wire signed [15:0] a2_im = in_b2_im[b_rd_addr];

    wire signed [32:0] b_s3q_acc = b_p2_pq + 33'sd16384;
    wire signed [32:0] b_s3i_acc = b_p2_pi + 33'sd16384;
    wire signed [17:0] b_s3q     = $signed(b_s3q_acc[32:15]);
    wire signed [17:0] b_s3i     = $signed(b_s3i_acc[32:15]);
    wire signed [17:0] b_half_re = $signed(b_p2_h_re[17:1]);
    wire signed [17:0] b_half_im = $signed(b_p2_h_im[17:1]);

    wire signed [17:0] b_m0_re = b_p2_m0_re;
    wire signed [17:0] b_m0_im = b_p2_m0_im;
    wire signed [17:0] b_m1_re = b_half_re - b_s3q;
    wire signed [17:0] b_m1_im = b_half_im + b_s3i;
    wire signed [17:0] b_m2_re = b_half_re + b_s3q;
    wire signed [17:0] b_m2_im = b_half_im - b_s3i;

    // -------------------------------------------------------------------------
    // Stage C: 3 x 16-Point Radix-2^2 DIF SDF IFFT
    // -------------------------------------------------------------------------
    reg [3:0] out_rsv;
    reg [3:0] out_full;
    reg       rd_mid_bank;
    reg       c_active;
    reg [1:0] c_k1;
    reg [3:0] c_n2;
    reg [1:0] c_wr_bank;

    wire       c_finishing = c_active && (c_k1 == 2'd2) && (c_n2 == 4'd15);
    wire       c_start_idle = !c_active && mid_full[rd_mid_bank] && !out_rsv[c_wr_bank];
    wire [1:0] c_next_bank  = c_wr_bank + 2'd1;
    wire       c_start_b2b  = c_finishing && mid_full[~rd_mid_bank] && !out_rsv[c_next_bank];
    wire       c_set_rsv    = c_start_idle || c_start_b2b;
    wire [1:0] c_rsv_bank   = c_start_b2b ? c_next_bank : c_wr_bank;

    wire [4:0] c_mid_addr = {rd_mid_bank, c_n2};
    wire signed [17:0] c_in_re = (c_k1 == 2'd0) ? mid_b0_re[c_mid_addr] :
                                 (c_k1 == 2'd1) ? mid_b1_re[c_mid_addr] :
                                                  mid_b2_re[c_mid_addr];
    wire signed [17:0] c_in_im = (c_k1 == 2'd0) ? mid_b0_im[c_mid_addr] :
                                 (c_k1 == 2'd1) ? mid_b1_im[c_mid_addr] :
                                                  mid_b2_im[c_mid_addr];

    // SDF Stage 1 (BF2I, delay 8): 18b -> 19b
    wire               s1_valid;
    wire [1:0]         s1_bank, s1_k1;
    wire [3:0]         s1_t;
    wire signed [18:0] s1_re, s1_im;

    ifft16_sdf_bf2 #(
        .IN_WIDTH (18),
        .DELAY    (8),
        .SEL_BIT  (3),
        .IS_BF2II (0)
    ) u_sdf_s1 (
        .clk       (aclk),
        .rst_n     (aresetn),
        .in_valid  (c_active),
        .in_bank   (c_wr_bank),
        .in_k1     (c_k1),
        .in_t      (c_n2),
        .in_re     (c_in_re),
        .in_im     (c_in_im),
        .out_valid (s1_valid),
        .out_bank  (s1_bank),
        .out_k1    (s1_k1),
        .out_t     (s1_t),
        .out_re    (s1_re),
        .out_im    (s1_im)
    );

    // SDF Stage 2 (BF2II, delay 4): 19b -> 20b
    wire               s2_valid;
    wire [1:0]         s2_bank, s2_k1;
    wire [3:0]         s2_t;
    wire signed [19:0] s2_re, s2_im;

    ifft16_sdf_bf2 #(
        .IN_WIDTH (19),
        .DELAY    (4),
        .SEL_BIT  (2),
        .IS_BF2II (1)
    ) u_sdf_s2 (
        .clk       (aclk),
        .rst_n     (aresetn),
        .in_valid  (s1_valid),
        .in_bank   (s1_bank),
        .in_k1     (s1_k1),
        .in_t      (s1_t),
        .in_re     (s1_re),
        .in_im     (s1_im),
        .out_valid (s2_valid),
        .out_bank  (s2_bank),
        .out_k1    (s2_k1),
        .out_t     (s2_t),
        .out_re    (s2_re),
        .out_im    (s2_im)
    );

    // Inter-stage W16^{-p} Twiddle Multiplier (Q2.14, 3-stage pipeline, 4 DSP48E1)
    reg signed [15:0] tw_cos_q14;
    reg signed [15:0] tw_sin_q14;
    always @(*) begin
        case (s2_t)
            4'd5:    begin tw_cos_q14 =  16'sd11585; tw_sin_q14 =  16'sd11585; end // p=2
            4'd6:    begin tw_cos_q14 =  16'sd0;     tw_sin_q14 =  16'sd16384; end // p=4
            4'd7:    begin tw_cos_q14 = -16'sd11585; tw_sin_q14 =  16'sd11585; end // p=6
            4'd9:    begin tw_cos_q14 =  16'sd15137; tw_sin_q14 =  16'sd6270;  end // p=1
            4'd10:   begin tw_cos_q14 =  16'sd11585; tw_sin_q14 =  16'sd11585; end // p=2
            4'd11:   begin tw_cos_q14 =  16'sd6270;  tw_sin_q14 =  16'sd15137; end // p=3
            4'd13:   begin tw_cos_q14 =  16'sd6270;  tw_sin_q14 =  16'sd15137; end // p=3
            4'd14:   begin tw_cos_q14 = -16'sd11585; tw_sin_q14 =  16'sd11585; end // p=6
            4'd15:   begin tw_cos_q14 = -16'sd15137; tw_sin_q14 = -16'sd6270;  end // p=9
            default: begin tw_cos_q14 =  16'sd16384; tw_sin_q14 =  16'sd0;     end // p=0
        endcase
    end

    reg               tw_p1_valid;
    reg [1:0]         tw_p1_bank, tw_p1_k1;
    reg [3:0]         tw_p1_t;
    reg signed [19:0] tw_p1_re, tw_p1_im;
    reg signed [15:0] tw_p1_cos, tw_p1_sin;

    reg               tw_p2_valid;
    reg [1:0]         tw_p2_bank, tw_p2_k1;
    reg [3:0]         tw_p2_t;
    (* use_dsp = "yes" *) reg signed [35:0] tw_p2_ac, tw_p2_bd, tw_p2_ad, tw_p2_bc;

    reg               tw_p3_valid;
    reg [1:0]         tw_p3_bank, tw_p3_k1;
    reg [3:0]         tw_p3_t;
    reg signed [20:0] tw_p3_re, tw_p3_im;

    wire signed [36:0] tw_re_acc = {tw_p2_ac[35], tw_p2_ac} - {tw_p2_bd[35], tw_p2_bd} + 37'sd8192;
    wire signed [36:0] tw_im_acc = {tw_p2_ad[35], tw_p2_ad} + {tw_p2_bc[35], tw_p2_bc} + 37'sd8192;

    always @(posedge aclk or negedge aresetn) begin
        if (!aresetn) begin
            tw_p1_valid <= 1'b0; tw_p1_bank <= 2'd0; tw_p1_k1 <= 2'd0; tw_p1_t <= 4'd0;
            tw_p1_re <= 20'sd0; tw_p1_im <= 20'sd0; tw_p1_cos <= 16'sd0; tw_p1_sin <= 16'sd0;

            tw_p2_valid <= 1'b0; tw_p2_bank <= 2'd0; tw_p2_k1 <= 2'd0; tw_p2_t <= 4'd0;
            tw_p2_ac <= 36'sd0; tw_p2_bd <= 36'sd0; tw_p2_ad <= 36'sd0; tw_p2_bc <= 36'sd0;

            tw_p3_valid <= 1'b0; tw_p3_bank <= 2'd0; tw_p3_k1 <= 2'd0; tw_p3_t <= 4'd0;
            tw_p3_re <= 21'sd0; tw_p3_im <= 21'sd0;
        end else begin
            tw_p1_valid <= s2_valid;
            tw_p1_bank  <= s2_bank;
            tw_p1_k1    <= s2_k1;
            tw_p1_t     <= s2_t;
            tw_p1_re    <= s2_re;
            tw_p1_im    <= s2_im;
            tw_p1_cos   <= tw_cos_q14;
            tw_p1_sin   <= tw_sin_q14;

            tw_p2_valid <= tw_p1_valid;
            tw_p2_bank  <= tw_p1_bank;
            tw_p2_k1    <= tw_p1_k1;
            tw_p2_t     <= tw_p1_t;
            tw_p2_ac    <= tw_p1_re * tw_p1_cos;
            tw_p2_bd    <= tw_p1_im * tw_p1_sin;
            tw_p2_ad    <= tw_p1_re * tw_p1_sin;
            tw_p2_bc    <= tw_p1_im * tw_p1_cos;

            tw_p3_valid <= tw_p2_valid;
            tw_p3_bank  <= tw_p2_bank;
            tw_p3_k1    <= tw_p2_k1;
            tw_p3_t     <= tw_p2_t;
            tw_p3_re    <= $signed(tw_re_acc[34:14]);
            tw_p3_im    <= $signed(tw_im_acc[34:14]);
        end
    end

    // SDF Stage 3 (BF2I, delay 2): 21b -> 22b
    wire               s3_valid;
    wire [1:0]         s3_bank, s3_k1;
    wire [3:0]         s3_t;
    wire signed [21:0] s3_re, s3_im;

    ifft16_sdf_bf2 #(
        .IN_WIDTH (21),
        .DELAY    (2),
        .SEL_BIT  (1),
        .IS_BF2II (0)
    ) u_sdf_s3 (
        .clk       (aclk),
        .rst_n     (aresetn),
        .in_valid  (tw_p3_valid),
        .in_bank   (tw_p3_bank),
        .in_k1     (tw_p3_k1),
        .in_t      (tw_p3_t),
        .in_re     (tw_p3_re),
        .in_im     (tw_p3_im),
        .out_valid (s3_valid),
        .out_bank  (s3_bank),
        .out_k1    (s3_k1),
        .out_t     (s3_t),
        .out_re    (s3_re),
        .out_im    (s3_im)
    );

    // SDF Stage 4 (BF2II, delay 1): 22b -> 23b
    wire               s4_valid;
    wire [1:0]         s4_bank, s4_k1;
    wire [3:0]         s4_t;
    wire signed [22:0] s4_re, s4_im;

    ifft16_sdf_bf2 #(
        .IN_WIDTH (22),
        .DELAY    (1),
        .SEL_BIT  (0),
        .IS_BF2II (1)
    ) u_sdf_s4 (
        .clk       (aclk),
        .rst_n     (aresetn),
        .in_valid  (s3_valid),
        .in_bank   (s3_bank),
        .in_k1     (s3_k1),
        .in_t      (s3_t),
        .in_re     (s3_re),
        .in_im     (s3_im),
        .out_valid (s4_valid),
        .out_bank  (s4_bank),
        .out_k1    (s4_k1),
        .out_t     (s4_t),
        .out_re    (s4_re),
        .out_im    (s4_im)
    );

    // -------------------------------------------------------------------------
    // Stage D: CRT Output Map, div 32 + sat16, and 4-Bank Output Streamer
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg [31:0] out_buf [0:255];

    wire [3:0] s4_k2 = {s4_t[0], s4_t[1], s4_t[2], s4_t[3]};
    reg  [5:0] crt_33k2_mod48;
    always @(*) begin
        case (s4_k2)
            4'd0:  crt_33k2_mod48 = 6'd0;
            4'd1:  crt_33k2_mod48 = 6'd33;
            4'd2:  crt_33k2_mod48 = 6'd18;
            4'd3:  crt_33k2_mod48 = 6'd3;
            4'd4:  crt_33k2_mod48 = 6'd36;
            4'd5:  crt_33k2_mod48 = 6'd21;
            4'd6:  crt_33k2_mod48 = 6'd6;
            4'd7:  crt_33k2_mod48 = 6'd39;
            4'd8:  crt_33k2_mod48 = 6'd24;
            4'd9:  crt_33k2_mod48 = 6'd9;
            4'd10: crt_33k2_mod48 = 6'd42;
            4'd11: crt_33k2_mod48 = 6'd27;
            4'd12: crt_33k2_mod48 = 6'd12;
            4'd13: crt_33k2_mod48 = 6'd45;
            4'd14: crt_33k2_mod48 = 6'd30;
            4'd15: crt_33k2_mod48 = 6'd15;
        endcase
    end

    wire [6:0] crt_sum   = {1'b0, s4_k1, 4'b0000} + {1'b0, crt_33k2_mod48};
    wire [5:0] crt_k_val = (crt_sum >= 7'd48) ? (crt_sum - 7'd48) : crt_sum[5:0];

    wire signed [23:0] s4_re_round = {s4_re[22], s4_re} + 24'sd16;
    wire signed [23:0] s4_im_round = {s4_im[22], s4_im} + 24'sd16;
    wire signed [18:0] s4_re_div32 = $signed(s4_re_round[23:5]);
    wire signed [18:0] s4_im_div32 = $signed(s4_im_round[23:5]);

    function [15:0] sat16_19;
        input signed [18:0] val;
        begin
            if (val > 19'sd32767)
                sat16_19 = 16'sh7fff;
            else if (val < -19'sd32768)
                sat16_19 = 16'sh8000;
            else
                sat16_19 = val[15:0];
        end
    endfunction

    reg        sd_valid;
    reg [1:0]  sd_bank;
    reg [5:0]  sd_crt_k;
    reg        sd_last;
    reg [15:0] sd_re, sd_im;

    reg [1:0]  rd_out_bank;
    reg [5:0]  out_rd_cnt;

    wire pipe_out_en = (~m_axis_data_tvalid) || m_axis_data_tready;
    wire rd_out_fire = out_full[rd_out_bank] && pipe_out_en;
    wire rd_out_done = rd_out_fire && (out_rd_cnt == 6'd47);
    wire sd_wr_done  = sd_valid && sd_last;

    integer init_i;
    initial begin
        for (init_i = 0; init_i < 32; init_i = init_i + 1) begin
            in_b0_re[init_i] = 16'sd0; in_b0_im[init_i] = 16'sd0;
            in_b1_re[init_i] = 16'sd0; in_b1_im[init_i] = 16'sd0;
            in_b2_re[init_i] = 16'sd0; in_b2_im[init_i] = 16'sd0;
            mid_b0_re[init_i] = 18'sd0; mid_b0_im[init_i] = 18'sd0;
            mid_b1_re[init_i] = 18'sd0; mid_b1_im[init_i] = 18'sd0;
            mid_b2_re[init_i] = 18'sd0; mid_b2_im[init_i] = 18'sd0;
        end
        for (init_i = 0; init_i < 256; init_i = init_i + 1) begin
            out_buf[init_i] = 32'd0;
        end
    end

    wire [4:0] in_wr_addr  = {wr_in_bank, in_n2};
    wire [4:0] mid_wr_addr = {b_p2_bank, b_p2_n2};
    wire [7:0] out_wr_addr = {sd_bank, sd_crt_k};
    wire [7:0] out_rd_addr = {rd_out_bank, out_rd_cnt};

    // Distributed RAM synchronous write blocks (no async reset for clean LUTRAM)
    always @(posedge aclk) begin
        if (s_fire) begin
            if (in_n1 == 2'd0) begin
                in_b0_re[in_wr_addr] <= s_re;
                in_b0_im[in_wr_addr] <= s_im;
            end else if (in_n1 == 2'd1) begin
                in_b1_re[in_wr_addr] <= s_re;
                in_b1_im[in_wr_addr] <= s_im;
            end else begin
                in_b2_re[in_wr_addr] <= s_re;
                in_b2_im[in_wr_addr] <= s_im;
            end
        end

        if (b_p2_valid) begin
            mid_b0_re[mid_wr_addr] <= b_m0_re;
            mid_b0_im[mid_wr_addr] <= b_m0_im;
            mid_b1_re[mid_wr_addr] <= b_m1_re;
            mid_b1_im[mid_wr_addr] <= b_m1_im;
            mid_b2_re[mid_wr_addr] <= b_m2_re;
            mid_b2_im[mid_wr_addr] <= b_m2_im;
        end

        if (sd_valid) begin
            out_buf[out_wr_addr] <= {sd_re, sd_im};
        end
    end

    integer bk;
    always @(posedge aclk or negedge aresetn) begin
        if (!aresetn) begin
            in_full                <= 2'b00;
            wr_in_bank             <= 1'b0;
            in_cnt                 <= 6'd0;
            in_n1                  <= 2'd0;
            in_n2                  <= 4'd0;
            event_tlast_unexpected <= 1'b0;
            event_tlast_missing    <= 1'b0;

            mid_full               <= 2'b00;
            rd_in_bank             <= 1'b0;
            b_active               <= 1'b0;
            b_n2                   <= 4'd0;
            wr_mid_bank            <= 1'b0;
            b_p1_valid             <= 1'b0;
            b_p1_bank              <= 1'b0;
            b_p1_n2                <= 4'd0;
            b_p1_a0_re             <= 16'sd0;
            b_p1_a0_im             <= 16'sd0;
            b_p1_ts_re             <= 17'sd0;
            b_p1_ts_im             <= 17'sd0;
            b_p1_td_re             <= 17'sd0;
            b_p1_td_im             <= 17'sd0;
            b_p2_valid             <= 1'b0;
            b_p2_bank              <= 1'b0;
            b_p2_n2                <= 4'd0;
            b_p2_pq                <= 33'sd0;
            b_p2_pi                <= 33'sd0;
            b_p2_m0_re             <= 18'sd0;
            b_p2_m0_im             <= 18'sd0;
            b_p2_h_re              <= 18'sd0;
            b_p2_h_im              <= 18'sd0;

            out_rsv                <= 4'b0000;
            out_full               <= 4'b0000;
            rd_mid_bank            <= 1'b0;
            c_active               <= 1'b0;
            c_k1                   <= 2'd0;
            c_n2                   <= 4'd0;
            c_wr_bank              <= 2'd0;

            sd_valid               <= 1'b0;
            sd_bank                <= 2'd0;
            sd_crt_k               <= 6'd0;
            sd_last                <= 1'b0;
            sd_re                  <= 16'd0;
            sd_im                  <= 16'd0;

            rd_out_bank            <= 2'd0;
            out_rd_cnt             <= 6'd0;
            m_axis_data_tdata      <= 32'd0;
            m_axis_data_tvalid     <= 1'b0;
            m_axis_data_tlast      <= 1'b0;
        end else begin
            // -----------------------------------------------------------------
            // Stage A control
            // -----------------------------------------------------------------
            event_tlast_unexpected <= s_fire &&  s_axis_data_tlast && (in_cnt != 6'd47);
            event_tlast_missing    <= s_fire && !s_axis_data_tlast && (in_cnt == 6'd47);

            if (s_fire) begin
                if (in_cnt == 6'd47) begin
                    in_cnt     <= 6'd0;
                    in_n1      <= 2'd0;
                    in_n2      <= 4'd0;
                    wr_in_bank <= ~wr_in_bank;
                end else begin
                    in_cnt     <= in_cnt + 6'd1;
                    in_n1      <= (in_n1 == 2'd2) ? 2'd0 : (in_n1 + 2'd1);
                    in_n2      <= in_n2 + 4'd11;
                end
            end

            for (bk = 0; bk < 2; bk = bk + 1) begin
                if (wr_in_done && (wr_in_bank == bk[0]))
                    in_full[bk] <= 1'b1;
                else if (b_rd_done && (rd_in_bank == bk[0]))
                    in_full[bk] <= 1'b0;
            end

            // -----------------------------------------------------------------
            // Stage B: 3-point Winograd IFFT FSM & pipeline
            // -----------------------------------------------------------------
            if (b_start) begin
                b_active <= 1'b1;
                b_n2     <= 4'd0;
            end else if (b_active) begin
                if (b_n2 == 4'd15) begin
                    b_active   <= 1'b0;
                    b_n2       <= 4'd0;
                    rd_in_bank <= ~rd_in_bank;
                end else begin
                    b_n2       <= b_n2 + 4'd1;
                end
            end

            b_p1_valid <= b_active;
            b_p1_bank  <= wr_mid_bank;
            b_p1_n2    <= b_n2;
            b_p1_a0_re <= a0_re;
            b_p1_a0_im <= a0_im;
            b_p1_ts_re <= {a1_re[15], a1_re} + {a2_re[15], a2_re};
            b_p1_ts_im <= {a1_im[15], a1_im} + {a2_im[15], a2_im};
            b_p1_td_re <= {a1_re[15], a1_re} - {a2_re[15], a2_re};
            b_p1_td_im <= {a1_im[15], a1_im} - {a2_im[15], a2_im};

            b_p2_valid <= b_p1_valid;
            b_p2_bank  <= b_p1_bank;
            b_p2_n2    <= b_p1_n2;
            b_p2_pq    <= b_p1_td_im * S3_Q15;
            b_p2_pi    <= b_p1_td_re * S3_Q15;
            b_p2_m0_re <= {{2{b_p1_a0_re[15]}}, b_p1_a0_re} + {b_p1_ts_re[16], b_p1_ts_re};
            b_p2_m0_im <= {{2{b_p1_a0_im[15]}}, b_p1_a0_im} + {b_p1_ts_im[16], b_p1_ts_im};
            b_p2_h_re  <= {b_p1_a0_re[15], b_p1_a0_re, 1'b0} - {b_p1_ts_re[16], b_p1_ts_re} + 18'sd1;
            b_p2_h_im  <= {b_p1_a0_im[15], b_p1_a0_im, 1'b0} - {b_p1_ts_im[16], b_p1_ts_im} + 18'sd1;

            if (b_p2_valid && (b_p2_n2 == 4'd15))
                wr_mid_bank <= ~wr_mid_bank;

            for (bk = 0; bk < 2; bk = bk + 1) begin
                if (b_wr_done && (b_p2_bank == bk[0]))
                    mid_full[bk] <= 1'b1;
                else if (c_finishing && (rd_mid_bank == bk[0]))
                    mid_full[bk] <= 1'b0;
            end

            // -----------------------------------------------------------------
            // Stage C feeder FSM (back-to-back capable)
            // -----------------------------------------------------------------
            if (c_start_idle) begin
                c_active <= 1'b1;
                c_k1     <= 2'd0;
                c_n2     <= 4'd0;
            end else if (c_active) begin
                if (c_n2 == 4'd15) begin
                    c_n2 <= 4'd0;
                    if (c_k1 == 2'd2) begin
                        c_k1        <= 2'd0;
                        rd_mid_bank <= ~rd_mid_bank;
                        c_wr_bank   <= c_next_bank;
                        c_active    <= c_start_b2b;
                    end else begin
                        c_k1 <= c_k1 + 2'd1;
                    end
                end else begin
                    c_n2 <= c_n2 + 4'd1;
                end
            end

            // -----------------------------------------------------------------
            // Stage D: CRT map, div 32, 4-bank output buffer & AXI streamer
            // -----------------------------------------------------------------
            sd_valid <= s4_valid;
            sd_bank  <= s4_bank;
            sd_crt_k <= crt_k_val;
            sd_last  <= (s4_k1 == 2'd2) && (s4_t == 4'd15);
            sd_re    <= sat16_19(s4_re_div32);
            sd_im    <= sat16_19(s4_im_div32);

            for (bk = 0; bk < 4; bk = bk + 1) begin
                if (c_set_rsv && (c_rsv_bank == bk[1:0]))
                    out_rsv[bk] <= 1'b1;
                else if (rd_out_done && (rd_out_bank == bk[1:0]))
                    out_rsv[bk] <= 1'b0;

                if (sd_wr_done && (sd_bank == bk[1:0]))
                    out_full[bk] <= 1'b1;
                else if (rd_out_done && (rd_out_bank == bk[1:0]))
                    out_full[bk] <= 1'b0;
            end

            if (rd_out_fire) begin
                m_axis_data_tvalid <= 1'b1;
                m_axis_data_tdata  <= out_buf[out_rd_addr];
                m_axis_data_tlast  <= (out_rd_cnt == 6'd47);

                if (out_rd_cnt == 6'd47) begin
                    out_rd_cnt  <= 6'd0;
                    rd_out_bank <= rd_out_bank + 2'd1;
                end else begin
                    out_rd_cnt  <= out_rd_cnt + 6'd1;
                end
            end else if (pipe_out_en) begin
                m_axis_data_tvalid <= 1'b0;
                m_axis_data_tlast  <= 1'b0;
            end
        end
    end

endmodule
