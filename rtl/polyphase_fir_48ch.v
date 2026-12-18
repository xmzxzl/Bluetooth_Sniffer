`timescale 1ns / 1ps
// =============================================================================
// Module: polyphase_fir_48ch
// Description:
//   2x oversampled TDM 48-phase x 8-tap polyphase FIR filter (pfbch2).
//   - Half-region delay-line shift update: branch b updates iff (b>=24) == pfb_flag
//   - Circular coefficient row shift: coeff_addr = (b + 24*pfb_flag) mod 48
//   - 16 DSP48E1 multipliers (8 taps x I/Q), LUTRAM delay lines (0 BRAM)
//   - 6-stage pipeline with round-half-up (>>> 15) and 16-bit signed saturation
//   - Outputs directly in natural order b=0..47 with m_axis_tlast
// =============================================================================
module polyphase_fir_48ch #(
    parameter COEFF_DIR = "sim_data"
) (
    input  wire        clk,
    input  wire        rst_n,

    // Input from input_pingpong_24
    input  wire [31:0] in_data,      // {I[15:0], Q[15:0]}
    input  wire [5:0]  in_branch,    // 0..47
    input  wire        in_pfb_flag,  // toggles 0 <-> 1 every frame
    input  wire        in_last,
    input  wire        in_valid,
    output wire        in_ready,

    // AXI4-Stream master output to 48-pt PFA IFFT
    output reg  [31:0] m_axis_tdata, // {I[15:0], Q[15:0]}
    output reg  [5:0]  m_axis_branch,
    output reg         m_axis_tvalid,
    output reg         m_axis_tlast,
    input  wire        m_axis_tready
);

    // -------------------------------------------------------------------------
    // Coefficient ROMs: 8 taps x 48 phases, signed 16-bit
    // -------------------------------------------------------------------------
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t0 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t1 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t2 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t3 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t4 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t5 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t6 [0:47];
    (* rom_style = "distributed" *) reg signed [15:0] coeff_rom_t7 [0:47];

    // -------------------------------------------------------------------------
    // Delay-line LUTRAMs: 8 taps x 64-depth (48 used) x 16-bit for I/Q (0 BRAM)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t0 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t1 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t2 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t3 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t4 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t5 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t6 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_i_t7 [0:63];

    (* ram_style = "distributed" *) reg signed [15:0] d_q_t0 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t1 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t2 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t3 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t4 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t5 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t6 [0:63];
    (* ram_style = "distributed" *) reg signed [15:0] d_q_t7 [0:63];

    integer idx;
    initial begin
        $readmemh({COEFF_DIR, "/ch48_coeff_t0.hex"}, coeff_rom_t0);
        $readmemh({COEFF_DIR, "/ch48_coeff_t1.hex"}, coeff_rom_t1);
        $readmemh({COEFF_DIR, "/ch48_coeff_t2.hex"}, coeff_rom_t2);
        $readmemh({COEFF_DIR, "/ch48_coeff_t3.hex"}, coeff_rom_t3);
        $readmemh({COEFF_DIR, "/ch48_coeff_t4.hex"}, coeff_rom_t4);
        $readmemh({COEFF_DIR, "/ch48_coeff_t5.hex"}, coeff_rom_t5);
        $readmemh({COEFF_DIR, "/ch48_coeff_t6.hex"}, coeff_rom_t6);
        $readmemh({COEFF_DIR, "/ch48_coeff_t7.hex"}, coeff_rom_t7);

        for (idx = 0; idx < 64; idx = idx + 1) begin
            d_i_t0[idx] = 16'sd0; d_i_t1[idx] = 16'sd0;
            d_i_t2[idx] = 16'sd0; d_i_t3[idx] = 16'sd0;
            d_i_t4[idx] = 16'sd0; d_i_t5[idx] = 16'sd0;
            d_i_t6[idx] = 16'sd0; d_i_t7[idx] = 16'sd0;

            d_q_t0[idx] = 16'sd0; d_q_t1[idx] = 16'sd0;
            d_q_t2[idx] = 16'sd0; d_q_t3[idx] = 16'sd0;
            d_q_t4[idx] = 16'sd0; d_q_t5[idx] = 16'sd0;
            d_q_t6[idx] = 16'sd0; d_q_t7[idx] = 16'sd0;
        end
    end

    // Global pipeline enable (supports backpressure without dropping samples)
    wire pipe_en = (~m_axis_tvalid) | m_axis_tready;
    assign in_ready = pipe_en;

    wire signed [15:0] in_i       = $signed(in_data[31:16]);
    wire signed [15:0] in_q       = $signed(in_data[15:0]);
    wire               is_upper   = (in_branch >= 6'd24);
    wire               update_en  = (is_upper == in_pfb_flag);
    wire [5:0]         coeff_addr = in_pfb_flag ? (is_upper ? (in_branch - 6'd24) : (in_branch + 6'd24))
                                                : in_branch;

    // Asynchronous distributed RAM reads for current branch
    wire signed [15:0] rd_i0 = d_i_t0[in_branch];
    wire signed [15:0] rd_i1 = d_i_t1[in_branch];
    wire signed [15:0] rd_i2 = d_i_t2[in_branch];
    wire signed [15:0] rd_i3 = d_i_t3[in_branch];
    wire signed [15:0] rd_i4 = d_i_t4[in_branch];
    wire signed [15:0] rd_i5 = d_i_t5[in_branch];
    wire signed [15:0] rd_i6 = d_i_t6[in_branch];
    wire signed [15:0] rd_i7 = d_i_t7[in_branch];

    wire signed [15:0] rd_q0 = d_q_t0[in_branch];
    wire signed [15:0] rd_q1 = d_q_t1[in_branch];
    wire signed [15:0] rd_q2 = d_q_t2[in_branch];
    wire signed [15:0] rd_q3 = d_q_t3[in_branch];
    wire signed [15:0] rd_q4 = d_q_t4[in_branch];
    wire signed [15:0] rd_q5 = d_q_t5[in_branch];
    wire signed [15:0] rd_q6 = d_q_t6[in_branch];
    wire signed [15:0] rd_q7 = d_q_t7[in_branch];

    // -------------------------------------------------------------------------
    // Stage 1: Delay-line read/update + coefficient fetch
    // -------------------------------------------------------------------------
    reg signed [15:0] s1_xi0, s1_xi1, s1_xi2, s1_xi3, s1_xi4, s1_xi5, s1_xi6, s1_xi7;
    reg signed [15:0] s1_xq0, s1_xq1, s1_xq2, s1_xq3, s1_xq4, s1_xq5, s1_xq6, s1_xq7;
    reg signed [15:0] s1_c0,  s1_c1,  s1_c2,  s1_c3,  s1_c4,  s1_c5,  s1_c6,  s1_c7;
    reg        [5:0]  s1_branch;
    reg               s1_valid, s1_last;

    always @(posedge clk) begin
        if (pipe_en && in_valid && update_en) begin
            d_i_t0[in_branch] <= in_i;
            d_i_t1[in_branch] <= rd_i0;
            d_i_t2[in_branch] <= rd_i1;
            d_i_t3[in_branch] <= rd_i2;
            d_i_t4[in_branch] <= rd_i3;
            d_i_t5[in_branch] <= rd_i4;
            d_i_t6[in_branch] <= rd_i5;
            d_i_t7[in_branch] <= rd_i6;

            d_q_t0[in_branch] <= in_q;
            d_q_t1[in_branch] <= rd_q0;
            d_q_t2[in_branch] <= rd_q1;
            d_q_t3[in_branch] <= rd_q2;
            d_q_t4[in_branch] <= rd_q3;
            d_q_t5[in_branch] <= rd_q4;
            d_q_t6[in_branch] <= rd_q5;
            d_q_t7[in_branch] <= rd_q6;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s1_valid  <= 1'b0;
            s1_last   <= 1'b0;
            s1_branch <= 6'd0;
            s1_xi0 <= 16'sd0; s1_xi1 <= 16'sd0; s1_xi2 <= 16'sd0; s1_xi3 <= 16'sd0;
            s1_xi4 <= 16'sd0; s1_xi5 <= 16'sd0; s1_xi6 <= 16'sd0; s1_xi7 <= 16'sd0;
            s1_xq0 <= 16'sd0; s1_xq1 <= 16'sd0; s1_xq2 <= 16'sd0; s1_xq3 <= 16'sd0;
            s1_xq4 <= 16'sd0; s1_xq5 <= 16'sd0; s1_xq6 <= 16'sd0; s1_xq7 <= 16'sd0;
            s1_c0  <= 16'sd0; s1_c1  <= 16'sd0; s1_c2  <= 16'sd0; s1_c3  <= 16'sd0;
            s1_c4  <= 16'sd0; s1_c5  <= 16'sd0; s1_c6  <= 16'sd0; s1_c7  <= 16'sd0;
        end else if (pipe_en) begin
            s1_valid  <= in_valid;
            s1_last   <= in_last;
            s1_branch <= in_branch;

            if (in_valid) begin
                if (update_en) begin
                    s1_xi0 <= in_i;  s1_xi1 <= rd_i0; s1_xi2 <= rd_i1; s1_xi3 <= rd_i2;
                    s1_xi4 <= rd_i3; s1_xi5 <= rd_i4; s1_xi6 <= rd_i5; s1_xi7 <= rd_i6;

                    s1_xq0 <= in_q;  s1_xq1 <= rd_q0; s1_xq2 <= rd_q1; s1_xq3 <= rd_q2;
                    s1_xq4 <= rd_q3; s1_xq5 <= rd_q4; s1_xq6 <= rd_q5; s1_xq7 <= rd_q6;
                end else begin
                    s1_xi0 <= rd_i0; s1_xi1 <= rd_i1; s1_xi2 <= rd_i2; s1_xi3 <= rd_i3;
                    s1_xi4 <= rd_i4; s1_xi5 <= rd_i5; s1_xi6 <= rd_i6; s1_xi7 <= rd_i7;

                    s1_xq0 <= rd_q0; s1_xq1 <= rd_q1; s1_xq2 <= rd_q2; s1_xq3 <= rd_q3;
                    s1_xq4 <= rd_q4; s1_xq5 <= rd_q5; s1_xq6 <= rd_q6; s1_xq7 <= rd_q7;
                end

                s1_c0 <= coeff_rom_t0[coeff_addr];
                s1_c1 <= coeff_rom_t1[coeff_addr];
                s1_c2 <= coeff_rom_t2[coeff_addr];
                s1_c3 <= coeff_rom_t3[coeff_addr];
                s1_c4 <= coeff_rom_t4[coeff_addr];
                s1_c5 <= coeff_rom_t5[coeff_addr];
                s1_c6 <= coeff_rom_t6[coeff_addr];
                s1_c7 <= coeff_rom_t7[coeff_addr];
            end
        end
    end

    // -------------------------------------------------------------------------
    // Stage 2: 16 signed 16x16 multiplications (maps to 16 DSP48E1)
    // -------------------------------------------------------------------------
    (* use_dsp = "yes" *) reg signed [31:0] s2_pi0, s2_pi1, s2_pi2, s2_pi3, s2_pi4, s2_pi5, s2_pi6, s2_pi7;
    (* use_dsp = "yes" *) reg signed [31:0] s2_pq0, s2_pq1, s2_pq2, s2_pq3, s2_pq4, s2_pq5, s2_pq6, s2_pq7;
    reg [5:0] s2_branch;
    reg       s2_valid, s2_last;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s2_valid  <= 1'b0;
            s2_last   <= 1'b0;
            s2_branch <= 6'd0;
            s2_pi0 <= 32'sd0; s2_pi1 <= 32'sd0; s2_pi2 <= 32'sd0; s2_pi3 <= 32'sd0;
            s2_pi4 <= 32'sd0; s2_pi5 <= 32'sd0; s2_pi6 <= 32'sd0; s2_pi7 <= 32'sd0;
            s2_pq0 <= 32'sd0; s2_pq1 <= 32'sd0; s2_pq2 <= 32'sd0; s2_pq3 <= 32'sd0;
            s2_pq4 <= 32'sd0; s2_pq5 <= 32'sd0; s2_pq6 <= 32'sd0; s2_pq7 <= 32'sd0;
        end else if (pipe_en) begin
            s2_valid  <= s1_valid;
            s2_last   <= s1_last;
            s2_branch <= s1_branch;

            s2_pi0 <= s1_xi0 * s1_c0;
            s2_pi1 <= s1_xi1 * s1_c1;
            s2_pi2 <= s1_xi2 * s1_c2;
            s2_pi3 <= s1_xi3 * s1_c3;
            s2_pi4 <= s1_xi4 * s1_c4;
            s2_pi5 <= s1_xi5 * s1_c5;
            s2_pi6 <= s1_xi6 * s1_c6;
            s2_pi7 <= s1_xi7 * s1_c7;

            s2_pq0 <= s1_xq0 * s1_c0;
            s2_pq1 <= s1_xq1 * s1_c1;
            s2_pq2 <= s1_xq2 * s1_c2;
            s2_pq3 <= s1_xq3 * s1_c3;
            s2_pq4 <= s1_xq4 * s1_c4;
            s2_pq5 <= s1_xq5 * s1_c5;
            s2_pq6 <= s1_xq6 * s1_c6;
            s2_pq7 <= s1_xq7 * s1_c7;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 3: Adder tree level 1 (8 -> 4)
    // -------------------------------------------------------------------------
    reg signed [32:0] s3_si0, s3_si1, s3_si2, s3_si3;
    reg signed [32:0] s3_sq0, s3_sq1, s3_sq2, s3_sq3;
    reg [5:0] s3_branch;
    reg       s3_valid, s3_last;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s3_valid  <= 1'b0;
            s3_last   <= 1'b0;
            s3_branch <= 6'd0;
            s3_si0 <= 33'sd0; s3_si1 <= 33'sd0; s3_si2 <= 33'sd0; s3_si3 <= 33'sd0;
            s3_sq0 <= 33'sd0; s3_sq1 <= 33'sd0; s3_sq2 <= 33'sd0; s3_sq3 <= 33'sd0;
        end else if (pipe_en) begin
            s3_valid  <= s2_valid;
            s3_last   <= s2_last;
            s3_branch <= s2_branch;

            s3_si0 <= s2_pi0 + s2_pi1;
            s3_si1 <= s2_pi2 + s2_pi3;
            s3_si2 <= s2_pi4 + s2_pi5;
            s3_si3 <= s2_pi6 + s2_pi7;

            s3_sq0 <= s2_pq0 + s2_pq1;
            s3_sq1 <= s2_pq2 + s2_pq3;
            s3_sq2 <= s2_pq4 + s2_pq5;
            s3_sq3 <= s2_pq6 + s2_pq7;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 4: Adder tree level 2 (4 -> 2)
    // -------------------------------------------------------------------------
    reg signed [33:0] s4_si0, s4_si1;
    reg signed [33:0] s4_sq0, s4_sq1;
    reg [5:0] s4_branch;
    reg       s4_valid, s4_last;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s4_valid  <= 1'b0;
            s4_last   <= 1'b0;
            s4_branch <= 6'd0;
            s4_si0 <= 34'sd0; s4_si1 <= 34'sd0;
            s4_sq0 <= 34'sd0; s4_sq1 <= 34'sd0;
        end else if (pipe_en) begin
            s4_valid  <= s3_valid;
            s4_last   <= s3_last;
            s4_branch <= s3_branch;

            s4_si0 <= s3_si0 + s3_si1;
            s4_si1 <= s3_si2 + s3_si3;

            s4_sq0 <= s3_sq0 + s3_sq1;
            s4_sq1 <= s3_sq2 + s3_sq3;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 5: Final sum + half-LSB rounding bias (+2^14 = +16384)
    // -------------------------------------------------------------------------
    reg signed [35:0] s5_acc_i;
    reg signed [35:0] s5_acc_q;
    reg [5:0] s5_branch;
    reg       s5_valid, s5_last;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            s5_valid  <= 1'b0;
            s5_last   <= 1'b0;
            s5_branch <= 6'd0;
            s5_acc_i  <= 36'sd0;
            s5_acc_q  <= 36'sd0;
        end else if (pipe_en) begin
            s5_valid  <= s4_valid;
            s5_last   <= s4_last;
            s5_branch <= s4_branch;

            s5_acc_i  <= s4_si0 + s4_si1 + 36'sd16384;
            s5_acc_q  <= s4_sq0 + s4_sq1 + 36'sd16384;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 6: Arithmetic right shift by 15 + signed 16-bit saturation
    // -------------------------------------------------------------------------
    wire signed [20:0] shift_i = s5_acc_i[35:15];
    wire signed [20:0] shift_q = s5_acc_q[35:15];

    function [15:0] sat16;
        input signed [20:0] val;
        begin
            if (val > 21'sd32767)
                sat16 = 16'sh7fff;
            else if (val < -21'sd32768)
                sat16 = 16'sh8000;
            else
                sat16 = val[15:0];
        end
    endfunction

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            m_axis_tvalid <= 1'b0;
            m_axis_tlast  <= 1'b0;
            m_axis_branch <= 6'd0;
            m_axis_tdata  <= 32'd0;
        end else if (pipe_en) begin
            m_axis_tvalid <= s5_valid;
            m_axis_tlast  <= s5_last;
            m_axis_branch <= s5_branch;
            m_axis_tdata  <= {sat16(shift_i), sat16(shift_q)};
        end
    end

endmodule
