`timescale 1ns / 1ps
// =============================================================================
// Module: input_pingpong_24
// Description:
//   24-sample input ping-pong collector for 2x oversampled 48-channel PFB
//   (pfbch2, M=48, D=24). Collects 24 complex IQ samples {I[15:0], Q[15:0]}
//   into one bank, then streams out 48 natural-order branch cycles (b=0..47)
//   at full clock rate while toggling pfb_flag (0 <-> 1) on every frame.
//   For branch b, outputs bank[rd_bank][23 - (b mod 24)] so that the
//   half-region updated in polyphase_fir_48ch receives samples newest-first.
// =============================================================================
module input_pingpong_24 (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Stream slave input: 48 MSPS complex IQ {I[15:0], Q[15:0]}
    input  wire [31:0] s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,

    // Downstream stream to polyphase_fir_48ch (48 cycles per 24 input samples)
    output wire [31:0] out_data,
    output wire [5:0]  out_branch,
    output wire        out_pfb_flag,
    output wire        out_last,
    output wire        out_valid,
    input  wire        out_ready
);

    // Ping-pong storage: 2 banks x 24 entries x 32-bit (distributed RAM / FFs)
    (* ram_style = "distributed" *) reg [31:0] bank0 [0:23];
    (* ram_style = "distributed" *) reg [31:0] bank1 [0:23];

    reg [1:0] bank_full;
    reg       wr_bank;
    reg [4:0] wr_cnt;

    reg       rd_bank;
    reg [5:0] rd_cnt;
    reg       pfb_flag;

    wire s_fire = s_axis_tvalid && s_axis_tready;
    wire m_fire = out_valid && out_ready;

    assign s_axis_tready = ~bank_full[wr_bank];

    // Read address: newest sample (index 23) feeds b=0 (or b=24), oldest (0) feeds b=23 (or b=47)
    wire [4:0] rd_sub_idx = (rd_cnt >= 6'd24) ? (rd_cnt[4:0] - 5'd24) : rd_cnt[4:0];
    wire [4:0] rd_idx     = 5'd23 - rd_sub_idx;

    assign out_valid    = bank_full[rd_bank];
    assign out_data     = rd_bank ? bank1[rd_idx] : bank0[rd_idx];
    assign out_branch   = rd_cnt;
    assign out_pfb_flag = pfb_flag;
    assign out_last     = (rd_cnt == 6'd47);

    wire wr_done = s_fire && (wr_cnt == 5'd23);
    wire rd_done = m_fire && (rd_cnt == 6'd47);

    integer i;
    initial begin
        for (i = 0; i < 24; i = i + 1) begin
            bank0[i] = 32'd0;
            bank1[i] = 32'd0;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            bank_full <= 2'b00;
            wr_bank   <= 1'b0;
            wr_cnt    <= 5'd0;
            rd_bank   <= 1'b0;
            rd_cnt    <= 6'd0;
            pfb_flag  <= 1'b0;
        end else begin
            // Write side: collect 24 samples
            if (s_fire) begin
                if (wr_bank == 1'b0)
                    bank0[wr_cnt] <= s_axis_tdata;
                else
                    bank1[wr_cnt] <= s_axis_tdata;

                if (wr_cnt == 5'd23) begin
                    wr_cnt  <= 5'd0;
                    wr_bank <= ~wr_bank;
                end else begin
                    wr_cnt  <= wr_cnt + 5'd1;
                end
            end

            // Read side: drive 48 branches in natural order 0..47
            if (m_fire) begin
                if (rd_cnt == 6'd47) begin
                    rd_cnt   <= 6'd0;
                    rd_bank  <= ~rd_bank;
                    pfb_flag <= ~pfb_flag;
                end else begin
                    rd_cnt   <= rd_cnt + 6'd1;
                end
            end

            // Bank full status flags (wr_bank and rd_bank never match when both finish)
            if (wr_done && (wr_bank == 1'b0))
                bank_full[0] <= 1'b1;
            else if (rd_done && (rd_bank == 1'b0))
                bank_full[0] <= 1'b0;

            if (wr_done && (wr_bank == 1'b1))
                bank_full[1] <= 1'b1;
            else if (rd_done && (rd_bank == 1'b1))
                bank_full[1] <= 1'b0;
        end
    end

endmodule
