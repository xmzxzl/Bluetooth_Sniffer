`timescale 1ns / 1ps
// =============================================================================
// Module: input_pingpong_12
// Description:
//   12-sample input ping-pong collector for 2x oversampled 24-channel PFB
//   (pfbch2, M=24, D=12). Collects 12 complex IQ samples {I[15:0], Q[15:0]}
//   into one bank, then streams out 24 natural-order branch cycles (b=0..23)
//   at full clock rate while toggling pfb_flag (0 <-> 1) on every frame.
// =============================================================================
module input_pingpong_12 (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Stream slave input: 48 MSPS complex IQ {I[15:0], Q[15:0]}
    input  wire [31:0] s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,

    // Downstream stream to polyphase_fir_24ch (24 cycles per 12 input samples)
    output wire [31:0] out_data,
    output wire [4:0]  out_branch,
    output wire        out_pfb_flag,
    output wire        out_last,
    output wire        out_valid,
    input  wire        out_ready
);

    (* ram_style = "distributed" *) reg [31:0] bank0 [0:11];
    (* ram_style = "distributed" *) reg [31:0] bank1 [0:11];

    reg [1:0] bank_full;
    reg       wr_bank;
    reg [3:0] wr_cnt;

    reg       rd_bank;
    reg [4:0] rd_cnt;
    reg       pfb_flag;

    wire s_fire = s_axis_tvalid && s_axis_tready;
    wire m_fire = out_valid && out_ready;

    assign s_axis_tready = ~bank_full[wr_bank];

    // Newest sample (index 11) feeds b=0 (or b=12), oldest (0) feeds b=11 (or b=23)
    wire [3:0] rd_sub_idx = (rd_cnt >= 5'd12) ? (rd_cnt - 5'd12) : rd_cnt[3:0];
    wire [3:0] rd_idx     = 4'd11 - rd_sub_idx;

    assign out_valid    = bank_full[rd_bank];
    assign out_data     = rd_bank ? bank1[rd_idx] : bank0[rd_idx];
    assign out_branch   = rd_cnt;
    assign out_pfb_flag = pfb_flag;
    assign out_last     = (rd_cnt == 5'd23);

    wire wr_done = s_fire && (wr_cnt == 4'd11);
    wire rd_done = m_fire && (rd_cnt == 5'd23);

    integer i;
    initial begin
        for (i = 0; i < 12; i = i + 1) begin
            bank0[i] = 32'd0;
            bank1[i] = 32'd0;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            bank_full <= 2'b00;
            wr_bank   <= 1'b0;
            wr_cnt    <= 4'd0;
            rd_bank   <= 1'b0;
            rd_cnt    <= 5'd0;
            pfb_flag  <= 1'b0;
        end else begin
            if (s_fire) begin
                if (wr_bank == 1'b0)
                    bank0[wr_cnt] <= s_axis_tdata;
                else
                    bank1[wr_cnt] <= s_axis_tdata;

                if (wr_cnt == 4'd11) begin
                    wr_cnt  <= 4'd0;
                    wr_bank <= ~wr_bank;
                end else begin
                    wr_cnt  <= wr_cnt + 4'd1;
                end
            end

            if (m_fire) begin
                if (rd_cnt == 5'd23) begin
                    rd_cnt   <= 5'd0;
                    rd_bank  <= ~rd_bank;
                    pfb_flag <= ~pfb_flag;
                end else begin
                    rd_cnt   <= rd_cnt + 5'd1;
                end
            end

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
