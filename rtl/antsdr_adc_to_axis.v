`timescale 1ns / 1ps
// =============================================================================
// Module: antsdr_adc_to_axis
// Description:
//   [ANTSDR-E310] Adapts AD9361 RX1 12-bit signed ADC samples (sign-extended
//   in 16-bit dout_data_0 / dout_data_1 from util_ad9361_adc_fifo) into a
//   full-scale 16-bit complex AXI4-Stream {I[15:0], Q[15:0]} by left-shifting
//   by 4 bits ({din[11:0], 4'b0000}).
// =============================================================================
module antsdr_adc_to_axis (
    input  wire        aclk,
    input  wire        din_valid,
    input  wire [15:0] din_i,
    input  wire [15:0] din_q,

    output reg  [31:0] m_axis_tdata,
    output reg         m_axis_tvalid,
    input  wire        m_axis_tready
);

    // 12-bit signed -> full-scale 16-bit signed (left shift 4 bits)
    wire [15:0] i_scaled = {din_i[11:0], 4'b0000};
    wire [15:0] q_scaled = {din_q[11:0], 4'b0000};

    always @(posedge aclk) begin
        if (m_axis_tready || !m_axis_tvalid) begin
            m_axis_tvalid <= din_valid;
            if (din_valid) begin
                m_axis_tdata <= {i_scaled, q_scaled};
            end
        end
    end

endmodule
