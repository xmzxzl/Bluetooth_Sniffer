`timescale 1ns / 1ps
// =============================================================================
// Module: polyphase_channelizer_48ch_top
// Description:
//   Zynq-7020 Bluetooth 48-Channel 2x Oversampled Polyphase Channelizer Top.
//   Pipeline (125 MHz clock, 48 MSPS input -> 48 x 2 MSPS = 96 MSPS output):
//     input_pingpong_24 -> polyphase_fir_48ch -> ifft48_pfa (3x16 PFA, 0 BRAM)
// =============================================================================
module polyphase_channelizer_48ch_top #(
    parameter COEFF_DIR = "sim_data"
) (
    input  wire        clk,
    input  wire        rst_n,

    // AXI4-Stream slave input: 48 MSPS wideband IQ {I[15:0], Q[15:0]}
    input  wire [31:0] s_axis_tdata,
    input  wire        s_axis_tvalid,
    output wire        s_axis_tready,

    // AXI4-Stream master output: 48 channels x 2 MSPS = 96 MSPS {I[15:0], Q[15:0]}
    output wire [31:0] m_axis_tdata,
    output reg  [5:0]  m_axis_ch_idx,
    output wire        m_axis_tvalid,
    output wire        m_axis_tlast,
    input  wire        m_axis_tready,

    // Raw 48 MSPS IQ tap to drive parallel 24-ch LE 2M PFB (Stage 8 SNF8)
    output wire [31:0] m_raw_iq_tdata,
    output wire        m_raw_iq_tvalid,

    // Frame synchronization event monitors from IFFT stage
    output wire        fft_evt_tlast_unexpected,
    output wire        fft_evt_tlast_missing
);

    assign m_raw_iq_tdata  = s_axis_tdata;
    assign m_raw_iq_tvalid = s_axis_tvalid && s_axis_tready;

    wire [31:0] pp_data;
    wire [5:0]  pp_branch;
    wire        pp_pfb_flag;
    wire        pp_last;
    wire        pp_valid;
    wire        pp_ready;

    wire [31:0] fir_m_tdata;
    wire [5:0]  fir_m_branch;
    wire        fir_m_tvalid;
    wire        fir_m_tlast;
    wire        fir_m_tready;

    // -------------------------------------------------------------------------
    // 1. 24-sample input ping-pong collector & 2x oversampling controller
    // -------------------------------------------------------------------------
    input_pingpong_24 u_pingpong (
        .clk           (clk),
        .rst_n         (rst_n),
        .s_axis_tdata  (s_axis_tdata),
        .s_axis_tvalid (s_axis_tvalid),
        .s_axis_tready (s_axis_tready),
        .out_data      (pp_data),
        .out_branch    (pp_branch),
        .out_pfb_flag  (pp_pfb_flag),
        .out_last      (pp_last),
        .out_valid     (pp_valid),
        .out_ready     (pp_ready)
    );

    // -------------------------------------------------------------------------
    // 2. 48-phase x 8-tap 2x oversampled polyphase FIR filter (16 DSP48E1)
    // -------------------------------------------------------------------------
    polyphase_fir_48ch #(
        .COEFF_DIR (COEFF_DIR)
    ) u_poly_fir (
        .clk           (clk),
        .rst_n         (rst_n),
        .in_data       (pp_data),
        .in_branch     (pp_branch),
        .in_pfb_flag   (pp_pfb_flag),
        .in_last       (pp_last),
        .in_valid      (pp_valid),
        .in_ready      (pp_ready),
        .m_axis_tdata  (fir_m_tdata),
        .m_axis_branch (fir_m_branch),
        .m_axis_tvalid (fir_m_tvalid),
        .m_axis_tlast  (fir_m_tlast),
        .m_axis_tready (fir_m_tready)
    );

    // -------------------------------------------------------------------------
    // 3. 48-point 3x16 PFA Scaled IFFT (div 32, sat16, 6 DSP48E1, 0 BRAM)
    // -------------------------------------------------------------------------
    ifft48_pfa u_ifft48_pfa (
        .aclk                   (clk),
        .aresetn                (rst_n),
        .s_axis_data_tdata      (fir_m_tdata),
        .s_axis_data_tvalid     (fir_m_tvalid),
        .s_axis_data_tready     (fir_m_tready),
        .s_axis_data_tlast      (fir_m_tlast),
        .m_axis_data_tdata      (m_axis_tdata),
        .m_axis_data_tvalid     (m_axis_tvalid),
        .m_axis_data_tready     (m_axis_tready),
        .m_axis_data_tlast      (m_axis_tlast),
        .event_tlast_unexpected (fft_evt_tlast_unexpected),
        .event_tlast_missing    (fft_evt_tlast_missing)
    );

    // -------------------------------------------------------------------------
    // 4. Output channel index counter (natural order 0..47)
    // -------------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            m_axis_ch_idx <= 6'd0;
        end else if (m_axis_tvalid && m_axis_tready) begin
            if (m_axis_tlast)
                m_axis_ch_idx <= 6'd0;
            else
                m_axis_ch_idx <= m_axis_ch_idx + 6'd1;
        end
    end

endmodule
