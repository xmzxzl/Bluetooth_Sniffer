`timescale 1ns / 1ps
// =============================================================================
// Testbench: tb_polyphase_channelizer_48ch
// Description:
//   Automated behavioral verification testbench for the 48-channel 2x
//   oversampled Bluetooth polyphase channelizer (48 MSPS @ 125 MHz):
//   - Phase 1: Drives 6144 wideband IQ samples at exact 48.000 MSPS cadence
//              (fractional 48/125 rate) and logs FIR + PFA IFFT outputs.
//   - Phase 2: Drives 16 extra frames (384 samples) at full 62.5 MSPS rate
//              (125 MSPS back-to-back output) with intermittent m_axis_tready=0
//              backpressure stalls to verify zero hung pipeline or TLAST errors.
// =============================================================================
module tb_polyphase_channelizer_48ch;
    localparam SIM_DATA_DIR  = "E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data";
    localparam NUM_FRAMES    = 256;
    localparam NUM_SAMPLES   = NUM_FRAMES * 24;  // 6144 samples
    localparam STRESS_FRAMES = 16;

    // 125 MHz system clock (period = 8.000 ns)
    reg clk;
    reg rst_n;

    initial clk = 1'b0;
    always #4 clk = ~clk;

    // DUT interface
    reg  [31:0] s_axis_tdata;
    reg         s_axis_tvalid;
    wire        s_axis_tready;

    wire [31:0] m_axis_tdata;
    wire [5:0]  m_axis_ch_idx;
    wire        m_axis_tvalid;
    wire        m_axis_tlast;
    reg         m_axis_tready;

    wire        fft_evt_tlast_unexpected;
    wire        fft_evt_tlast_missing;

    wire signed [15:0] out_i_view = $signed(m_axis_tdata[31:16]);
    wire signed [15:0] out_q_view = $signed(m_axis_tdata[15:0]);

    reg [31:0] input_mem [0:NUM_SAMPLES-1];

    polyphase_channelizer_48ch_top #(
        .COEFF_DIR (SIM_DATA_DIR)
    ) u_dut (
        .clk                      (clk),
        .rst_n                    (rst_n),
        .s_axis_tdata             (s_axis_tdata),
        .s_axis_tvalid            (s_axis_tvalid),
        .s_axis_tready            (s_axis_tready),
        .m_axis_tdata             (m_axis_tdata),
        .m_axis_ch_idx            (m_axis_ch_idx),
        .m_axis_tvalid            (m_axis_tvalid),
        .m_axis_tlast             (m_axis_tlast),
        .m_axis_tready            (m_axis_tready),
        .fft_evt_tlast_unexpected (fft_evt_tlast_unexpected),
        .fft_evt_tlast_missing    (fft_evt_tlast_missing)
    );

    integer fd_poly;
    integer fd_out;
    integer poly_frame_cnt;
    integer out_frame_cnt;
    integer out_sample_cnt;
    integer err_tlast_cnt;

    wire signed [15:0] fir_i_mon = $signed(u_dut.fir_m_tdata[31:16]);
    wire signed [15:0] fir_q_mon = $signed(u_dut.fir_m_tdata[15:0]);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            poly_frame_cnt <= 0;
        end else if (u_dut.fir_m_tvalid && u_dut.fir_m_tready) begin
            if (poly_frame_cnt < NUM_FRAMES) begin
                $fwrite(fd_poly, "%0d %0d %0d %0d\n",
                        poly_frame_cnt, u_dut.fir_m_branch, fir_i_mon, fir_q_mon);
                if (u_dut.fir_m_tlast)
                    poly_frame_cnt <= poly_frame_cnt + 1;
            end
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            out_frame_cnt  <= 0;
            out_sample_cnt <= 0;
            err_tlast_cnt  <= 0;
        end else begin
            if (fft_evt_tlast_unexpected || fft_evt_tlast_missing)
                err_tlast_cnt <= err_tlast_cnt + 1;

            if (m_axis_tvalid && m_axis_tready) begin
                if (out_frame_cnt < NUM_FRAMES) begin
                    $fwrite(fd_out, "%0d %0d %0d %0d\n",
                            out_frame_cnt, m_axis_ch_idx, out_i_view, out_q_view);
                end
                out_sample_cnt <= out_sample_cnt + 1;
                if (m_axis_tlast) begin
                    if (m_axis_ch_idx != 6'd47)
                        err_tlast_cnt <= err_tlast_cnt + 1;
                    out_frame_cnt <= out_frame_cnt + 1;
                end else if (m_axis_ch_idx == 6'd47) begin
                    err_tlast_cnt <= err_tlast_cnt + 1;
                end
            end
        end
    end

    integer sample_idx;
    integer rate_acc;
    integer stress_cyc;

    initial begin
        rst_n         = 1'b0;
        s_axis_tdata  = 32'd0;
        s_axis_tvalid = 1'b0;
        m_axis_tready = 1'b1;

        $readmemh({SIM_DATA_DIR, "/ch48_input_iq.hex"}, input_mem);

        fd_poly = $fopen({SIM_DATA_DIR, "/ch48_fpga_poly_out.txt"}, "w");
        fd_out  = $fopen({SIM_DATA_DIR, "/ch48_fpga_out.txt"}, "w");
        if (fd_poly == 0 || fd_out == 0) begin
            $display("[TB][ERROR] Failed to open output files in %s!", SIM_DATA_DIR);
            $finish;
        end

        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (5) @(posedge clk);

        // ---------------------------------------------------------------------
        // Phase 1: 48.000 MSPS @ 125 MHz fractional cadence (48/125)
        // ---------------------------------------------------------------------
        $display("[TB] Phase 1: Driving %0d samples at 48 MSPS (125 MHz clk)...", NUM_SAMPLES);
        sample_idx = 0;
        rate_acc   = 0;
        while (sample_idx < NUM_SAMPLES) begin
            @(posedge clk);
            rate_acc = rate_acc + 48;
            if (rate_acc >= 125) begin
                rate_acc      = rate_acc - 125;
                s_axis_tvalid <= 1'b1;
                s_axis_tdata  <= input_mem[sample_idx];
                @(posedge clk);
                while (!s_axis_tready) begin
                    @(posedge clk);
                end
                s_axis_tvalid <= 1'b0;
                sample_idx    = sample_idx + 1;
            end else begin
                s_axis_tvalid <= 1'b0;
            end
        end

        wait (out_frame_cnt == NUM_FRAMES);
        repeat (10) @(posedge clk);
        $fclose(fd_poly);
        $fclose(fd_out);
        $display("[TB] Phase 1 complete: %0d golden frames (%0d samples) logged.",
                 out_frame_cnt, out_sample_cnt);

        // ---------------------------------------------------------------------
        // Phase 2: Continuous s_axis_tvalid (100% max-rate) + tready stalls
        // ---------------------------------------------------------------------
        $display("[TB] Phase 2: Stress test %0d frames @ max rate + tready stalls...", STRESS_FRAMES);
        sample_idx = 0;
        stress_cyc = 0;
        @(posedge clk);
        s_axis_tvalid <= 1'b1;
        s_axis_tdata  <= input_mem[0];
        while (sample_idx < (STRESS_FRAMES * 24)) begin
            @(posedge clk);
            stress_cyc = stress_cyc + 1;
            m_axis_tready <= ((stress_cyc % 70) < 50) ? 1'b1 : 1'b0;
            if (s_axis_tvalid && s_axis_tready) begin
                sample_idx = sample_idx + 1;
                if (sample_idx < (STRESS_FRAMES * 24)) begin
                    s_axis_tdata  <= input_mem[sample_idx % NUM_SAMPLES];
                    s_axis_tvalid <= 1'b1;
                end else begin
                    s_axis_tvalid <= 1'b0;
                end
            end
        end
        s_axis_tvalid <= 1'b0;

        m_axis_tready <= 1'b1;
        wait (out_frame_cnt == (NUM_FRAMES + STRESS_FRAMES));
        repeat (10) @(posedge clk);

        $display("[TB] Complete! Total frames=%0d, samples=%0d, err_tlast_cnt=%0d",
                 out_frame_cnt, out_sample_cnt, err_tlast_cnt);
        if (err_tlast_cnt != 0) begin
            $display("[TB][FAIL] Detected %0d TLAST/channel sync errors!", err_tlast_cnt);
            $fatal(1, "TLAST sync error");
        end
        $display("[TB] PASS: Run `python sim_polyphase_ch48.py --compare` for 0-LSB check.");
        $finish;
    end

endmodule
