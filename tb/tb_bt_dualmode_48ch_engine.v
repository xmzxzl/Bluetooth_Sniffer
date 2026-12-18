`timescale 1ns / 1ps
// =============================================================================
// Testbench: tb_bt_dualmode_48ch_engine
// Description:
//   End-to-end 125 MHz Vivado xsim verification for Stage 6 48-channel Dual-Mode
//   engine (`bt_sniffer_48ch_engine`, ver="SNF6", LO=2422 MHz):
//     - Verifies AXI4-Lite registers: 0x40 VERSION=="SNF6", 0x80 CH_ENABLE_HI
//     - Pass 1 (BR Bitstream + All-MAC Promiscuous, 42 MHz simultaneous span):
//         ch=28 (2402 MHz BLE Ch37), ch=29 (2403 MHz GIAC FHS),
//         ch=0 (2422 MHz 0xDEADB1 DM1), ch=21 (2443 MHz 0xCAFE48 DM1)
//     - Pass 2 (EDR 8-bit Phase + Both pkt_ram_lo & pkt_ram_hi BRAM banks):
//         ch=28 (BLE Ch37), ch=21 (3-DH5 1000B in pkt_ram_lo),
//         ch=44 (3-DH3 500B in pkt_ram_hi), ch=45 (2-EV3 60B in pkt_ram_hi)
// =============================================================================
module tb_bt_dualmode_48ch_engine;

    localparam integer NUM_FRAMES  = 6200;
    localparam integer NUM_SAMPLES = NUM_FRAMES * 48;

    reg         clk = 1'b0;
    reg         rst_n = 1'b0;
    always #4 clk = ~clk; // 125 MHz (8 ns period)

    reg  [31:0] s_axis_tdata  = 32'd0;
    reg  [5:0]  s_axis_ch_idx = 6'd0;
    reg         s_axis_tvalid = 1'b0;
    reg         s_axis_tlast  = 1'b0;
    wire        s_axis_tready;

    // AXI4-Lite
    reg  [8:0]  s_axi_awaddr  = 9'd0;
    reg         s_axi_awvalid = 1'b0;
    wire        s_axi_awready;
    reg  [31:0] s_axi_wdata   = 32'd0;
    reg  [3:0]  s_axi_wstrb   = 4'hF;
    reg         s_axi_wvalid  = 1'b0;
    wire        s_axi_wready;
    wire [1:0]  s_axi_bresp;
    wire        s_axi_bvalid;
    reg         s_axi_bready  = 1'b1;
    reg  [8:0]  s_axi_araddr  = 9'd0;
    reg         s_axi_arvalid = 1'b0;
    wire        s_axi_arready;
    wire [31:0] s_axi_rdata;
    wire [1:0]  s_axi_rresp;
    wire        s_axi_rvalid;
    reg         s_axi_rready  = 1'b1;

    wire        dma_fifo_wr_en;
    wire [63:0] dma_fifo_wr_din;
    wire        dma_fifo_wr_sync;
    wire        dbg_pkt_pulse;
    wire [5:0]  dbg_pkt_ch;
    wire [8:0]  dbg_pkt_len;
    wire [31:0] dbg_pkt_cnt;
    wire signed [15:0] dbg_ch28_dphi;
    wire [16:0] dbg_ch28_env;

    bt_sniffer_48ch_engine dut (
        .clk              (clk),
        .rst_n            (rst_n),
        .s_axis_tdata     (s_axis_tdata),
        .s_axis_ch_idx    (s_axis_ch_idx),
        .s_axis_tvalid    (s_axis_tvalid),
        .s_axis_tlast     (s_axis_tlast),
        .s_axis_tready    (s_axis_tready),
        .s_axis_2m_tdata  (32'd0),
        .s_axis_2m_ch_idx (5'd0),
        .s_axis_2m_tvalid (1'b0),
        .s_axis_2m_tlast  (1'b0),
        .s_axis_2m_tready (),
        .s_axi_awaddr     (s_axi_awaddr),
        .s_axi_awvalid    (s_axi_awvalid),
        .s_axi_awready    (s_axi_awready),
        .s_axi_wdata      (s_axi_wdata),
        .s_axi_wstrb      (s_axi_wstrb),
        .s_axi_wvalid     (s_axi_wvalid),
        .s_axi_wready     (s_axi_wready),
        .s_axi_bresp      (s_axi_bresp),
        .s_axi_bvalid     (s_axi_bvalid),
        .s_axi_bready     (s_axi_bready),
        .s_axi_araddr     (s_axi_araddr),
        .s_axi_arvalid    (s_axi_arvalid),
        .s_axi_arready    (s_axi_arready),
        .s_axi_rdata      (s_axi_rdata),
        .s_axi_rresp      (s_axi_rresp),
        .s_axi_rvalid     (s_axi_rvalid),
        .s_axi_rready     (s_axi_rready),
        .dma_fifo_wr_en   (dma_fifo_wr_en),
        .dma_fifo_wr_din  (dma_fifo_wr_din),
        .dma_fifo_wr_sync (dma_fifo_wr_sync),
        .pl_hop_pin_en    (),
        .pl_hop_ctl_o     (),
        .dbg_pkt_pulse    (dbg_pkt_pulse),
        .dbg_pkt_ch       (dbg_pkt_ch),
        .dbg_pkt_len      (dbg_pkt_len),
        .dbg_pkt_cnt      (dbg_pkt_cnt),
        .dbg_ch28_dphi    (dbg_ch28_dphi),
        .dbg_ch28_env     (dbg_ch28_env)
    );

    reg [31:0] stim_mem [0:NUM_SAMPLES-1];
    integer fd_out;
    integer dma_words;
    reg [31:0] rd_val;

    task axi_write;
        input [8:0]  addr;
        input [31:0] data;
        reg aw_done;
        reg w_done;
        begin
            aw_done = 1'b0;
            w_done  = 1'b0;
            @(posedge clk);
            s_axi_awaddr  <= addr;
            s_axi_awvalid <= 1'b1;
            s_axi_wdata   <= data;
            s_axi_wvalid  <= 1'b1;
            while (!aw_done || !w_done) begin
                @(posedge clk);
                if (s_axi_awvalid && s_axi_awready) begin
                    s_axi_awvalid <= 1'b0;
                    aw_done = 1'b1;
                end
                if (s_axi_wvalid && s_axi_wready) begin
                    s_axi_wvalid <= 1'b0;
                    w_done = 1'b1;
                end
            end
            while (!s_axi_bvalid) @(posedge clk);
            @(posedge clk);
        end
    endtask

    task axi_read;
        input  [8:0]  addr;
        output [31:0] data_out;
        begin
            @(posedge clk);
            s_axi_araddr  <= addr;
            s_axi_arvalid <= 1'b1;
            while (!(s_axi_arvalid && s_axi_arready)) @(posedge clk);
            s_axi_arvalid <= 1'b0;
            while (!s_axi_rvalid) @(posedge clk);
            data_out = s_axi_rdata;
            @(posedge clk);
        end
    endtask

    always @(posedge clk) begin
        if (dma_fifo_wr_en && fd_out != 0) begin
            $fwrite(fd_out, "%016x\n", dma_fifo_wr_din);
            dma_words = dma_words + 1;
        end
    end

    task run_pass;
        input [31:0] ctrl_val;
        input [3:0]  br_slot_mask;
        integer fr, ch, idx;
        begin
            axi_read(9'h040, rd_val);
            if (rd_val !== 32'h534E4636 && rd_val !== 32'h534E4637 && rd_val !== 32'h534E4641) begin
                $display("[TB-Stage6][ERROR] Unexpected VERSION=0x%08x (expected 534E4636/37/41)", rd_val);
                $finish;
            end
            axi_read(9'h080, rd_val);
            if (rd_val !== 32'h0000FFFF) begin
                $display("[TB-Stage6][ERROR] Unexpected CH_ENABLE_HI=0x%08x (expected 0000FFFF)", rd_val);
                $finish;
            end

            // Slot 2 = LAP 0xAABBCC (SW = 0x4EAAEF33F7077B2A)
            axi_write(9'h060, 32'hF7077B2A);
            axi_write(9'h064, 32'h4EAAEF33);
            axi_write(9'h078, 32'h00AABBCC);
            axi_write(9'h044, {28'd0, br_slot_mask});
            axi_write(9'h004, 32'd1500);
            axi_write(9'h008, 32'hFFFFFFFF);
            axi_write(9'h080, 32'h0000FFFF);
            axi_write(9'h000, ctrl_val);

            // 48 valid + 14/15 alternating idle = 62.5 clocks @ 125 MHz -> exact 2.000 MSPS/ch!
            for (fr = 0; fr < NUM_FRAMES; fr = fr + 1) begin
                for (ch = 0; ch < 48; ch = ch + 1) begin
                    idx = fr * 48 + ch;
                    @(posedge clk);
                    s_axis_tvalid <= 1'b1;
                    s_axis_ch_idx <= ch[5:0];
                    s_axis_tdata  <= stim_mem[idx];
                    s_axis_tlast  <= (ch == 47);
                end
                repeat (14 + (fr & 1)) begin
                    @(posedge clk);
                    s_axis_tvalid <= 1'b0;
                    s_axis_tlast  <= 1'b0;
                end
            end
            repeat (8000) @(posedge clk);
        end
    endtask

    initial begin
        // --- Pass 1: Dual-Mode BR + All-MAC Promiscuous across 42 MHz Span ---
        $readmemh("E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data/stage6_stim_br.hex", stim_mem);
        fd_out = $fopen("E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data/stage6_dma_br.hex", "w");
        dma_words = 0;
        rst_n = 1'b0;
        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (5) @(posedge clk);

        $display("[TB-Stage6] Pass 1: 48-Ch Dual-Mode BR + All-MAC (42 MHz Span: BLE Ch37 + GIAC + 0xDEADB1 + 0xCAFE48)...");
        run_pass((32'd2422 << 8) | (32'd1 << 6) | (32'd2 << 3) | 32'h03, 4'b0011);
        $fclose(fd_out);
        fd_out = 0;
        $display("[TB-Stage6] Pass 1 done! Emitted %0d x 64-bit DMA words.", dma_words);

        // --- Pass 2: Dual-Mode EDR Hybrid Phase + Dual BRAM Bank Stress ---
        $readmemh("E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data/stage6_stim_edr.hex", stim_mem);
        fd_out = $fopen("E:/projects/FPGA_Works/Bluetooth_Sniffer/sim_data/stage6_dma_edr.hex", "w");
        dma_words = 0;
        rst_n = 1'b0;
        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (5) @(posedge clk);

        $display("[TB-Stage6] Pass 2: 48-Ch Dual-Mode EDR (BLE Ch37 + 3-DH5@ch21 + 3-DH3@ch44 + 2-EV3@ch45)...");
        run_pass((32'd2422 << 8) | (32'd2 << 3) | 32'h07, 4'b0100);
        $fclose(fd_out);
        fd_out = 0;
        $display("[TB-Stage6] Pass 2 done! Emitted %0d x 64-bit DMA words.", dma_words);
        axi_read(9'h0E8, rd_val);
        $display("[TB-Stage10] SNF10_DSP_STAT=0x%08x (pool_peak=%0d, adj_supp=%0d)", rd_val, rd_val[23:16], rd_val[31:24]);
        if (rd_val[23:16] < 8'd3 || rd_val[23:16] > 8'd16) begin
            $display("[TB-Stage10][ERROR] Unexpected SNF10 pool_peak=%0d (expected 3..16)", rd_val[23:16]);
        end
        $finish;
    end

endmodule
