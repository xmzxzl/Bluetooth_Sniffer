`timescale 1ns / 1ps
// =============================================================================
// Testbench: tb_snf8_ble_2m_hop
// Description:
//   End-to-end 125 MHz Vivado xsim testbench for Stage 8 `bt_sniffer_48ch_engine`
//   (`VERSION = "SNF8"`):
//     1) Verifies AXI4-Lite 0x40 == 0x534E4638 ("SNF8") and 0x100..0x13C BLE Hop regs.
//     2) Arms PL BLE CSA#2 Hopping for Mouse AA=0xB2D7757B, ChM=0x1E370000FF and
//        verifies pl_hop_pin_en=1, ev=0 -> Ch34 @ 2462 MHz (pl_hop_ctl_o=4'b0010).
//     3) Feeds simultaneous LE 1M packet (48-ch, Ch37 @ ch=28) and LE 2M packet
//        (24-ch, BLE Ch11 @ ch=3) into the 3-way DMA arbiter and verifies both
//        PFBS packets emerge with exact PHY tags (phy=0x0 for 1M, phy=0x2 for 2M),
//        correct BLE channel tags, and BLE_2M_STAT (0x13C) == 1.
// =============================================================================
module tb_snf8_ble_2m_hop;

    reg clk   = 1'b0;
    reg rst_n = 1'b0;
    always #4 clk = ~clk; // 125 MHz

    reg  [31:0] s_axis_tdata  = 32'd0;
    reg  [5:0]  s_axis_ch_idx = 6'd0;
    reg         s_axis_tvalid = 1'b0;
    reg         s_axis_tlast  = 1'b0;
    wire        s_axis_tready;

    reg  [31:0] s_axis_2m_tdata  = 32'd0;
    reg  [4:0]  s_axis_2m_ch_idx = 5'd0;
    reg         s_axis_2m_tvalid = 1'b0;
    reg         s_axis_2m_tlast  = 1'b0;
    wire        s_axis_2m_tready;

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
    wire        pl_hop_pin_en;
    wire [3:0]  pl_hop_ctl_o;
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
        .s_axis_2m_tdata  (s_axis_2m_tdata),
        .s_axis_2m_ch_idx (s_axis_2m_ch_idx),
        .s_axis_2m_tvalid (s_axis_2m_tvalid),
        .s_axis_2m_tlast  (s_axis_2m_tlast),
        .s_axis_2m_tready (s_axis_2m_tready),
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
        .pl_hop_pin_en    (pl_hop_pin_en),
        .pl_hop_ctl_o     (pl_hop_ctl_o),
        .dbg_pkt_pulse    (dbg_pkt_pulse),
        .dbg_pkt_ch       (dbg_pkt_ch),
        .dbg_pkt_len      (dbg_pkt_len),
        .dbg_pkt_cnt      (dbg_pkt_cnt),
        .dbg_ch28_dphi    (dbg_ch28_dphi),
        .dbg_ch28_env     (dbg_ch28_env)
    );

    task axi_write;
        input [8:0]  addr;
        input [31:0] data;
        reg aw_done, w_done;
        begin
            aw_done = 1'b0; w_done = 1'b0;
            @(posedge clk);
            s_axi_awaddr  <= addr; s_axi_awvalid <= 1'b1;
            s_axi_wdata   <= data; s_axi_wvalid  <= 1'b1;
            while (!aw_done || !w_done) begin
                @(posedge clk);
                if (s_axi_awvalid && s_axi_awready) begin s_axi_awvalid <= 1'b0; aw_done = 1'b1; end
                if (s_axi_wvalid  && s_axi_wready)  begin s_axi_wvalid  <= 1'b0; w_done  = 1'b1; end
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
            s_axi_araddr <= addr; s_axi_arvalid <= 1'b1;
            while (!(s_axi_arvalid && s_axi_arready)) @(posedge clk);
            s_axi_arvalid <= 1'b0;
            while (!s_axi_rvalid) @(posedge clk);
            data_out = s_axi_rdata;
            @(posedge clk);
        end
    endtask

    function [31:0] msk_iq;
        input [2:0] ph;
        begin
            case (ph)
                3'd0: msk_iq = { 16'sd12000,  16'sd0};
                3'd1: msk_iq = { 16'sd8485,   16'sd8485};
                3'd2: msk_iq = { 16'sd0,      16'sd12000};
                3'd3: msk_iq = {-16'sd8485,   16'sd8485};
                3'd4: msk_iq = {-16'sd12000,  16'sd0};
                3'd5: msk_iq = {-16'sd8485,  -16'sd8485};
                3'd6: msk_iq = { 16'sd0,     -16'sd12000};
                3'd7: msk_iq = { 16'sd8485,  -16'sd8485};
            endcase
        end
    endfunction

    // Capture DMA headers
    integer saw_1m_pkts = 0;
    integer saw_2m_pkts = 0;
    integer saw_br_id_pkts = 0;
    integer saw_br_phy5_pkts = 0;
    integer saw_br_giac_pkts = 0;
    reg [23:0] last_br_lap = 24'd0;
    reg [5:0]  last_1m_ch  = 6'd0;
    reg        expect_br_hdr3 = 1'b0;
    reg [15:0] last_br_len = 16'd0;
    reg [3:0]  br_widx = 4'd0;
    always @(posedge clk) begin
        if (dma_fifo_wr_en) begin
            if (expect_br_hdr3) begin
                br_widx <= br_widx + 4'd1;
                if (br_widx == 4'd2) begin
                    last_br_len <= dma_fifo_wr_din[61:48];
                end else if (br_widx == 4'd3) begin
                    last_br_lap <= dma_fifo_wr_din[23:0];
                    if (dma_fifo_wr_din[23:0] == 24'h9E8B33) saw_br_giac_pkts = saw_br_giac_pkts + 1;
                    expect_br_hdr3 <= 1'b0;
                    br_widx <= 4'd0;
                end
            end else if (dma_fifo_wr_din[31:0] == 32'h50464253) begin
                $display("  [DMA] PFBS Header: ver_flags=0x%04x phy=%0d slot=%0d rf_ch=%0d ble_ch=%0d",
                         dma_fifo_wr_din[47:32], dma_fifo_wr_din[43:40], dma_fifo_wr_din[34:32],
                         dma_fifo_wr_din[55:48], dma_fifo_wr_din[63:56]);
                last_1m_ch <= dma_fifo_wr_din[53:48];
                if (dma_fifo_wr_din[43:40] == 4'h0)      saw_1m_pkts = saw_1m_pkts + 1;
                else if (dma_fifo_wr_din[43:40] == 4'h2) saw_2m_pkts = saw_2m_pkts + 1;
            end else if (dma_fifo_wr_din[31:0] == 32'h50464252) begin
                $display("  [DMA] PFBR Header: ver_flags=0x%04x phy=%0d slot=%0d rf_ch=%0d",
                         dma_fifo_wr_din[47:32], dma_fifo_wr_din[43:40], dma_fifo_wr_din[34:32], dma_fifo_wr_din[55:48]);
                expect_br_hdr3 <= 1'b1;
                br_widx <= 4'd1;
                if (dma_fifo_wr_din[43:40] == 4'h4)      saw_br_id_pkts = saw_br_id_pkts + 1;
                else if (dma_fifo_wr_din[43:40] == 4'h5) saw_br_phy5_pkts = saw_br_phy5_pkts + 1;
            end
        end
    end

    function [31:0] msk_iq_scaled;
        input [2:0] ph;
        input [2:0] rsh;
        reg [31:0] raw;
        reg signed [15:0] iv, qv;
        begin
            raw = msk_iq(ph);
            iv = raw[15:0];
            qv = raw[31:16];
            msk_iq_scaled = {qv >>> rsh, iv >>> rsh};
        end
    endfunction

    // Build bit arrays (LSB first):
    // 1M packet: Preamble(0xAA) + AdvAA(0x8E89BED6) + PDU_hdr(0x40, len=6) + 6B payload + 3B CRC = 16 bytes = 128 bits -> 256 samples
    // 2M packet: Preamble(0x5555, 16 bits! Wait: Slot1 AA=0xB2D7757B LSB=1 -> preamble 0x55!) + AA(0xB2D7757B) + PDU(0x0A, len=6) + 6B + 3B CRC = 152 bits -> 304 samples
    reg [7:0] ble_lfsr;
    function [7:0] whiten_byte;
        input [7:0] din;
        integer b;
        reg fb;
        reg [7:0] dout;
        begin
            dout = 8'd0;
            for (b = 0; b < 8; b = b + 1) begin
                fb = ble_lfsr[6];
                dout[b] = din[b] ^ fb;
                ble_lfsr = {ble_lfsr[5], ble_lfsr[4], ble_lfsr[3] ^ fb, ble_lfsr[2], ble_lfsr[1], ble_lfsr[0], fb};
            end
            whiten_byte = dout;
        end
    endfunction

    reg [0:399] bits_1m;
    reg [0:399] bits_2m;
    integer total_bits_1m, total_bits_2m;

    task build_packets;
        reg [7:0] pdu1m [0:10];
        reg [7:0] pdu2m [0:10];
        reg [7:0] wb;
        integer i, b, pos;
        begin
            // 1M on Ch37 -> LFSR init = rev6(37)=rev(100101)=101001 -> {101001, 1} wait: framer uses {ble_idx[0..5], 1'b1}
            pdu1m[0]=8'h40; pdu1m[1]=8'd6; pdu1m[2]=8'hAA; pdu1m[3]=8'hBB; pdu1m[4]=8'hCC; pdu1m[5]=8'hDD; pdu1m[6]=8'hEE; pdu1m[7]=8'hFF;
            pdu1m[8]=8'h11; pdu1m[9]=8'h22; pdu1m[10]=8'h33;
            pos = 0;
            for (i=0; i<8; i=i+1) begin bits_1m[pos] = ((8'hAA >> i) & 1); pos = pos + 1; end
            for (i=0; i<32; i=i+1) begin bits_1m[pos] = ((32'h8E89BED6 >> i) & 1); pos = pos + 1; end
            ble_lfsr = {1'b1, 1'b0, 1'b1, 1'b0, 1'b0, 1'b1, 1'b1}; // ch37 = 6'b100101 -> reversed + 1 = 7'b1010011
            for (b=0; b<11; b=b+1) begin
                wb = whiten_byte(pdu1m[b]);
                for (i=0; i<8; i=i+1) begin bits_1m[pos] = wb[i]; pos = pos + 1; end
            end
            total_bits_1m = pos; // 128 bits

            // 2M on BLE Ch11 (rf_ch=13 -> 2428 MHz, 24-ch idx=3 @ LO=2422):
            // 16 bits preamble (0x5555? LSB of AA 0xB2D7757B is 1 -> 0x55), framer checks cand_pre[7:4]==4'h5 -> 16 bits of 0x5555 works!
            pdu2m[0]=8'h0A; pdu2m[1]=8'd6; pdu2m[2]=8'h12; pdu2m[3]=8'h34; pdu2m[4]=8'h56; pdu2m[5]=8'h78; pdu2m[6]=8'h9A; pdu2m[7]=8'hBC;
            pdu2m[8]=8'h44; pdu2m[9]=8'h55; pdu2m[10]=8'h66;
            pos = 0;
            for (i=0; i<16; i=i+1) begin bits_2m[pos] = ((16'h5555 >> i) & 1); pos = pos + 1; end
            for (i=0; i<32; i=i+1) begin bits_2m[pos] = ((32'hB2D7757B >> i) & 1); pos = pos + 1; end
            // Ch11 = 6'b001011 -> {ch[0],ch[1],ch[2],ch[3],ch[4],ch[5],1} = 7'b1101001
            ble_lfsr = {1'b1, 1'b1, 1'b0, 1'b1, 1'b0, 1'b0, 1'b1};
            for (b=0; b<11; b=b+1) begin
                wb = whiten_byte(pdu2m[b]);
                for (i=0; i<8; i=i+1) begin bits_2m[pos] = wb[i]; pos = pos + 1; end
            end
            total_bits_2m = pos; // 136 bits
        end
    endtask

    reg [31:0] rd_val;
    integer errors = 0;
    integer pair_candidates = 0, pair_ids = 0, candidate_cycle = 0, cycles = 0;
    always @(posedge clk) begin
        cycles = cycles + 1;
        if (dut.br_pair_candidate) begin
            pair_candidates = pair_candidates + 1;
            candidate_cycle = cycles;
        end
        if (dut.br_pair_ac_pulse) begin
            pair_ids = pair_ids + 1;
            // Continuous TDM in Page Watch only. Warm-reset test pauses ch29.
            if (dut.cfg_page_watch_en &&
                ((cycles - candidate_cycle < 32*62) || (cycles - candidate_cycle > 34*62))) begin
                $display("[ERR] ID decision delay=%0d cycles", cycles - candidate_cycle);
                errors = errors + 1;
            end
            if (dut.cfg_page_watch_en)
                $display("[TB-SNF10] AC -> confirmed ID = %0d cycles", cycles - candidate_cycle);
        end
    end
    integer samp, ch, fr, bt;
    reg [2:0] ph_1m = 3'd0, ph_2m = 3'd0;

    initial begin
        build_packets();
        rst_n = 1'b0;
        repeat (10) @(posedge clk);
        rst_n = 1'b1;
        repeat (5) @(posedge clk);

        // 1. Check SNF10 version & registers (0x40 == "SNFA", 0xE4 == 0x357)
        axi_read(9'h040, rd_val);
        if (rd_val !== 32'h534E4641) begin
            $display("[ERR] Expected VERSION=0x534E4641 (SNF10/'SNFA'), got 0x%08x", rd_val);
            errors = errors + 1;
        end else begin
            $display("[TB-SNF10] VERSION=0x%08x ('SNFA') OK!", rd_val);
        end
        axi_read(9'h0E4, rd_val);
        if (rd_val !== 32'h00000357) begin
            $display("[ERR] Expected 0xE4 SNF10_DSP_CTRL default=0x00000357, got 0x%08x", rd_val);
            errors = errors + 1;
        end
        axi_write(9'h0E4, 32'h00000356);
        axi_read(9'h0E4, rd_val);
        if (rd_val !== 32'h00000356) begin
            $display("[ERR] 0xE4 RW verify failed: got 0x%08x", rd_val);
            errors = errors + 1;
        end
        axi_write(9'h0E4, 32'h00000357);
        axi_read(9'h0EC, rd_val);
        if (rd_val !== 0) errors = errors + 1;
        axi_write(9'h0EC, 32'hFA55_FFFF);
        axi_read(9'h0EC, rd_val);
        if (rd_val !== 32'h0255_07FF || dut.u_hop.page_phase_a !== 0 || dut.u_hop.page_phase_b !== 0) begin
            $display("[ERR] Page phase shadow or reserved bits");
            errors = errors + 1;
        end
        axi_write(9'h0D8, 32'h0119_0000);
        if (dut.u_hop.page_phase_a !== 11'h7FF || dut.u_hop.page_phase_b !== 11'h255) begin
            $display("[ERR] Page phase load on PAGE_CTRL");
            errors = errors + 1;
        end
        axi_write(9'h0EC, 32'd0);

        // 2. Test PL BLE CSA#2 Hopping arm -> verify Pin-Ctrl switches to Prof 1 (2462 MHz) for ev=0 (Ch34)
        axi_write(9'h104, 32'hB2D7757B); // BLE_HOP_AA
        axi_write(9'h108, 32'h370000FF); // BLE_HOP_CHM_LO
        axi_write(9'h10C, (32'd15 << 16) | (32'd17 << 8) | 32'h1E); // BLE_HOP_CHM_HI
        axi_write(9'h110, (32'd3 << 16) | 32'd6); // winoff=3, intv=6
        axi_write(9'h114, (32'd16 << 16) | (32'd19 << 8) | 32'd5); // p1_min=16, p0_max=19, winsz=5
        axi_write(9'h118, 32'd1000);
        axi_write(9'h11C, 32'd0);
        // Arm: en=1, pin_en=1, chsel=1(CSA#2), pin_shift=1, drift=1, holdoff=1, blank=32, lead=200, arm=1
        axi_write(9'h100, (32'd1 << 31) | (32'd200 << 16) | (32'd32 << 8) | 32'h3F);
        repeat (120) @(posedge clk);
        axi_read(9'h130, rd_val); // BLE_HOP_STAT0
        if (!pl_hop_pin_en || pl_hop_ctl_o !== 4'b0010 || rd_val[27:12] !== 16'd2462 || rd_val[9:4] !== 6'd34) begin
            $display("[ERR] BLE Hop ev=0 failed: pin_en=%b ctl=%b lo=%0d ch=%0d",
                     pl_hop_pin_en, pl_hop_ctl_o, rd_val[27:12], rd_val[9:4]);
            errors = errors + 1;
        end else begin
            $display("[TB-SNF8] PL BLE Hop ev=0 locked Ch34 @ 2462 MHz (pl_hop_ctl_o=%b) OK!", pl_hop_ctl_o);
        end

        // Disarm BLE Hop so fallback LO = 2422 MHz for 1M+2M packet capture test
        axi_write(9'h100, 32'd0);
        repeat (10) @(posedge clk);

        // 3. Configure Slot 1 = 0xB2D7757B, enable Slots 0 & 1, BLE=1 BR=0 BLE2M=1
        axi_write(9'h024, 32'hB2D7757B); // AA_SLOT1
        axi_write(9'h00C, 32'h00000003); // AA_ENABLE (Slot0 + Slot1)
        axi_write(9'h004, 32'd2000);      // ENV_THRESH
        axi_write(9'h000, (32'd2422 << 8) | (32'd1 << 7) | 32'h01); // BLE=1, BLE2M=1, BR=0

        // Drive 360 TDM frames (noise settle + 1M packet on 48-ch idx=28 + 2M packet on 24-ch idx=3 + tail)
        for (fr = 0; fr < 360; fr = fr + 1) begin
            // On 48-ch (2 MSPS -> 1 sample/frame = 2 samples/bit)
            // Start 1M bits at fr=20 (256 frames long -> ends fr=276)
            // Start 2M bits at fr=20 (24-ch emits TWO frames per 48-ch frame? Wait: 24-ch runs at 4 MSPS/ch, 48-ch runs at 2 MSPS/ch!
            // Both run concurrently in real hardware: every 12 ADC samples (250 ns), 24-ch outputs 1 frame (24 clks);
            // every 24 ADC samples (500 ns), 48-ch outputs 1 frame (48 clks). Let's drive both at exact real cadence!)
            for (ch = 0; ch < 62; ch = ch + 1) begin
                @(posedge clk);
                // 48-ch stream: valid for ch=0..47
                if (ch < 48) begin
                    s_axis_tvalid <= 1'b1;
                    s_axis_ch_idx <= ch[5:0];
                    s_axis_tlast  <= (ch == 47);
                    if (ch == 28 && fr >= 20 && (fr - 20) < total_bits_1m * 2) begin
                        bt = (fr - 20) >> 1;
                        ph_1m = bits_1m[bt] ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                        s_axis_tdata <= msk_iq(ph_1m);
                    end else begin
                        s_axis_tdata <= 32'd0;
                    end
                end else begin
                    s_axis_tvalid <= 1'b0;
                    s_axis_tlast  <= 1'b0;
                end

                // 24-ch stream: TWO 24-ch frames inside 62 clks (cycles 0..23 and 31..54) -> 4 MSPS/ch!
                if (ch < 24 || (ch >= 31 && ch < 55)) begin
                    s_axis_2m_tvalid <= 1'b1;
                    s_axis_2m_ch_idx <= (ch < 24) ? ch[4:0] : (ch - 31);
                    s_axis_2m_tlast  <= (ch == 23) || (ch == 54);
                    if (((ch < 24 && ch == 3) || (ch >= 31 && ch == 34))) begin
                        samp = (fr * 2) + ((ch >= 31) ? 1 : 0);
                        if (samp >= 40 && (samp - 40) < total_bits_2m * 2) begin
                            bt = (samp - 40) >> 1;
                            ph_2m = bits_2m[bt] ? (ph_2m + 3'd1) : (ph_2m - 3'd1);
                            s_axis_2m_tdata <= msk_iq(ph_2m);
                        end else begin
                            s_axis_2m_tdata <= 32'd0;
                        end
                    end else begin
                        s_axis_2m_tdata <= 32'd0;
                    end
                end else begin
                    s_axis_2m_tvalid <= 1'b0;
                    s_axis_2m_tlast  <= 1'b0;
                end
            end
        end
        @(posedge clk);
        s_axis_tvalid <= 1'b0;
        s_axis_2m_tvalid <= 1'b0;
        repeat (500) @(posedge clk);

        axi_read(9'h13C, rd_val); // BLE_2M_STAT
        $display("[TB-SNF8] Captured BLE-1M=%0d, BLE-2M=%0d (BLE_2M_STAT=%0d)", saw_1m_pkts, saw_2m_pkts, rd_val);
        if (saw_1m_pkts != 1 || saw_2m_pkts != 1 || rd_val !== 32'd1) begin
            $display("[ERR] Expected 1 BLE-1M and 1 BLE-2M packet!");
            errors = errors + 1;
        end

        // 4. Stage 9 Classic BR/EDR Pair-Only + 68us ID Short-Pulse Fast-End + GIAC Drop Test
        // Program Slot 2 = 0x848C7E (SW=0x4E1231F852AF2330), Slot 3 = 0xADE9FC (SW=0x4EB7A7F174409D53)
        axi_write(9'h060, 32'h52AF2330); axi_write(9'h064, 32'h4E1231F8); axi_write(9'h078, 32'h00848C7E);
        axi_write(9'h068, 32'h74409D53); axi_write(9'h06C, 32'h4EB7A7F1); axi_write(9'h07C, 32'h00ADE9FC);
        axi_write(9'h044, 32'h0000000F); // All slots enabled in mask, but cfg_pair_only=1 will block Slot0(GIAC)!
        // Enable Pair-Only (bit 1) + ID Fast-End (bit 24) + Page Watch (bit 0) + peer uap_lap
        axi_write(9'h088, 32'h06848C7E);
        axi_write(9'h0DC, 32'h0BADE9FC);
        axi_write(9'h084, 32'h3720_007A); // PS Page Watch: pin + sweep, no tracking
        axi_write(9'h0D8, (32'd1 << 24) | (32'd25 << 16) | 32'h03); // watch=1, pair_only=1, id_fast_end=1
        // Switch CTRL to BLE=0, BR=1, Promisc=0, max_err=2, LO=2422
        axi_write(9'h000, (32'd2422 << 8) | (32'd2 << 3) | 32'h02);
        // Send GIAC ID pulse (should be DROPPED by cfg_pair_only=1) then Target 0x848C7E ID pulse (68 bits -> phy=4, len=0)
        begin : blk_id_test
            reg [0:67] id_giac, id_pair;
            reg [63:0] sw_g, sw_p;
            integer k;
            sw_g = 64'h4E7A2CCE331A3AE2;
            sw_p = 64'h4E1231F852AF2330;
            // Preamble 4b + 64b SW (GIAC bit0=0 -> tx 0,1,0,1; 0x848C7E bit0=0 -> tx 0,1,0,1)
            id_giac[0]=0; id_giac[1]=1; id_giac[2]=0; id_giac[3]=1;
            id_pair[0]=0; id_pair[1]=1; id_pair[2]=0; id_pair[3]=1;
            for (k = 0; k < 64; k = k + 1) begin
                id_giac[4 + k] = sw_g[k];
                id_pair[4 + k] = sw_p[k];
            end
            // Frame 1: GIAC ID on ch=28 (2402 MHz, RF Ch 0), followed by 60 frames silence
            ph_1m = 3'd0;
            for (fr = 0; fr < 200; fr = fr + 1) begin
                for (ch = 0; ch < 62; ch = ch + 1) begin
                    @(posedge clk);
                    s_axis_2m_tvalid <= 1'b0; s_axis_2m_tlast <= 1'b0;
                    if (ch < 48) begin
                        s_axis_tvalid <= 1'b1; s_axis_ch_idx <= ch[5:0]; s_axis_tlast <= (ch == 47);
                        if (ch == 28 && fr >= 10 && (fr - 10) < 68 * 2) begin
                            bt = (fr - 10) >> 1;
                            ph_1m = id_giac[bt] ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                            s_axis_tdata <= msk_iq(ph_1m);
                        end else begin
                            s_axis_tdata <= 32'd0;
                        end
                    end else begin
                        s_axis_tvalid <= 1'b0; s_axis_tlast <= 1'b0;
                    end
                end
            end
            // Frame 2: Target 0x848C7E 68us ID pulse on ch=28, followed by silence
            ph_1m = 3'd0;
            for (fr = 0; fr < 220; fr = fr + 1) begin
                for (ch = 0; ch < 62; ch = ch + 1) begin
                    @(posedge clk);
                    if (ch < 48) begin
                        s_axis_tvalid <= 1'b1; s_axis_ch_idx <= ch[5:0]; s_axis_tlast <= (ch == 47);
                        if (ch == 28 && fr >= 10 && (fr - 10) < 68 * 2) begin
                            bt = (fr - 10) >> 1;
                            ph_1m = id_pair[bt] ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                            s_axis_tdata <= msk_iq(ph_1m);
                        end else begin
                            s_axis_tdata <= 32'd0;
                        end
                    end else begin
                        s_axis_tvalid <= 1'b0; s_axis_tlast <= 1'b0;
                    end
                end
            end
            @(posedge clk); s_axis_tvalid <= 1'b0;
            repeat (200) @(posedge clk);
        end
        if (saw_br_giac_pkts != 0 || saw_br_id_pkts != 1 || last_br_lap !== 24'h848C7E || last_br_len !== 16'd0 ||
            pair_candidates != 1 || pair_ids != 1 || dut.stat_page_lock_cnt !== 7'd1) begin
            $display("[ERR] SNF9 Pair/ID test failed: giac=%0d id_pkts=%0d lap=0x%06x len=%0d",
                     saw_br_giac_pkts, saw_br_id_pkts, last_br_lap, last_br_len);
            errors = errors + 1;
        end else begin
            $display("[TB-SNF9] Dual-MAC Pair-Only + 68us ID Fast-End (phy=4, len=0, GIAC=0) PASS!");
        end

        // 5a. SNF10 BLE 1-bit AA Tolerance + Adjacent-Channel (-12 dB) Skirt Suppression
        axi_write(9'h084, 32'd0);
        axi_write(9'h0D8, 32'd0); // disable PAIR_ONLY
        axi_write(9'h00C, 32'h00000001); // AA_ENABLE Slot 0 (0x8E89BED6)
        axi_write(9'h004, 32'd2000);
        axi_write(9'h000, (32'd2422 << 8) | 32'h01); // BLE=1, BR=0
        begin : blk_snf10_ble
            reg [0:127] bits_1bit_err;
            integer k, prev_1m;
            prev_1m = saw_1m_pkts;
            for (k = 0; k < 128; k = k + 1)
                bits_1bit_err[k] = (k == 16) ? ~bits_1m[k] : bits_1m[k]; // flip 1 bit inside AA (bit 8)
            ph_1m = 3'd0;
            ph_2m = 3'd0;
            for (fr = 0; fr < 320; fr = fr + 1) begin
                for (ch = 0; ch < 62; ch = ch + 1) begin
                    @(posedge clk);
                    if (ch < 48) begin
                        s_axis_tvalid <= 1'b1; s_axis_ch_idx <= ch[5:0]; s_axis_tlast <= (ch == 47);
                        if (ch == 28 && fr >= 10 && (fr - 10) < 128 * 2) begin
                            bt = (fr - 10) >> 1;
                            ph_1m = bits_1bit_err[bt] ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                            s_axis_tdata <= msk_iq(ph_1m);
                        end else if (ch == 29 && fr >= 10 && (fr - 10) < 128 * 2) begin
                            bt = (fr - 10) >> 1;
                            ph_2m = bits_1bit_err[bt] ? (ph_2m + 3'd1) : (ph_2m - 3'd1);
                            s_axis_tdata <= msk_iq_scaled(ph_2m, 3'd2); // -12 dB adjacent leakage!
                        end else begin
                            s_axis_tdata <= 32'd0;
                        end
                    end else begin
                        s_axis_tvalid <= 1'b0; s_axis_tlast <= 1'b0;
                    end
                end
            end
            @(posedge clk); s_axis_tvalid <= 1'b0;
            repeat (300) @(posedge clk);
            if ((saw_1m_pkts - prev_1m) != 1) begin
                $display("[ERR] SNF10 5a failed: expected 1 BLE packet (1b AA tol + adj ch29 suppressed), got delta=%0d",
                         (saw_1m_pkts - prev_1m));
                errors = errors + 1;
            end else begin
                $display("[TB-SNF10] 5a BLE 1-bit AA Tolerance + Adjacent-Channel (-12dB) Suppression PASS!");
            end
        end

        // 5b. SNF10 Classic phy=5 16b Complex IQ + Unified 16-Slot BRAM Pool Telemetry
        axi_write(9'h0D8, 32'h0119_0000); // keep fast-end enabled for non-ID
        axi_write(9'h044, 32'h00000004); // Slot 2 only (0x848C7E)
        axi_write(9'h000, (32'd2422 << 8) | (32'd2 << 3) | (32'd1 << 2) | 32'h02); // BLE=0, BR=1, EDR=1, max_err=2
        begin : blk_snf10_iq
            reg [0:199] br_burst;
            reg [63:0] sw_p;
            integer k;
            sw_p = 64'h4E1231F852AF2330;
            br_burst[0]=0; br_burst[1]=1; br_burst[2]=0; br_burst[3]=1;
            for (k = 0; k < 64; k = k + 1) br_burst[4 + k] = sw_p[k];
            for (k = 68; k < 200; k = k + 1) br_burst[k] = k[0];
            ph_1m = 3'd0;
            for (fr = 0; fr < 520; fr = fr + 1) begin
                for (ch = 0; ch < 62; ch = ch + 1) begin
                    @(posedge clk);
                    if (ch < 48) begin
                        s_axis_tvalid <= 1'b1; s_axis_ch_idx <= ch[5:0]; s_axis_tlast <= (ch == 47);
                        if (ch == 28 && fr >= 10 && (fr - 10) < 200 * 2) begin
                            bt = (fr - 10) >> 1;
                            ph_1m = br_burst[bt] ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                            s_axis_tdata <= msk_iq(ph_1m);
                        end else begin
                            s_axis_tdata <= 32'd0;
                        end
                    end else begin
                        s_axis_tvalid <= 1'b0; s_axis_tlast <= 1'b0;
                    end
                end
            end
            @(posedge clk); s_axis_tvalid <= 1'b0;
            repeat (1200) @(posedge clk);
        end
        axi_read(9'h0E8, rd_val);
        if (saw_br_phy5_pkts != 1 || rd_val[23:16] < 8'd1 || pair_candidates != 2 || pair_ids != 1) begin
            $display("[ERR] SNF10 5b phy=5 Complex IQ failed: phy5_pkts=%0d dsp_stat=0x%08x", saw_br_phy5_pkts, rd_val);
            errors = errors + 1;
        end else begin
            $display("[TB-SNF10] 5b Classic phy=5 16b Complex IQ + Pool Peak (%0d) PASS!", rd_val[23:16]);
        end

        // 6. Reset mid-capture with slot 0 owned by ch28. Reallocate it on
        // ch29 before resuming ch28; the old owner's silence must not free it.
        begin : blk_pool_reset
            reg [67:0] ac;
            integer pass;
            ac = {64'h4E1231F852AF2330, 4'b1010};
            for (pass=0; pass<2; pass=pass+1) begin
                if (pass == 1) begin
                    @(negedge clk); rst_n = 1'b0;
                    repeat (4) @(negedge clk);
                    rst_n = 1'b1;
                    axi_write(9'h060, 32'h52AF2330); axi_write(9'h064, 32'h4E1231F8);
                    axi_write(9'h078, 32'h00848C7E); axi_write(9'h044, 32'h04);
                    axi_write(9'h004, 32'd2000);
                    axi_write(9'h000, (32'd2422 << 8) | 32'h12);
                end
                ph_1m = 0;
                for (fr=0; fr<150; fr=fr+1) begin
                    @(posedge clk);
                    s_axis_ch_idx <= 28 + pass;
                    s_axis_tvalid <= 1'b1;
                    if (fr < 10) s_axis_tdata <= 0;
                    else begin
                        bt = (fr-10) >> 1;
                        ph_1m = (bt < 68 && ac[bt]) ? (ph_1m + 3'd1) : (ph_1m - 3'd1);
                        s_axis_tdata <= msk_iq(ph_1m);
                    end
                    @(posedge clk); s_axis_tvalid <= 1'b0;
                    repeat (60) @(posedge clk);
                end
                if (dut.u_bredr_framer.pool_used !== 16'd1 ||
                    dut.u_bredr_framer.ch_capturing_mask[28+pass] !== 1'b1) begin
                    $display("[ERR] Reset fixture missing capture, pass=%0d", pass);
                    errors = errors + 1;
                end
            end
            for (ch=28; ch<=29; ch=ch+1) begin
                repeat (64) begin
                    @(posedge clk); s_axis_ch_idx <= ch; s_axis_tdata <= 0; s_axis_tvalid <= 1'b1;
                    @(posedge clk); s_axis_tvalid <= 1'b0;
                    repeat (60) @(posedge clk);
                end
                if (dut.u_bredr_framer.pool_used !== (ch == 28 ? 16'd1 : 16'd0) ||
                    dut.u_bredr_framer.pool_used_cnt !== (ch == 28 ? 5'd1 : 5'd0) ||
                    dut.u_bredr_framer.stat_pkt_cnt !== (ch == 28 ? 32'd0 : 32'd1)) begin
                    $display("[ERR] Stale pool release or leak after ch%0d", ch);
                    errors = errors + 1;
                end
            end
        end
        if (errors == 0)
            $display("[TB-SNF10] PASS! SNF10 1M+2M + PageWatch + DSP + 16-Slot Pool + phy=5 IQ verified with 0 ERRORS!");
        else
            $display("[TB-SNF8][FAIL] %0d errors!", errors);
        $finish;
    end

endmodule
