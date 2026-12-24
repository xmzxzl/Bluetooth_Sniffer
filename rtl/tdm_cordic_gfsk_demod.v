`timescale 1ns / 1ps
// =============================================================================
// Module: tdm_cordic_gfsk_demod
// Description:
//   [Stage 2 - Synthesizable, 0 DSP48E1]
//   Time-Division Multiplexed (TDM) 32-channel GFSK frequency discriminator,
//   burst CFO tracker, and RSSI/noise-floor estimator.
//   - 12-stage pipelined CORDIC atan2 maps (I, Q) -> 16-bit signed phase
//     where [-32768, +32767] spans [-pi, +pi).
//   - 16-bit wrap-around phase difference dphi = phi[n] - phi[n-1]:
//     at 2 MSPS per channel, +/-250 kHz BLE deviation = +/-8192 counts
//     (completely amplitude-independent!).
//   - Per-channel peak-midpoint CFO tracker (fmax + fmin) / 2 stored in 32-deep
//     LUTRAM converges within the 8-bit BLE preamble.
// =============================================================================
module tdm_cordic_gfsk_demod #(
    parameter integer NUM_CH    = 32,
    parameter integer CH_W      = 5,
    parameter integer MEM_DEPTH = 32
) (
    input  wire               clk,
    input  wire               rst_n,

    // Threshold for active burst CFO tracking (17-bit |I|+|Q| envelope)
    input  wire        [16:0] cfg_env_thresh,
    input  wire               cfg_cfo_freeze_en,
    input  wire        [1:0]  cfg_snr_shift,         // 0=OFF, 1=+6dB(2x), 2=+12dB(4x), 3=+18dB(8x)
    input  wire        [1:0]  cfg_adj_suppress_mode, // 0=OFF, 1=-6dB(1/2), 2=-12dB(1/4)
    input  wire [NUM_CH-1:0]  in_ch_locked,          // 1 while framer holds Sync/AA lock on ch

    // Input from polyphase_channelizer_top (TDM NUM_CH channels @ 2 MSPS/ch)
    input  wire        [31:0] s_axis_tdata,   // {I[15:0], Q[15:0]}
    input  wire [CH_W-1:0]    s_axis_ch_idx,
    input  wire               s_axis_tvalid,

    // Demodulated output stream (17 clock cycles latency, 100% throughput)
    output reg                out_valid,
    output reg  [CH_W-1:0]    out_ch_idx,
    output reg                out_bit,        // Hard decision: (dphi - cfo) >= 0
    output reg  signed [15:0] out_dphi_corr,  // CFO-compensated instantaneous freq
    output reg  signed [15:0] out_cfo,        // Estimated burst CFO (1 cnt = 30.52 Hz)
    output reg         [16:0] out_env,        // Instantaneous envelope |I| + |Q|
    output reg         [16:0] out_noise,      // Per-channel slow noise floor
    output reg  signed [15:0] out_phi,        // Instantaneous CORDIC phase [-pi,+pi) for EDR
    output reg  signed [15:0] out_i,          // Cycle-aligned PFB I sample (for Complex IQ EDR)
    output reg  signed [15:0] out_q,          // Cycle-aligned PFB Q sample (for Complex IQ EDR)
    output reg                out_snr_ok,     // 1 when env >= max(cfg_env_thresh, noise<<snr_shift)
    output reg                out_adj_ok      // 1 when env >= neighbor peak ratio (PFB skirt reject)
);

    // -------------------------------------------------------------------------
    // Stage 0: Quadrant folding + |I| + |Q| envelope
    // -------------------------------------------------------------------------
    wire signed [15:0] in_i = $signed(s_axis_tdata[31:16]);
    wire signed [15:0] in_q = $signed(s_axis_tdata[15:0]);

    wire signed [18:0] ext_i = {{3{in_i[15]}}, in_i};
    wire signed [18:0] ext_q = {{3{in_q[15]}}, in_q};

    wire [16:0] abs_i = in_i[15] ? (~{1'b1, in_i} + 17'd1) : {1'b0, in_i};
    wire [16:0] abs_q = in_q[15] ? (~{1'b1, in_q} + 17'd1) : {1'b0, in_q};

    reg signed [18:0] cx [0:12];
    reg signed [18:0] cy [0:12];
    reg signed [15:0] cz [0:12];
    reg  [CH_W-1:0]   c_ch  [0:12];
    reg        [16:0] c_env [0:12];
    reg               c_vld [0:12];

    // Cycle-aligned complex I/Q delay line (16 registers: iq_pipe[0..15] -> out_i/out_q)
    reg [31:0] iq_pipe [0:15];
    integer iq_idx;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (iq_idx = 0; iq_idx < 16; iq_idx = iq_idx + 1)
                iq_pipe[iq_idx] <= 32'd0;
        end else begin
            iq_pipe[0] <= s_axis_tdata;
            for (iq_idx = 0; iq_idx < 15; iq_idx = iq_idx + 1)
                iq_pipe[iq_idx + 1] <= iq_pipe[iq_idx];
        end
    end

    // Pre-rotation into [-pi/2, +pi/2] (x >= 0)
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cx[0]    <= 19'sd0;
            cy[0]    <= 19'sd0;
            cz[0]    <= 16'sd0;
            c_ch[0]  <= {CH_W{1'b0}};
            c_env[0] <= 17'd0;
            c_vld[0] <= 1'b0;
        end else begin
            c_vld[0] <= s_axis_tvalid;
            c_ch[0]  <= s_axis_ch_idx;
            c_env[0] <= abs_i + abs_q;
            if (in_i < 16'sd0) begin
                if (in_q >= 16'sd0) begin
                    cx[0] <=  ext_q;
                    cy[0] <= -ext_i;
                    cz[0] <=  16'sd16384; // +pi/2
                end else begin
                    cx[0] <= -ext_q;
                    cy[0] <=  ext_i;
                    cz[0] <= -16'sd16384; // -pi/2
                end
            end else begin
                cx[0] <= ext_i;
                cy[0] <= ext_q;
                cz[0] <= 16'sd0;
            end
        end
    end

    // -------------------------------------------------------------------------
    // Stages 1..12: 12-iteration pipelined CORDIC vectoring mode
    // atan(2^-k) scaled by 65536 / (2*pi)
    // -------------------------------------------------------------------------
    function signed [15:0] atan_lut;
        input integer k;
        begin
            case (k)
                0:  atan_lut = 16'sd8192;
                1:  atan_lut = 16'sd4836;
                2:  atan_lut = 16'sd2555;
                3:  atan_lut = 16'sd1297;
                4:  atan_lut = 16'sd651;
                5:  atan_lut = 16'sd326;
                6:  atan_lut = 16'sd163;
                7:  atan_lut = 16'sd81;
                8:  atan_lut = 16'sd41;
                9:  atan_lut = 16'sd20;
                10: atan_lut = 16'sd10;
                11: atan_lut = 16'sd5;
                default: atan_lut = 16'sd0;
            endcase
        end
    endfunction

    genvar g;
    generate
        for (g = 0; g < 12; g = g + 1) begin : gen_cordic
            wire signed [15:0] ang = atan_lut(g);
            always @(posedge clk or negedge rst_n) begin
                if (!rst_n) begin
                    cx[g+1]    <= 19'sd0;
                    cy[g+1]    <= 19'sd0;
                    cz[g+1]    <= 16'sd0;
                    c_ch[g+1]  <= {CH_W{1'b0}};
                    c_env[g+1] <= 17'd0;
                    c_vld[g+1] <= 1'b0;
                end else begin
                    c_vld[g+1] <= c_vld[g];
                    c_ch[g+1]  <= c_ch[g];
                    c_env[g+1] <= c_env[g];
                    if (cy[g] >= 19'sd0) begin
                        cx[g+1] <= cx[g] + (cy[g] >>> g);
                        cy[g+1] <= cy[g] - (cx[g] >>> g);
                        cz[g+1] <= cz[g] + ang;
                    end else begin
                        cx[g+1] <= cx[g] - (cy[g] >>> g);
                        cy[g+1] <= cy[g] + (cx[g] >>> g);
                        cz[g+1] <= cz[g] - ang;
                    end
                end
            end
        end
    endgenerate

    // -------------------------------------------------------------------------
    // Stage 13A: Per-channel phase differencing + burst clamp (registered for timing)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg signed [15:0] prev_phi_mem   [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg signed [15:0] fmax_mem       [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg signed [15:0] fmin_mem       [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [16:0] noise_mem      [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [16:0] last_env_mem_l [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [16:0] last_env_mem_r [0:MEM_DEPTH-1];
    (* ram_style = "distributed" *) reg        [1:0]  burst_cnt_mem  [0:MEM_DEPTH-1];

    integer idx;
    initial begin
        for (idx = 0; idx < MEM_DEPTH; idx = idx + 1) begin
            prev_phi_mem[idx]   = 16'sd0;
            fmax_mem[idx]       = 16'sd5600;
            fmin_mem[idx]       = -16'sd5600;
            noise_mem[idx]      = 17'd200;
            last_env_mem_l[idx] = 17'd0;
            last_env_mem_r[idx] = 17'd0;
            burst_cnt_mem[idx]  = 2'd0;
        end
    end

    wire [CH_W-1:0]    st12_ch   = c_ch[12];
    wire signed [15:0] st12_phi  = cz[12];
    wire [16:0]        st12_env  = c_env[12];
    wire               st12_vld  = c_vld[12];

    wire signed [15:0] prev_phi  = prev_phi_mem[st12_ch];
    // Natural 16-bit wrap-around subtraction handles +/-pi discontinuity!
    wire signed [15:0] dphi_raw  = st12_phi - prev_phi;

    // Clamp raw dphi to +/-9800 (~+/-299 kHz @ 2 MSPS, +/-598 kHz @ 4 MSPS)
    // to reject single-sample burst rising-edge / noise phase glitches
    wire signed [15:0] dphi_lim_s12 = (dphi_raw > 16'sd9800)  ?  16'sd9800 :
                                      (dphi_raw < -16'sd9800) ? -16'sd9800 : dphi_raw;

    always @(posedge clk) begin
        if (st12_vld) begin
            prev_phi_mem[st12_ch] <= st12_phi;
        end
    end

    // Pipeline register between phase differencing and CFO envelope tracking
    // (cuts combinational chain in half for clean 125 MHz+ timing closure)
    reg               st13_vld;
    reg  [CH_W-1:0]   st13_ch;
    reg signed [15:0] st13_dphi_raw;
    reg signed [15:0] st13_dphi_lim;
    reg        [16:0] st13_env;
    reg signed [15:0] st13_phi;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st13_vld          <= 1'b0;
            st13_ch           <= {CH_W{1'b0}};
            st13_dphi_raw     <= 16'sd0;
            st13_dphi_lim     <= 16'sd0;
            st13_env          <= 17'd0;
            st13_phi          <= 16'sd0;
        end else begin
            st13_vld          <= st12_vld;
            st13_ch           <= st12_ch;
            st13_dphi_raw     <= dphi_raw;
            st13_dphi_lim     <= dphi_lim_s12;
            st13_env          <= st12_env;
            st13_phi          <= st12_phi;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 13B: Read LUTRAMs, compute SNR-adaptive threshold, CFO & rail steps
    // -------------------------------------------------------------------------
    wire signed [15:0] cur_fmax  = fmax_mem[st13_ch];
    wire signed [15:0] cur_fmin  = fmin_mem[st13_ch];
    wire        [16:0] cur_noise = noise_mem[st13_ch];
    wire        [1:0]  cur_bcnt  = burst_cnt_mem[st13_ch];

    wire [16:0] snr_thr_w = (cfg_snr_shift == 2'd0) ? 17'd0 :
                            (cfg_snr_shift == 2'd1) ? (cur_noise[16]      ? 17'h1FFFF : {cur_noise[15:0], 1'b0}) :
                            (cfg_snr_shift == 2'd2) ? ((|cur_noise[16:15]) ? 17'h1FFFF : {cur_noise[14:0], 2'b00}) :
                                                      ((|cur_noise[16:14]) ? 17'h1FFFF : {cur_noise[13:0], 3'b000});
    wire        burst_active_w = (st13_env >= cfg_env_thresh) && (st13_env >= snr_thr_w);
    wire [1:0]  next_bcnt_w    = burst_active_w ? ((cur_bcnt == 2'd3) ? 2'd3 : (cur_bcnt + 2'd1)) : 2'd0;
    // Skip first 2 samples (1.0 us @ 2 MSPS) of burst onset so idle->signal phase jump never poisons fmax/fmin
    wire        cfo_upd_ok_w   = burst_active_w && (cur_bcnt >= 2'd2);

    // Midpoint CFO estimate clamped to +/-4096 (+/-125 kHz)
    // NOTE: Wrap concatenations with $signed() since Verilog {} is unsigned!
    wire signed [16:0] cfo_mid = ($signed({cur_fmax[15], cur_fmax}) + $signed({cur_fmin[15], cur_fmin})) >>> 1;
    wire signed [15:0] cfo_clamped = (cfo_mid > 17'sd4096)  ?  16'sd4096 :
                                     (cfo_mid < -17'sd4096) ? -16'sd4096 : cfo_mid[15:0];

    // Controlled outer attack (>>> 2 = 25%, halves single-sample glitch kick), slow decay (>>> 5)
    wire               max_is_up  = (st13_dphi_lim > cur_fmax);
    wire signed [15:0] step_max   = max_is_up ? ((st13_dphi_lim - cur_fmax) >>> 2) :
                                                ((cur_fmax - st13_dphi_lim) >>> 5);

    wire               min_is_dn  = (st13_dphi_lim < cur_fmin);
    wire signed [15:0] step_min   = min_is_dn ? ((cur_fmin - st13_dphi_lim) >>> 2) :
                                                ((st13_dphi_lim - cur_fmin) >>> 5);

    wire        noise_gt   = (cur_noise > st13_env);
    wire [16:0] step_noise = noise_gt ? (((cur_noise - st13_env) >> 4) + 17'd1) :
                                        ((st13_env - cur_noise) >> 6);

    // Stage 13B -> 13C pipeline registers (breaks cascaded subtract+add CARRY4 chain)
    reg               st13b_vld;
    reg  [CH_W-1:0]   st13b_ch;
    reg               st13b_burst_active;
    reg               st13b_cfo_upd_ok;
    reg  [1:0]        st13b_next_bcnt;
    reg               st13b_snr_ok;
    reg signed [15:0] st13b_dphi_raw;
    reg signed [15:0] st13b_cfo;
    reg        [16:0] st13b_env;
    reg signed [15:0] st13b_phi;
    reg signed [15:0] st13b_cur_fmax;
    reg signed [15:0] st13b_cur_fmin;
    reg        [16:0] st13b_cur_noise;
    reg               st13b_max_up;
    reg signed [15:0] st13b_step_max;
    reg               st13b_min_dn;
    reg signed [15:0] st13b_step_min;
    reg               st13b_noise_gt;
    reg        [16:0] st13b_step_noise;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st13b_vld          <= 1'b0;
            st13b_ch           <= {CH_W{1'b0}};
            st13b_burst_active <= 1'b0;
            st13b_cfo_upd_ok   <= 1'b0;
            st13b_next_bcnt    <= 2'd0;
            st13b_snr_ok       <= 1'b0;
            st13b_dphi_raw     <= 16'sd0;
            st13b_cfo          <= 16'sd0;
            st13b_env          <= 17'd0;
            st13b_phi          <= 16'sd0;
            st13b_cur_fmax     <= 16'sd5600;
            st13b_cur_fmin     <= -16'sd5600;
            st13b_cur_noise    <= 17'd200;
            st13b_max_up       <= 1'b0;
            st13b_step_max     <= 16'sd0;
            st13b_min_dn       <= 1'b0;
            st13b_step_min     <= 16'sd0;
            st13b_noise_gt     <= 1'b0;
            st13b_step_noise   <= 17'd0;
        end else begin
            st13b_vld          <= st13_vld;
            st13b_ch           <= st13_ch;
            st13b_burst_active <= burst_active_w;
            st13b_cfo_upd_ok   <= cfo_upd_ok_w;
            st13b_next_bcnt    <= next_bcnt_w;
            st13b_snr_ok       <= burst_active_w;
            st13b_dphi_raw     <= st13_dphi_raw;
            st13b_cfo          <= cfo_clamped;
            st13b_env          <= st13_env;
            st13b_phi          <= st13_phi;
            st13b_cur_fmax     <= cur_fmax;
            st13b_cur_fmin     <= cur_fmin;
            st13b_cur_noise    <= cur_noise;
            st13b_max_up       <= max_is_up;
            st13b_step_max     <= step_max;
            st13b_min_dn       <= min_is_dn;
            st13b_step_min     <= step_min;
            st13b_noise_gt     <= noise_gt;
            st13b_step_noise   <= step_noise;
        end
    end

    // -------------------------------------------------------------------------
    // Stage 13C: Freeze-aware LUTRAM update + Stage 14 latch
    // -------------------------------------------------------------------------
    wire ch_frozen = cfg_cfo_freeze_en && in_ch_locked[st13b_ch];

    wire signed [15:0] next_fmax = ch_frozen ? st13b_cur_fmax :
        (!st13b_burst_active ? 16'sd5600 :
         (!st13b_cfo_upd_ok  ? st13b_cur_fmax :
            (st13b_max_up ? (st13b_cur_fmax + st13b_step_max) : (st13b_cur_fmax - st13b_step_max))));

    wire signed [15:0] next_fmin = ch_frozen ? st13b_cur_fmin :
        (!st13b_burst_active ? -16'sd5600 :
         (!st13b_cfo_upd_ok  ? st13b_cur_fmin :
            (st13b_min_dn ? (st13b_cur_fmin - st13b_step_min) : (st13b_cur_fmin + st13b_step_min))));

    wire [16:0] next_noise = (!ch_frozen && !st13b_burst_active) ?
        (st13b_noise_gt ? (st13b_cur_noise - st13b_step_noise) : (st13b_cur_noise + st13b_step_noise)) :
        st13b_cur_noise;

    always @(posedge clk) begin
        if (st13b_vld) begin
            fmax_mem[st13b_ch]       <= next_fmax;
            fmin_mem[st13b_ch]       <= next_fmin;
            noise_mem[st13b_ch]      <= next_noise;
            burst_cnt_mem[st13b_ch]  <= st13b_next_bcnt;
            last_env_mem_l[st13b_ch] <= st13b_env;
            last_env_mem_r[st13b_ch] <= st13b_env;
        end
    end

    // Pre-compute physical neighbor channel indices in Stage 13C (0 combinational logic before RAMD64E in Stage 14)
    localparam integer HALF_CH = NUM_CH / 2;
    wire [CH_W-1:0] half_ch_w   = HALF_CH[CH_W-1:0];
    wire [CH_W-1:0] last_ch_w   = NUM_CH - 1;
    wire            s13c_has_l  = (st13b_ch != half_ch_w);
    wire            s13c_has_r  = (st13b_ch != (half_ch_w - {{(CH_W-1){1'b0}}, 1'b1}));
    wire [CH_W-1:0] s13c_left   = (st13b_ch == {CH_W{1'b0}}) ? last_ch_w : (st13b_ch - {{(CH_W-1){1'b0}}, 1'b1});
    wire [CH_W-1:0] s13c_right  = (st13b_ch == last_ch_w) ? {CH_W{1'b0}} : (st13b_ch + {{(CH_W-1){1'b0}}, 1'b1});

    // Pipeline register before final dphi-CFO subtraction & neighbor peak check
    reg               st14_vld;
    reg  [CH_W-1:0]   st14_ch;
    reg signed [15:0] st14_dphi_raw;
    reg signed [15:0] st14_cfo;
    reg        [16:0] st14_env;
    reg        [16:0] st14_noise;
    reg signed [15:0] st14_phi;
    reg               st14_snr_ok;
    reg               st14_has_left;
    reg               st14_has_right;
    reg  [CH_W-1:0]   st14_left_ch;
    reg  [CH_W-1:0]   st14_right_ch;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st14_vld       <= 1'b0;
            st14_ch        <= {CH_W{1'b0}};
            st14_dphi_raw  <= 16'sd0;
            st14_cfo       <= 16'sd0;
            st14_env       <= 17'd0;
            st14_noise     <= 17'd0;
            st14_phi       <= 16'sd0;
            st14_snr_ok    <= 1'b0;
            st14_has_left  <= 1'b0;
            st14_has_right <= 1'b0;
            st14_left_ch   <= {CH_W{1'b0}};
            st14_right_ch  <= {CH_W{1'b0}};
        end else begin
            st14_vld       <= st13b_vld;
            st14_ch        <= st13b_ch;
            st14_dphi_raw  <= st13b_dphi_raw;
            st14_cfo       <= st13b_cfo;
            st14_env       <= st13b_env;
            st14_noise     <= st13b_cur_noise;
            st14_phi       <= st13b_phi;
            st14_snr_ok    <= st13b_snr_ok;
            st14_has_left  <= s13c_has_l;
            st14_has_right <= s13c_has_r;
            st14_left_ch   <= s13c_left;
            st14_right_ch  <= s13c_right;
        end
    end

    // Adjacent-channel peak suppression (parallel 17-bit compares eliminate cascaded max_neigh comparator)
    wire [16:0] left_env   = st14_has_left  ? last_env_mem_l[st14_left_ch]  : 17'd0;
    wire [16:0] right_env  = st14_has_right ? last_env_mem_r[st14_right_ch] : 17'd0;
    wire [16:0] left_thr   = (cfg_adj_suppress_mode == 2'd1) ? {1'b0, left_env[16:1]}  : {2'b00, left_env[16:2]};
    wire [16:0] right_thr  = (cfg_adj_suppress_mode == 2'd1) ? {1'b0, right_env[16:1]} : {2'b00, right_env[16:2]};
    wire        adj_ok_s14 = (cfg_adj_suppress_mode == 2'd0) ||
                             ((st14_env >= left_thr) && (st14_env >= right_thr));

    // -------------------------------------------------------------------------
    // Stage 14: CFO subtraction, overflow saturation, and hard bit decision
    // -------------------------------------------------------------------------
    wire signed [16:0] dphi_sub = $signed({st14_dphi_raw[15], st14_dphi_raw}) - $signed({st14_cfo[15], st14_cfo});
    wire signed [15:0] dphi_corr_sat = (dphi_sub[16:15] == 2'b01) ?  16'sd32767 :
                                       (dphi_sub[16:15] == 2'b10) ? -16'sd32768 : dphi_sub[15:0];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            out_valid     <= 1'b0;
            out_ch_idx    <= {CH_W{1'b0}};
            out_bit       <= 1'b0;
            out_dphi_corr <= 16'sd0;
            out_cfo       <= 16'sd0;
            out_env       <= 17'd0;
            out_noise     <= 17'd0;
            out_phi       <= 16'sd0;
            out_i         <= 16'sd0;
            out_q         <= 16'sd0;
            out_snr_ok    <= 1'b0;
            out_adj_ok    <= 1'b1;
        end else begin
            out_valid     <= st14_vld;
            out_ch_idx    <= st14_ch;
            out_dphi_corr <= dphi_corr_sat;
            out_bit       <= ~dphi_corr_sat[15]; // 1 if >= 0 else 0
            out_cfo       <= st14_cfo;
            out_env       <= st14_env;
            out_noise     <= st14_noise;
            out_phi       <= st14_phi;
            out_i         <= $signed(iq_pipe[15][31:16]);
            out_q         <= $signed(iq_pipe[15][15:0]);
            out_snr_ok    <= st14_snr_ok;
            out_adj_ok    <= adj_ok_s14;
        end
    end

endmodule
