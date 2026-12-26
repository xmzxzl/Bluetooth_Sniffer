/*******************************************************************************
 * File: pfb_hop_tracker.c
 * Description:
 *   ANTSDR-E310 Single-Board Classic Bluetooth BR/EDR Real-Time Frequency
 *   Hopping Tracker (Stage 5D).
 ******************************************************************************/
#include "pfb_hop_tracker.h"
#include "pfb_bt_fast_decode.h"
#include <stdio.h>
#include <string.h>

#ifndef PFB_HOP_HOST_TEST
#include "xil_io.h"
#include "pfb_sniffer_s5.h"
#include "ad9361.h"
#include "no_os_delay.h"
#endif

#define PFBR_MAGIC_U32  0x50464252U /* "PFBR" */
#define PFBS_MAGIC_U32  0x50464253U /* "PFBS" */
#define BT_SLOT_NS      625000ULL
#define HOP_LEAD_NS     480000ULL   /* Switch 145 us before next 625 us slot */

/* Standard 79-channel even/odd bank order (Core Spec Vol 2 Part B Section 2.6) */
static const uint8_t s_bank79[79] = {
     0,  2,  4,  6,  8, 10, 12, 14, 16, 18,
    20, 22, 24, 26, 28, 30, 32, 34, 36, 38,
    40, 42, 44, 46, 48, 50, 52, 54, 56, 58,
    60, 62, 64, 66, 68, 70, 72, 74, 76, 78,
     1,  3,  5,  7,  9, 11, 13, 15, 17, 19,
    21, 23, 25, 27, 29, 31, 33, 35, 37, 39,
    41, 43, 45, 47, 49, 51, 53, 55, 57, 59,
    61, 63, 65, 67, 69, 71, 73, 75, 77
};

static const pfb_hop_profile_t s_plan_48ch[2] = {
    { 2422U,  0U, 41U,  0U, 41U },
    { 2462U, 40U, 78U, 40U, 78U }
};

#define BUTTERFLY(z, p, c, a, b)                                     \
    do {                                                             \
        if (((((z) >> (a)) ^ ((z) >> (b))) & ((p) >> (c))) & 0x1U) { \
            (z) ^= ((1U << (a)) | (1U << (b)));                      \
        }                                                            \
    } while (0)

static uint32_t perm5_bt(uint32_t z, uint32_t p_ctrl)
{
    BUTTERFLY(z, p_ctrl, 13, 1, 2);
    BUTTERFLY(z, p_ctrl, 12, 0, 3);
    BUTTERFLY(z, p_ctrl, 11, 1, 3);
    BUTTERFLY(z, p_ctrl, 10, 2, 4);
    BUTTERFLY(z, p_ctrl,  9, 0, 3);
    BUTTERFLY(z, p_ctrl,  8, 1, 4);
    BUTTERFLY(z, p_ctrl,  7, 3, 4);
    BUTTERFLY(z, p_ctrl,  6, 0, 2);
    BUTTERFLY(z, p_ctrl,  5, 1, 3);
    BUTTERFLY(z, p_ctrl,  4, 0, 4);
    BUTTERFLY(z, p_ctrl,  3, 3, 4);
    BUTTERFLY(z, p_ctrl,  2, 1, 2);
    BUTTERFLY(z, p_ctrl,  1, 2, 3);
    BUTTERFLY(z, p_ctrl,  0, 0, 1);
    return z & 0x1FU;
}

uint8_t pfb_hop_build_used_bank(const uint8_t afh_bitmap[10], uint8_t used_bank[79])
{
    uint8_t cnt = 0U;
    uint8_t i;
    for (i = 0U; i < 79U; i++) {
        uint8_t ch = s_bank79[i];
        if ((afh_bitmap[ch >> 3] >> (ch & 7U)) & 1U) {
            used_bank[cnt++] = ch;
        }
    }
    return cnt;
}

uint8_t bt_hop_connection_c(uint32_t uap_lap,
                            uint32_t clk27_1,
                            uint8_t afh_en,
                            const uint8_t afh_bitmap[10],
                            const uint8_t used_bank[79],
                            uint8_t used_cnt)
{
    uint32_t clk1     = afh_en ? 0U : (clk27_1 & 1U);
    uint32_t clk6_2   = (clk27_1 >> 1) & 0x1FU;
    uint32_t clk15_7  = (clk27_1 >> 6) & 0x1FFU;
    uint32_t clk20_16 = (clk27_1 >> 15) & 0x1FU;
    uint32_t clk25_21 = (clk27_1 >> 20) & 0x1FU;
    uint32_t clk27_7  = (clk27_1 >> 6) & 0x1FFFFFU;

    uint32_t a_val = ((uap_lap >> 23) & 0x1FU) ^ clk25_21;
    uint32_t b_val = (uap_lap >> 19) & 0x0FU;
    uint32_t c_addr = (((uap_lap >> 8) & 1U) << 4)
                    | (((uap_lap >> 6) & 1U) << 3)
                    | (((uap_lap >> 4) & 1U) << 2)
                    | (((uap_lap >> 2) & 1U) << 1)
                    | ((uap_lap >> 0) & 1U);
    uint32_t c_val = c_addr ^ clk20_16;
    uint32_t d_val = ((uap_lap >> 10) & 0x1FFU) ^ clk15_7;
    uint32_t e_val = (((uap_lap >> 13) & 1U) << 6)
                   | (((uap_lap >> 11) & 1U) << 5)
                   | (((uap_lap >>  9) & 1U) << 4)
                   | (((uap_lap >>  7) & 1U) << 3)
                   | (((uap_lap >>  5) & 1U) << 2)
                   | (((uap_lap >>  3) & 1U) << 1)
                   | ((uap_lap >>  1) & 1U);
    uint32_t f_val = (16U * clk27_7) % 79U;
    uint32_t x_val = clk6_2;
    uint32_t y1    = clk1;
    uint32_t y2    = clk1 ? 32U : 0U;

    uint32_t s1     = (x_val + a_val) & 0x1FU;
    uint32_t s2     = s1 ^ b_val;
    uint32_t c_eff  = y1 ? (c_val ^ 0x1FU) : c_val;
    uint32_t p_ctrl = (c_eff << 9) | d_val;
    uint32_t z      = perm5_bt(s2, p_ctrl);
    uint32_t idx79  = (z + e_val + f_val + y2) % 79U;
    uint8_t  ch     = s_bank79[idx79];

    if (!afh_en || used_cnt == 0U || afh_bitmap == NULL || used_bank == NULL) {
        return ch;
    }
    if ((afh_bitmap[ch >> 3] >> (ch & 7U)) & 1U) {
        return ch;
    }
    {
        uint32_t f_prime = (16U * clk27_7) % (uint32_t)used_cnt;
        uint32_t idx_u   = (z + e_val + f_prime + y2) % (uint32_t)used_cnt;
        return used_bank[idx_u];
    }
}

uint8_t pfb_hop_select_profile_plan(pfb_hop_plan_t plan, uint8_t cur_prof, uint8_t rf_ch)
{
    const pfb_hop_profile_t *profs = s_plan_48ch;
    uint8_t num_profs = 2U;
    (void)plan;
    uint8_t best = 0U;
    uint32_t best_dist = 1000U;
    uint8_t p;

    if (cur_prof < num_profs) {
        if (rf_ch >= profs[cur_prof].hyst_min && rf_ch <= profs[cur_prof].hyst_max) {
            return cur_prof;
        }
    }

    for (p = 0U; p < num_profs; p++) {
        int32_t center = (int32_t)profs[p].lo_mhz - 2402;
        int32_t diff   = (int32_t)rf_ch - center;
        uint32_t dist  = (diff < 0) ? (uint32_t)(-diff) : (uint32_t)diff;
        if (dist < best_dist) {
            best_dist = dist;
            best = p;
        }
    }
    return best;
}

/* -------------------------------------------------------------------------- */
/* Hardware Fast-Lock Tracker State                                           */
/* -------------------------------------------------------------------------- */
static struct {
    struct ad9361_rf_phy *phy;
    pfb_hop_plan_t        plan;
    const pfb_hop_profile_t *profs;
    uint8_t               num_profs;
    uint8_t               initialized;
    uint8_t               pl_hw;
    uint8_t               pin_shift;
    uint8_t               focus_target;
    uint8_t               pair_only;
    uint32_t              pair_lap_a;
    uint32_t              pair_lap_b;
    uint8_t               pair_saved;
    uint8_t               saved_br_mask;
    uint8_t               saved_ctrl;
    uint32_t              saved_lap[2];
    uint32_t              page_uap_lap_a;
    uint32_t              page_uap_lap_b;
    uint8_t               page_hold_ms;
    uint8_t               user_mode_set;
    uint8_t               user_ble_en;
    uint8_t               user_br_en;
    uint8_t               user_edr_en;
    pfb_hop_mode_t        mode;
    uint8_t               cur_prof;

    /* Sweep state */
    uint32_t              sweep_dwell_ns;
    uint64_t              sweep_last_ns;

    /* Track state */
    uint32_t              target_lap;
    uint8_t               target_uap;
    uint32_t              uap_lap;
    uint32_t              clk27_anchor;
    uint64_t              ts_anchor_ns;
    uint32_t              last_sched_slot;

    uint8_t               afh_en;
    uint8_t               afh_map[10];
    uint8_t               used_bank[79];
    uint8_t               used_cnt;

    uint8_t               afh_pending;
    uint8_t               afh_pend_en;
    uint8_t               afh_pend_map[10];
    uint32_t              afh_instant;

    /* Telemetry counters */
    uint32_t              hop_switches;
    uint32_t              hop_stays;
    uint32_t              track_rx_pkts;
    uint32_t              track_ch_hits;
    uint32_t              sync_adjusts;

    /* Split-safe DMA header & fast-decode payload accumulator */
    uint8_t               hdr_buf[32];
    uint32_t              hdr_pos;
    uint32_t              skip_bytes;
    uint8_t               pay_buf[1408];
    uint32_t              pay_pos;
    uint32_t              pay_need;
    uint32_t              pay_raw_len;
    uint8_t               pay_active;

    /* Autonomous PS fast-reaction hop state */
    uint8_t               auto_hop_en;
    uint8_t               pair_uap_a;
    uint8_t               pair_uap_b;
    uint8_t               pair_uap_a_valid;
    uint8_t               pair_uap_b_valid;
    uint32_t              page_dwell_ms;
    uint64_t              last_target_rx_ns;
    pfb_hop_evt_cb_t      evt_cb;
    void                 *evt_user;

    /* Cached AFH maps per peer (0=A, 1=B; up to 4 maps each) */
    uint8_t               afh_cache[2][4][10];
    uint8_t               afh_cache_cnt[2];

    /* Same-channel AFH activation detector & recent even-slot ring */
    uint32_t              last_even_clk;
    uint8_t               last_even_ch;
    uint8_t               last_even_valid;
    uint8_t               same_ch_streak;
    uint32_t              recent_even_clk[12];
    uint8_t               recent_even_ch[12];
    uint8_t               recent_even_n;
    uint8_t               recent_even_wr;

    /* Pending Role-Switch FHS hint (snaps exact CLK1 + slot phase on 1st new-Master pkt) */
    uint8_t               rsw_hint_valid;
    uint32_t              rsw_hint_lap;
    uint8_t               rsw_hint_uap;
    uint32_t              rsw_hint_clk27_1;
    uint64_t              rsw_hint_ts_ns;
    uint8_t               rsw_hint_lt;

    /* Paging ID burst preempt detector (catches peer-LAP Paging while tracking TWS/idle link) */
    uint64_t              page_id_win_ns;
    uint8_t               page_id_cnt;

    /* Per-peer 28-bit CLKN anchors & measured crystal PPM (0=A, 1=B) */
    uint8_t               peer_clk_valid[2];
    uint32_t              peer_clk27_anchor[2];
    uint64_t              peer_ts_anchor_ns[2];
    int16_t               peer_ppm_q12[2];

    /* 2-packet confirmation for wide-drift (> +/-2 slots) PAGE_WATCH BASIC-79 relock */
    uint8_t               pw_wide_valid;
    uint8_t               pw_wide_pidx;
    int8_t                pw_wide_off;
    uint64_t              pw_wide_ts_ns;
} s_hop;

static void hop_emit_evt(const char *line)
{
    if (s_hop.evt_cb && line) {
        s_hop.evt_cb(line, s_hop.evt_user);
    }
}

static void hop_format_map_hex(const uint8_t map10[10], char out21[21])
{
    static const char k_hex[] = "0123456789ABCDEF";
    int i;
    for (i = 0; i < 10; i++) {
        out21[i * 2]     = k_hex[(map10[i] >> 4) & 0x0FU];
        out21[i * 2 + 1] = k_hex[map10[i] & 0x0FU];
    }
    out21[20] = '\0';
}

static int hop_peer_index(uint32_t lap)
{
    uint32_t l24 = lap & 0xFFFFFFU;
    if (s_hop.pair_lap_a != 0U && l24 == s_hop.pair_lap_a) {
        return 0;
    }
    if (s_hop.pair_lap_b != 0U && l24 == s_hop.pair_lap_b) {
        return 1;
    }
    return -1;
}

static void hop_remember_afh_map(uint32_t lap, const uint8_t map10[10])
{
    uint8_t bank[79];
    uint8_t cnt;
    int pidx = hop_peer_index(lap);
    uint8_t i, n;
    if (pidx < 0 || !map10) {
        return;
    }
    cnt = pfb_hop_build_used_bank(map10, bank);
    if (cnt < 20U || cnt > 78U) {
        return;
    }
    n = s_hop.afh_cache_cnt[pidx];
    for (i = 0U; i < n; i++) {
        if (memcmp(s_hop.afh_cache[pidx][i], map10, 10U) == 0) {
            if (i > 0U) {
                uint8_t tmp[10];
                memcpy(tmp, s_hop.afh_cache[pidx][i], 10U);
                memmove(&s_hop.afh_cache[pidx][1], &s_hop.afh_cache[pidx][0], (size_t)i * 10U);
                memcpy(s_hop.afh_cache[pidx][0], tmp, 10U);
            }
            return;
        }
    }
    if (n < 4U) {
        if (n > 0U) {
            memmove(&s_hop.afh_cache[pidx][1], &s_hop.afh_cache[pidx][0], (size_t)n * 10U);
        }
        s_hop.afh_cache_cnt[pidx] = (uint8_t)(n + 1U);
    } else {
        memmove(&s_hop.afh_cache[pidx][1], &s_hop.afh_cache[pidx][0], 30U);
    }
    memcpy(s_hop.afh_cache[pidx][0], map10, 10U);
    s_hop.afh_cache[pidx][0][9] &= 0x7FU;
}

static void hop_reset_auto_obs(void)
{
    s_hop.last_even_valid = 0U;
    s_hop.same_ch_streak  = 0U;
    s_hop.recent_even_n   = 0U;
    s_hop.recent_even_wr  = 0U;
    s_hop.page_id_win_ns  = 0ULL;
    s_hop.page_id_cnt     = 0U;
    s_hop.pw_wide_valid   = 0U;
}

static uint32_t hop_predict_peer_clk(int pidx, uint64_t now_ns)
{
    uint64_t dt_ns;
    int64_t  corr_ns;
    int64_t  eff_ns;
    uint64_t dt_slots;
    if (pidx < 0 || pidx > 1 || !s_hop.peer_clk_valid[pidx] || now_ns < s_hop.peer_ts_anchor_ns[pidx]) {
        return 0U;
    }
    dt_ns = now_ns - s_hop.peer_ts_anchor_ns[pidx];
    /* stat_ppm_q12 < 0 means peer crystal is faster than local clock -> peer advances MORE slots */
    corr_ns = ((int64_t)(dt_ns / 1000ULL) * (-(int64_t)s_hop.peer_ppm_q12[pidx])) / 320000LL;
    eff_ns  = (int64_t)dt_ns + corr_ns;
    if (eff_ns < 0LL) {
        eff_ns = 0LL;
    }
    dt_slots = ((uint64_t)eff_ns + (BT_SLOT_NS / 2ULL)) / BT_SLOT_NS;
    return (s_hop.peer_clk27_anchor[pidx] + (uint32_t)dt_slots) & 0x07FFFFFFU;
}

static void hop_snapshot_active_ppm(void)
{
#ifndef PFB_HOP_HOST_TEST
    if (s_hop.mode == PFB_HOP_MODE_TRACK && s_hop.pl_hw && sniffer_s5_has_snf10_dsp()) {
        int pidx = hop_peer_index(s_hop.target_lap);
        if (pidx >= 0) {
            uint32_t dstat = sniffer_s5_get_dsp_stat();
            int16_t  ppm   = (int16_t)(dstat & 0xFFFFU);
            if (ppm != 0 && ppm >= -32000 && ppm <= 32000) {
                s_hop.peer_ppm_q12[pidx] = ppm;
            }
        }
    }
#endif
}

static void hop_auto_enter_page_watch(uint64_t now_ns)
{
    uint32_t ul_a = s_hop.page_uap_lap_a
                  ? s_hop.page_uap_lap_a
                  : ((((uint32_t)s_hop.pair_uap_a & 0x0FU) << 24) | s_hop.pair_lap_a);
    uint32_t ul_b = s_hop.page_uap_lap_b
                  ? s_hop.page_uap_lap_b
                  : ((((uint32_t)s_hop.pair_uap_b & 0x0FU) << 24) | s_hop.pair_lap_b);
    uint32_t dw   = s_hop.page_dwell_ms ? s_hop.page_dwell_ms : 5U;
    uint8_t  hd   = s_hop.page_hold_ms  ? s_hop.page_hold_ms  : 25U;
    uint8_t  va = 0U, ca = 0U, vb = 0U, cb = 0U;
    uint16_t pa = 0U, pb = 0U;
    char evt[96];

    hop_snapshot_active_ppm();

    if (s_hop.peer_clk_valid[0] && now_ns >= s_hop.peer_ts_anchor_ns[0]) {
        uint32_t clk_est = hop_predict_peer_clk(0, now_ns);
        va = 1U;
        ca = (uint8_t)((clk_est >> 11) & 0x1FU);
        pa = (uint16_t)(clk_est & 0x7FFU);
    }
    if (s_hop.peer_clk_valid[1] && now_ns >= s_hop.peer_ts_anchor_ns[1]) {
        uint32_t clk_est = hop_predict_peer_clk(1, now_ns);
        vb = 1U;
        cb = (uint8_t)((clk_est >> 11) & 0x1FU);
        pb = (uint16_t)(clk_est & 0x7FFU);
    }

    s_hop.rsw_hint_valid = 0U;
    pfb_hop_start_page_watch_ex(ul_a, ul_b, va, ca, vb, cb, dw, hd, pa, pb);
    snprintf(evt, sizeof(evt), "EVT HOP PAGE %07lX %07lX",
             (unsigned long)(ul_a & 0x0FFFFFFFUL),
             (unsigned long)(ul_b & 0x0FFFFFFFUL));
    hop_emit_evt(evt);
}

static inline uint32_t rd_u32_le_c(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_u64_le_c(const uint8_t *p)
{
    return (uint64_t)rd_u32_le_c(p) | (((uint64_t)rd_u32_le_c(p + 4)) << 32);
}

#ifndef PFB_HOP_HOST_TEST
static uint32_t pl_build_hop_ctrl(uint8_t hop_en,
                                  uint8_t pin_en,
                                  uint8_t afh_en,
                                  uint8_t pin_shift,
                                  uint8_t sweep_en,
                                  uint8_t drift_en,
                                  uint8_t holdoff_en,
                                  uint8_t target_only,
                                  uint8_t force_prof)
{
    return ((55U & 0xFFU) << 24)
         | ((32U & 0xFFU) << 16)
         | (((uint32_t)(force_prof & 7U)) << 8)
         | ((target_only ? 1U : 0U) << 7)
         | ((holdoff_en  ? 1U : 0U) << 6)
         | ((drift_en    ? 1U : 0U) << 5)
         | ((sweep_en    ? 1U : 0U) << 4)
         | ((pin_shift   ? 1U : 0U) << 3)
         | ((afh_en      ? 1U : 0U) << 2)
         | ((pin_en      ? 1U : 0U) << 1)
         | (hop_en       ? 1U : 0U);
}

static void pl_write_afh_map(uint32_t base_reg, const uint8_t afh_map[10], uint8_t used_cnt)
{
    uint32_t w0 = 0xFFFFFFFFU, w1 = 0xFFFFFFFFU, w2 = 0x00007FFFU;
    if (afh_map) {
        w0 = (uint32_t)afh_map[0]
           | ((uint32_t)afh_map[1] << 8)
           | ((uint32_t)afh_map[2] << 16)
           | ((uint32_t)afh_map[3] << 24);
        w1 = (uint32_t)afh_map[4]
           | ((uint32_t)afh_map[5] << 8)
           | ((uint32_t)afh_map[6] << 16)
           | ((uint32_t)afh_map[7] << 24);
        w2 = (uint32_t)afh_map[8]
           | (((uint32_t)(afh_map[9] & 0x7FU)) << 8);
    }
    w2 |= (((uint32_t)(used_cnt & 0x7FU)) << 16);
    Xil_Out32(PFB_SNIFFER_BASEADDR + base_reg + 0U, w0);
    Xil_Out32(PFB_SNIFFER_BASEADDR + base_reg + 4U, w1);
    Xil_Out32(PFB_SNIFFER_BASEADDR + base_reg + 8U, w2);
}

static void pl_write_page_ctrl(uint8_t watch_en,
                               uint8_t clk_valid_mask,
                               uint8_t clk_a,
                               uint8_t clk_b,
                               uint8_t hold_ms)
{
    uint32_t v;
    if (!sniffer_s5_has_page_watch()) {
        return;
    }
    v = (watch_en ? 1U : 0U)
      | ((s_hop.pair_only ? 1U : 0U) << 1)
      | (((uint32_t)(clk_valid_mask & 0x03U)) << 2)
      | (((uint32_t)(clk_a & 0x1FU)) << 4)
      | (((uint32_t)(clk_b & 0x1FU)) << 9)
      | (((uint32_t)(hold_ms ? hold_ms : 25U)) << 16)
      | (1U << 24);
    Xil_Out32(PFB_SNIFFER_BASEADDR + SNF9_REG_HOP_PAGE_CTRL, v);
}

static void pl_set_sniffer_mode(uint8_t ble_en, uint8_t br_en, uint8_t edr_phase_en)
{
    uint32_t ctrl = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
    uint8_t eff_ble = s_hop.pair_only ? 0U : (ble_en ? 1U : 0U);
    uint8_t eff_br  = s_hop.pair_only ? 1U : (br_en  ? 1U : 0U);
    if (s_hop.pair_only) {
        ctrl &= ~((1U << 6) | (1U << 7));
    }
    ctrl = (ctrl & ~0x07U)
         | ((edr_phase_en ? 1U : 0U) << 2)
         | (eff_br << 1)
         | eff_ble;
    Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL, ctrl);
    Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_AA_ENABLE, eff_ble ? 0x01U : 0x00U);
}

/* Snapshot once, before PAIR/PAGE overwrites slots. Repeated PAGE after
 * TRACK must not turn the temporary mask into the restore point. */
static void pl_save_pair_state(void)
{
    if (s_hop.initialized && !s_hop.pair_saved) {
        s_hop.saved_br_mask = (uint8_t)Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_BR_ENABLE);
        s_hop.saved_ctrl = (uint8_t)Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
        s_hop.saved_lap[0] = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_BR_LAP(2));
        s_hop.saved_lap[1] = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_BR_LAP(3));
        s_hop.pair_saved = 1U;
    }
}

static void pl_restore_pair_state(void)
{
    uint8_t slot;
    uint32_t ctrl;
    if (!s_hop.pair_saved) {
        return;
    }
    for (slot = 2U; slot <= 3U; ++slot) {
        if (s_hop.saved_br_mask & (1U << slot)) {
            sniffer_s5_set_br_lap(slot, s_hop.saved_lap[slot - 2U], 1U);
        }
    }
    sniffer_s5_set_br_slot_mask(s_hop.saved_br_mask);
    if (s_hop.pair_only) {
        /* Undo forced BLE/BR, promiscuous and 2M bits, preserving LO/max_err. */
        ctrl = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
        ctrl = (ctrl & ~0xC7U) | (s_hop.saved_ctrl & 0xC7U);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL, ctrl);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_AA_ENABLE, ctrl & 1U);
    }
    s_hop.pair_saved = 0U;
}
#endif

static void hop_switch_profile(uint8_t prof)
{
    if (!s_hop.initialized || prof >= s_hop.num_profs) {
        return;
    }
    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 0U, 1U, 1U, 0U, prof));
#endif
        s_hop.cur_prof = prof;
        return;
    }
    if (prof == s_hop.cur_prof) {
        return;
    }
#ifndef PFB_HOP_HOST_TEST
    ad9361_rx_fastlock_recall(s_hop.phy, (uint32_t)prof);
    {
        uint32_t ctrl = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
        ctrl = (ctrl & 0xFF0000FFU) | (((uint32_t)s_hop.profs[prof].lo_mhz) << 8);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL, ctrl);
    }
#endif
    s_hop.cur_prof = prof;
}

int32_t pfb_hop_init(struct ad9361_rf_phy *phy, pfb_hop_plan_t plan)
{
    uint8_t p;
    memset(&s_hop, 0, sizeof(s_hop));
    s_hop.phy       = phy;
    s_hop.plan      = plan;
    s_hop.profs     = s_plan_48ch;
    s_hop.num_profs = 2U;
    s_hop.mode      = PFB_HOP_MODE_FIXED;
    s_hop.cur_prof  = 0U;
    s_hop.pin_shift = 1U;
    s_hop.last_sched_slot = 0xFFFFFFFFU;

#ifndef PFB_HOP_HOST_TEST
    if (!phy) {
        return -1;
    }
    s_hop.pl_hw = sniffer_s5_has_pl_hop();
    if (s_hop.pl_hw) {
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 0U, 0U, 1U, 0U, 1U, 1U, 0U, 0U));
    }
    for (p = 0U; p < s_hop.num_profs; p++) {
        uint64_t lo_hz = (uint64_t)s_hop.profs[p].lo_mhz * 1000000ULL;
        int32_t st = ad9361_set_rx_lo_freq(phy, lo_hz);
        if (st < 0) {
            printf("[HOP][ERROR] ad9361_set_rx_lo_freq(%u MHz) failed: %ld\r\n",
                   (unsigned)s_hop.profs[p].lo_mhz, (long)st);
            return st;
        }
        st = ad9361_rx_fastlock_store(phy, (uint32_t)p);
        if (st < 0) {
            printf("[HOP][ERROR] ad9361_rx_fastlock_store(p=%u) failed: %ld\r\n",
                   (unsigned)p, (long)st);
            return st;
        }
    }
    if (s_hop.pl_hw) {
        uint8_t prof0_vals[16], prof1_vals[16];
        int32_t int0, int1, lk0, lk1;

        ad9361_rx_fastlock_save(phy, 0U, prof0_vals);
        ad9361_rx_fastlock_save(phy, 1U, prof1_vals);
        /* Avoid AD9361 silicon lockup when two profiles share identical ALC word */
        if ((prof0_vals[15] >> 1) == (prof1_vals[15] >> 1)) {
            prof1_vals[15] ^= 0x02U;
            ad9361_rx_fastlock_load(phy, 1U, prof1_vals);
        }
        printf("[HOP-PL] Fast-Lock ALC words: p0=0x%02X p1=0x%02X\r\n",
               (unsigned)prof0_vals[15], (unsigned)prof1_vals[15]);

        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_LO_PROFS,
                  ((uint32_t)s_hop.profs[1].lo_mhz << 16) | (uint32_t)s_hop.profs[0].lo_mhz);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_HYST,
                  (250U << 16) | ((uint32_t)s_hop.profs[1].hyst_min << 8) | (uint32_t)s_hop.profs[0].hyst_max);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 0U, 1U, 1U, 0U, 0U));
        no_os_udelay(50U);

        ad9361_rx_fastlock_recall(phy, 0U);
        no_os_udelay(200U);
        int0 = ad9361_spi_read(phy->spi, REG_RX_INTEGER_BYTE_0);
        lk0  = ad9361_spi_read(phy->spi, REG_RX_CP_OVERRANGE_VCO_LOCK);

        /* Toggle profile 0 -> 1 via PL pin mux and verify CTRL_IN response */
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 0U, 1U, 1U, 0U, 1U));
        no_os_udelay(200U);
        int1 = ad9361_spi_read(phy->spi, REG_RX_INTEGER_BYTE_0);
        lk1  = ad9361_spi_read(phy->spi, REG_RX_CP_OVERRANGE_VCO_LOCK);

        if (int1 == int0) {
            /* Auto-probe legacy CTRL_IN[2:0] mapping if CTRL_IN[3:1] gave no change */
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                      pl_build_hop_ctrl(0U, 1U, 0U, 0U, 0U, 1U, 1U, 0U, 1U));
            no_os_udelay(200U);
            int32_t int1_s0 = ad9361_spi_read(phy->spi, REG_RX_INTEGER_BYTE_0);
            if (int1_s0 != int0) {
                s_hop.pin_shift = 0U;
                int1 = int1_s0;
                lk1  = ad9361_spi_read(phy->spi, REG_RX_CP_OVERRANGE_VCO_LOCK);
            }
        }
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 0U, 1U, 1U, 0U, 0U));
        no_os_udelay(200U);

        printf("[HOP-PL] Pin-Control self-test %s (shift=%u CTRL_IN[%s]): int0=0x%02X->0x%02X vco_lock=0x%02X->0x%02X\r\n",
               ((lk1 & 0x02) != 0) ? "PASS" : "WARN",
               (unsigned)s_hop.pin_shift,
               s_hop.pin_shift ? "3:1" : "2:0",
               (unsigned)(int0 & 0xFF), (unsigned)(int1 & 0xFF),
               (unsigned)(lk0 & 0xFF),  (unsigned)(lk1 & 0xFF));
    } else {
        ad9361_rx_fastlock_recall(phy, 0U);
    }
    {
        uint32_t ctrl = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
        ctrl = (ctrl & 0xFF0000FFU) | (((uint32_t)s_hop.profs[0].lo_mhz) << 8);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL, ctrl);
    }
#else
    (void)p;
#endif
    s_hop.initialized = 1U;
    printf("[HOP] AD9361 Fast-Lock calibrated %u profiles (", (unsigned)s_hop.num_profs);
    for (p = 0U; p < s_hop.num_profs; p++) {
        printf("%s%u", (p > 0U) ? "/" : "", (unsigned)s_hop.profs[p].lo_mhz);
    }
    printf(" MHz), active=Profile 0.\r\n");
    return 0;
}

int32_t pfb_hop_set_fixed_profile(uint8_t prof)
{
    if (!s_hop.initialized || prof >= s_hop.num_profs) {
        return -1;
    }
    s_hop.mode = PFB_HOP_MODE_FIXED;
#ifndef PFB_HOP_HOST_TEST
    if (s_hop.pl_hw) {
        pl_write_page_ctrl(0U, 0U, 0U, 0U, s_hop.page_hold_ms ? s_hop.page_hold_ms : 25U);
    }
#endif
    hop_switch_profile(prof);
    return 0;
}

void pfb_hop_set_pair_scope(uint8_t pair_only, uint32_t lap_a, uint32_t lap_b)
{
#ifndef PFB_HOP_HOST_TEST
    if (!pair_only && (s_hop.pair_only || (!lap_a && !lap_b))) {
        pl_restore_pair_state();
    }
    if (pair_only || lap_a || lap_b) {
        pl_save_pair_state();
    }
#endif
    if ((lap_a & 0xFFFFFFU) != s_hop.pair_lap_a || (lap_b & 0xFFFFFFU) != s_hop.pair_lap_b) {
        s_hop.peer_clk_valid[0] = 0U;
        s_hop.peer_clk_valid[1] = 0U;
        s_hop.peer_ppm_q12[0]   = 0;
        s_hop.peer_ppm_q12[1]   = 0;
    }
    s_hop.pair_only  = pair_only ? 1U : 0U;
    s_hop.pair_lap_a = lap_a & 0xFFFFFFU;
    s_hop.pair_lap_b = lap_b & 0xFFFFFFU;
#ifndef PFB_HOP_HOST_TEST
    if (s_hop.initialized) {
        if (s_hop.pair_lap_a != 0U) {
            sniffer_s5_set_br_lap(2U, s_hop.pair_lap_a, 1U);
        }
        if (s_hop.pair_lap_b != 0U) {
            sniffer_s5_set_br_lap(3U, s_hop.pair_lap_b, 1U);
        }
        if (s_hop.pair_only) {
            sniffer_s5_set_br_slot_mask(0x0CU);
            pl_set_sniffer_mode(0U, 1U, s_hop.user_mode_set ? s_hop.user_edr_en : 1U);
        } else if (s_hop.pair_lap_a || s_hop.pair_lap_b) {
            sniffer_s5_set_br_slot_mask(0x0FU);
        }
        if (s_hop.pl_hw) {
            pl_write_page_ctrl((s_hop.mode == PFB_HOP_MODE_PAGE_WATCH) ? 1U : 0U,
                               0U, 0U, 0U,
                               s_hop.page_hold_ms ? s_hop.page_hold_ms : 25U);
        }
    }
#endif
}

uint8_t pfb_hop_is_pair_only(void)
{
    return s_hop.pair_only;
}

void pfb_hop_set_user_mode(uint8_t ble_en, uint8_t br_en, uint8_t edr_phase_en)
{
    s_hop.user_mode_set = 1U;
    s_hop.user_ble_en   = ble_en ? 1U : 0U;
    s_hop.user_br_en    = br_en ? 1U : 0U;
    s_hop.user_edr_en   = edr_phase_en ? 1U : 0U;
}

void pfb_hop_set_user_ctrl(uint8_t requested_ctrl)
{
    pfb_hop_set_user_mode(requested_ctrl & 1U, requested_ctrl & 2U, requested_ctrl & 4U);
    if (s_hop.pair_saved) {
        /* Preserve a MODE received during PAIR, including BLE 2M and promisc. */
        s_hop.saved_ctrl = requested_ctrl;
    }
}

void pfb_hop_start_sweep(uint32_t dwell_ms)
{
    if (!s_hop.initialized) {
        return;
    }
    if (dwell_ms < 2U) {
        dwell_ms = 2U;
    }
    s_hop.mode           = PFB_HOP_MODE_SWEEP;
    s_hop.sweep_dwell_ns = dwell_ms * 1000000ULL;
    s_hop.sweep_last_ns  = 0ULL;
    s_hop.hop_switches   = 0U;
    s_hop.hop_stays      = 0U;
    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        uint8_t sw_ble = s_hop.user_mode_set ? s_hop.user_ble_en : 1U;
        uint8_t sw_br  = s_hop.user_mode_set ? s_hop.user_br_en  : 1U;
        uint8_t sw_edr = s_hop.user_mode_set ? s_hop.user_edr_en
                                             : (uint8_t)((Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL) >> 2) & 1U);
        pl_write_page_ctrl(0U, 0U, 0U, 0U, s_hop.page_hold_ms ? s_hop.page_hold_ms : 25U);
        pl_set_sniffer_mode(sw_ble, sw_br, sw_edr);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_HYST,
                  ((dwell_ms & 0xFFFFU) << 16)
                | ((uint32_t)s_hop.profs[1].hyst_min << 8)
                | (uint32_t)s_hop.profs[0].hyst_max);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 1U, 1U, 1U, 0U, 0U));
#endif
    }
}

void pfb_hop_start_page_watch(uint32_t uap_lap_a,
                              uint32_t uap_lap_b,
                              uint8_t clk_a_valid,
                              uint8_t clk_a_5b,
                              uint8_t clk_b_valid,
                              uint8_t clk_b_5b,
                              uint32_t dwell_ms,
                              uint8_t hold_ms)
{
    pfb_hop_start_page_watch_ex(uap_lap_a, uap_lap_b, clk_a_valid, clk_a_5b,
                                clk_b_valid, clk_b_5b, dwell_ms, hold_ms, 0U, 0U);
}

void pfb_hop_start_page_watch_ex(uint32_t uap_lap_a, uint32_t uap_lap_b,
                                 uint8_t clk_a_valid, uint8_t clk_a_5b,
                                 uint8_t clk_b_valid, uint8_t clk_b_5b,
                                 uint32_t dwell_ms, uint8_t hold_ms,
                                 uint16_t phase_a, uint16_t phase_b)
{
    uint32_t lap_a = uap_lap_a & 0xFFFFFFU;
    uint32_t lap_b = uap_lap_b & 0xFFFFFFU;
    if (!s_hop.initialized || phase_a > 2047U || phase_b > 2047U) {
        return;
    }
    if (dwell_ms < 2U) {
        dwell_ms = 2U;
    }
    if (hold_ms == 0U) {
        hold_ms = 25U;
    }
    hop_snapshot_active_ppm();
    s_hop.pair_lap_a     = lap_a;
    s_hop.pair_lap_b     = lap_b;
    s_hop.page_uap_lap_a = uap_lap_a & 0x0FFFFFFFU;
    s_hop.page_uap_lap_b = uap_lap_b & 0x0FFFFFFFU;
    s_hop.page_dwell_ms  = dwell_ms;
    s_hop.page_hold_ms   = hold_ms;
    s_hop.target_lap     = lap_a;
    s_hop.target_uap     = (uint8_t)((uap_lap_a >> 24) & 0x0FU);
    s_hop.uap_lap        = s_hop.page_uap_lap_a;
    s_hop.sweep_dwell_ns = dwell_ms * 1000000ULL;
    s_hop.sweep_last_ns  = 0ULL;
    s_hop.afh_pending    = 0U;
    s_hop.mode           = PFB_HOP_MODE_PAGE_WATCH;
    hop_reset_auto_obs();

    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        uint8_t clk_valid_mask = (uint8_t)((clk_a_valid ? 1U : 0U) | (clk_b_valid ? 2U : 0U));
        uint8_t pw_ble = s_hop.pair_only ? 0U : (s_hop.user_mode_set ? s_hop.user_ble_en : 0U);
        uint8_t pw_br  = 1U;
        uint8_t pw_edr = s_hop.user_mode_set ? s_hop.user_edr_en : 1U;
        pl_save_pair_state();
        sniffer_s5_set_br_lap(2U, lap_a, 1U);
        sniffer_s5_set_br_lap(3U, lap_b, 1U);
        sniffer_s5_set_br_slot_mask(s_hop.pair_only ? 0x0CU : 0x0FU);
        pl_set_sniffer_mode(pw_ble, pw_br, pw_edr);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_UAP_LAP, s_hop.page_uap_lap_a);
        if (sniffer_s5_has_page_watch()) {
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF9_REG_HOP_PAGE_PEER, s_hop.page_uap_lap_b);
        }
        if (sniffer_s5_has_snf10_dsp()) {
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF10_REG_HOP_PAGE_PHASE,
                      ((uint32_t)phase_b << 16) | phase_a);
        }
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_HYST,
                  ((dwell_ms & 0xFFFFU) << 16)
                | ((uint32_t)s_hop.profs[1].hyst_min << 8)
                | (uint32_t)s_hop.profs[0].hyst_max);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(0U, 1U, 0U, s_hop.pin_shift, 1U, 1U, 1U, 0U, 0U));
        pl_write_page_ctrl(1U, clk_valid_mask, clk_a_5b, clk_b_5b, hold_ms);
        printf("[HOP-PAGE] Dual-MAC Page Watch ARMED: A=%07lX(v=%u c=%u) B=%07lX(v=%u c=%u) dwell=%lums hold=%ums pair_only=%u\r\n",
               (unsigned long)s_hop.page_uap_lap_a, (unsigned)clk_a_valid, (unsigned)(clk_a_5b & 0x1FU),
               (unsigned long)s_hop.page_uap_lap_b, (unsigned)clk_b_valid, (unsigned)(clk_b_5b & 0x1FU),
               (unsigned long)dwell_ms, (unsigned)hold_ms, (unsigned)s_hop.pair_only);
#endif
    }
}

void pfb_hop_rescan(uint32_t dwell_ms)
{
    pfb_hop_start_sweep(dwell_ms);
}

void pfb_hop_start_track_ex(uint32_t lap,
                            uint8_t uap,
                            uint32_t clk27_1,
                            uint64_t ts_anchor_ns,
                            uint8_t afh_en,
                            const uint8_t afh_map[10],
                            uint8_t focus_target)
{
    if (!s_hop.initialized) {
        return;
    }
    hop_snapshot_active_ppm();
    s_hop.target_lap      = lap & 0xFFFFFFU;
    s_hop.target_uap      = uap;
    s_hop.uap_lap         = (((uint32_t)(uap & 0x0FU)) << 24) | s_hop.target_lap;
    s_hop.clk27_anchor    = clk27_1 & 0x07FFFFFFU;
    s_hop.ts_anchor_ns    = ts_anchor_ns;
    {
        int pidx = hop_peer_index(s_hop.target_lap);
        if (pidx >= 0 && ts_anchor_ns > 0ULL) {
            s_hop.peer_clk_valid[pidx]    = 1U;
            s_hop.peer_clk27_anchor[pidx] = s_hop.clk27_anchor;
            s_hop.peer_ts_anchor_ns[pidx] = ts_anchor_ns;
        }
    }
    s_hop.last_sched_slot = 0xFFFFFFFFU;
    s_hop.focus_target    = focus_target ? 1U : 0U;

    s_hop.afh_en          = afh_en ? 1U : 0U;
    if (afh_map) {
        memcpy(s_hop.afh_map, afh_map, 10U);
    } else {
        memset(s_hop.afh_map, 0xFF, 10U);
        s_hop.afh_map[9] &= 0x7FU;
    }
    s_hop.used_cnt = pfb_hop_build_used_bank(s_hop.afh_map, s_hop.used_bank);
    s_hop.afh_pending     = 0U;
    if (s_hop.afh_en) {
        hop_remember_afh_map(s_hop.target_lap, s_hop.afh_map);
    }
    s_hop.last_target_rx_ns = ts_anchor_ns;
    hop_reset_auto_obs();

    s_hop.hop_switches    = 0U;
    s_hop.hop_stays       = 0U;
    s_hop.track_rx_pkts   = 0U;
    s_hop.track_ch_hits   = 0U;
    s_hop.sync_adjusts    = 0U;
    s_hop.hdr_pos         = 0U;
    s_hop.skip_bytes      = 0U;
    s_hop.mode            = PFB_HOP_MODE_TRACK;

    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        if (s_hop.pair_lap_a != 0U && s_hop.pair_lap_b != 0U &&
            (s_hop.target_lap == s_hop.pair_lap_a || s_hop.target_lap == s_hop.pair_lap_b)) {
            sniffer_s5_set_br_lap(2U, s_hop.pair_lap_a, 1U);
            sniffer_s5_set_br_lap(3U, s_hop.pair_lap_b, 1U);
        } else {
            sniffer_s5_set_br_lap(2U, s_hop.target_lap, 1U);
        }
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_UAP_LAP, (((uint32_t)uap) << 24) | s_hop.target_lap);
        pl_write_afh_map(SNF7_REG_HOP_AFH_MAP0, s_hop.afh_map, s_hop.used_cnt);
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_ANCHOR_TS_LO, (uint32_t)(ts_anchor_ns & 0xFFFFFFFFULL));
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_ANCHOR_TS_HI, (uint32_t)(ts_anchor_ns >> 32));
        pl_write_page_ctrl(0U, 0U, 0U, 0U, s_hop.page_hold_ms ? s_hop.page_hold_ms : 25U);
        if (s_hop.focus_target || s_hop.pair_only) {
            pl_set_sniffer_mode(0U, 1U, 1U); /* Dedicated target/pair + Coherent EDR Phase, BLE OFF */
        } else {
            uint8_t tr_ble = s_hop.user_mode_set ? s_hop.user_ble_en : 1U;
            uint8_t tr_br  = s_hop.user_mode_set ? s_hop.user_br_en  : 1U;
            uint8_t tr_edr = s_hop.user_mode_set ? s_hop.user_edr_en : 1U;
            pl_set_sniffer_mode(tr_ble, tr_br, tr_edr);
        }
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                  pl_build_hop_ctrl(1U, 1U, s_hop.afh_en, s_hop.pin_shift,
                                    0U, 1U, 1U, s_hop.focus_target, 0U));
        Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_ANCHOR_CLK,
                  (clk27_1 & 0x07FFFFFFU) | (1U << 31));
        printf("[HOP-PL] Hardware 79-Ch Track ARMED: LAP=%06lX UAP=%02X CLK27=%07lX AFH=%u(%uch) FOCUS=%u\r\n",
               (unsigned long)s_hop.target_lap, (unsigned)uap,
               (unsigned long)(clk27_1 & 0x07FFFFFFU),
               (unsigned)s_hop.afh_en, (unsigned)s_hop.used_cnt, (unsigned)s_hop.focus_target);
#endif
    }
}

void pfb_hop_start_track(uint32_t lap,
                         uint8_t uap,
                         uint32_t clk27_1,
                         uint64_t ts_anchor_ns,
                         uint8_t afh_en,
                         const uint8_t afh_map[10])
{
    pfb_hop_start_track_ex(lap, uap, clk27_1, ts_anchor_ns, afh_en, afh_map, s_hop.pl_hw ? 1U : 0U);
}

void pfb_hop_update_afh(uint8_t afh_en,
                        const uint8_t afh_map[10],
                        uint8_t use_instant,
                        uint32_t instant_clk27_1)
{
    if (!use_instant) {
        s_hop.afh_en = afh_en ? 1U : 0U;
        if (afh_map) {
            memcpy(s_hop.afh_map, afh_map, 10U);
            s_hop.used_cnt = pfb_hop_build_used_bank(s_hop.afh_map, s_hop.used_bank);
            if (s_hop.afh_en) {
                hop_remember_afh_map(s_hop.target_lap, s_hop.afh_map);
            }
        }
        s_hop.afh_pending = 0U;
        if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_CTRL,
                      pl_build_hop_ctrl(1U, 1U, s_hop.afh_en, s_hop.pin_shift,
                                        0U, 1U, 1U, s_hop.focus_target, 0U));
            pl_write_afh_map(SNF7_REG_HOP_AFH_MAP0, s_hop.afh_map, s_hop.used_cnt);
#endif
        }
    } else {
        s_hop.afh_pend_en = afh_en ? 1U : 0U;
        if (afh_map) {
            memcpy(s_hop.afh_pend_map, afh_map, 10U);
            if (s_hop.afh_pend_en) {
                hop_remember_afh_map(s_hop.target_lap, s_hop.afh_pend_map);
            }
        }
        s_hop.afh_instant = instant_clk27_1 & 0x07FFFFFFU;
        s_hop.afh_pending = 1U;
        if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
            uint8_t pend_used_bank[79];
            uint8_t pend_cnt = pfb_hop_build_used_bank(s_hop.afh_pend_map, pend_used_bank);
            pl_write_afh_map(SNF7_REG_HOP_AFH_PEND0, s_hop.afh_pend_map, pend_cnt);
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_AFH_INSTANT,
                      (instant_clk27_1 & 0x07FFFFFFU) | (afh_en ? (1U << 30) : 0U) | (1U << 31));
#endif
        }
    }
}

void pfb_hop_stop(void)
{
    if (!s_hop.initialized) {
        return;
    }
    s_hop.mode        = PFB_HOP_MODE_FIXED;
    s_hop.afh_pending = 0U;
#ifndef PFB_HOP_HOST_TEST
    uint8_t restore_mode = s_hop.pair_saved && !s_hop.user_mode_set;
    pl_restore_pair_state();
#endif
    s_hop.pair_only = 0U;
    s_hop.pair_lap_a = 0U;
    s_hop.pair_lap_b = 0U;
    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        uint8_t fallback = restore_mode ? s_hop.saved_ctrl : 3U;
        uint8_t st_ble = s_hop.user_mode_set ? s_hop.user_ble_en : (fallback & 1U);
        uint8_t st_br  = s_hop.user_mode_set ? s_hop.user_br_en  : ((fallback >> 1) & 1U);
        uint8_t st_edr = s_hop.user_mode_set ? s_hop.user_edr_en : ((fallback >> 2) & 1U);
        pl_write_page_ctrl(0U, 0U, 0U, 0U, s_hop.page_hold_ms ? s_hop.page_hold_ms : 25U);
        pl_set_sniffer_mode(st_ble, st_br, st_edr);
#endif
    }
    hop_switch_profile(0U);
}

void pfb_hop_service(uint64_t now_ns)
{
    if (!s_hop.initialized) {
        return;
    }

    /* Autonomous PS fast-hop housekeeping (runs in BOTH PL-HW and SW modes):
     * 1) Keep software mirror of pending AFH instant synced with PL hardware.
     * 2) 2500 ms silence disconnect detector -> auto return to PAGE_WATCH. */
    if (s_hop.mode == PFB_HOP_MODE_TRACK && s_hop.pl_hw) {
        if (s_hop.afh_pending && now_ns >= s_hop.ts_anchor_ns) {
            uint32_t slot_num = (uint32_t)((now_ns - s_hop.ts_anchor_ns) / BT_SLOT_NS);
            uint32_t cur_clk  = (s_hop.clk27_anchor + slot_num) & 0x07FFFFFFU;
            int32_t  diff     = (int32_t)((cur_clk - s_hop.afh_instant) & 0x07FFFFFFU);
            if (diff >= 0 && diff < 0x04000000) {
                s_hop.afh_en = s_hop.afh_pend_en;
                memcpy(s_hop.afh_map, s_hop.afh_pend_map, 10U);
                s_hop.used_cnt = pfb_hop_build_used_bank(s_hop.afh_map, s_hop.used_bank);
                s_hop.afh_pending = 0U;
            }
        }
        if (s_hop.auto_hop_en && s_hop.pair_lap_a != 0U && s_hop.pair_lap_b != 0U &&
            s_hop.last_target_rx_ns > 0ULL && now_ns > s_hop.last_target_rx_ns &&
            (now_ns - s_hop.last_target_rx_ns) >= 2500000000ULL) {
            hop_auto_enter_page_watch(now_ns);
        }
        return;
    }

    if (s_hop.pl_hw) {
        return;
    }

    if (s_hop.mode == PFB_HOP_MODE_SWEEP) {
        if (s_hop.sweep_last_ns == 0ULL) {
            s_hop.sweep_last_ns = now_ns;
            return;
        }
        if ((now_ns - s_hop.sweep_last_ns) >= (uint64_t)s_hop.sweep_dwell_ns) {
            uint8_t next_p = (uint8_t)((s_hop.cur_prof + 1U) % s_hop.num_profs);
            s_hop.sweep_last_ns = now_ns;
            hop_switch_profile(next_p);
            s_hop.hop_switches++;
        }
        return;
    }

    if (s_hop.mode != PFB_HOP_MODE_TRACK) {
        return;
    }

    if (now_ns < s_hop.ts_anchor_ns) {
        return;
    }

    uint64_t delta_ns      = now_ns - s_hop.ts_anchor_ns;
    uint32_t slot_num      = (uint32_t)(delta_ns / BT_SLOT_NS);
    uint32_t slot_phase_ns = (uint32_t)(delta_ns % BT_SLOT_NS);
    uint32_t cur_clk       = (s_hop.clk27_anchor + slot_num) & 0x07FFFFFFU;

    if (s_hop.afh_pending) {
        int32_t diff = (int32_t)((cur_clk - s_hop.afh_instant) & 0x07FFFFFFU);
        if (diff >= 0 && diff < 0x04000000) {
            s_hop.afh_en = s_hop.afh_pend_en;
            memcpy(s_hop.afh_map, s_hop.afh_pend_map, 10U);
            s_hop.used_cnt = pfb_hop_build_used_bank(s_hop.afh_map, s_hop.used_bank);
            s_hop.afh_pending = 0U;
        }
    }

    if (slot_phase_ns >= HOP_LEAD_NS && s_hop.last_sched_slot != slot_num) {
        uint32_t next_clk = (cur_clk + 1U) & 0x07FFFFFFU;
        s_hop.last_sched_slot = slot_num;

        /* In AFH mode, Slave replies on the exact same RF channel as Master (odd CLK1) */
        if (s_hop.afh_en && ((next_clk & 1U) != 0U)) {
            s_hop.hop_stays++;
            return;
        }

        {
            uint8_t next_ch = bt_hop_connection_c(s_hop.uap_lap, next_clk,
                                                  s_hop.afh_en, s_hop.afh_map,
                                                  s_hop.used_bank, s_hop.used_cnt);
            uint8_t target_prof = pfb_hop_select_profile_plan(s_hop.plan, s_hop.cur_prof, next_ch);
            if (target_prof != s_hop.cur_prof) {
                hop_switch_profile(target_prof);
                s_hop.hop_switches++;
            } else {
                s_hop.hop_stays++;
            }
        }
    }
}

static void hop_process_pfbr_header(const uint8_t hdr[32])
{
    uint32_t pkt_lap   = (uint32_t)hdr[24]
                       | ((uint32_t)hdr[25] << 8)
                       | ((uint32_t)hdr[26] << 16);
    uint8_t  pkt_rf_ch = hdr[6] & 0x7FU;
    uint64_t pkt_ts_ns = rd_u64_le_c(hdr + 8);

    if (pkt_lap != s_hop.target_lap) {
        return;
    }

    s_hop.track_rx_pkts++;

    if (pkt_ts_ns >= s_hop.ts_anchor_ns) {
        uint64_t delta   = pkt_ts_ns - s_hop.ts_anchor_ns;
        uint64_t rem     = delta % BT_SLOT_NS;
        int64_t  err_ns  = (rem > (BT_SLOT_NS / 2ULL))
                         ? ((int64_t)rem - (int64_t)BT_SLOT_NS)
                         : (int64_t)rem;
        uint32_t pkt_slot = (uint32_t)((delta + (BT_SLOT_NS / 2ULL)) / BT_SLOT_NS);
        uint32_t pkt_clk  = (s_hop.clk27_anchor + pkt_slot) & 0x07FFFFFFU;
        uint8_t  exp_ch   = bt_hop_connection_c(s_hop.uap_lap, pkt_clk,
                                                s_hop.afh_en, s_hop.afh_map,
                                                s_hop.used_bank, s_hop.used_cnt);
        if (pkt_rf_ch == exp_ch) {
            s_hop.track_ch_hits++;
            if (err_ns > -120000LL && err_ns < 120000LL) {
                s_hop.ts_anchor_ns = (uint64_t)((int64_t)s_hop.ts_anchor_ns + (err_ns / 4));
                s_hop.sync_adjusts++;
            }
        }
    }
}

static void hop_try_cached_afh_lock(void)
{
    int pidx;
    uint8_t n_ev, i, c_idx;
    uint8_t b79_hits = 0U;
    uint8_t best_hits = 0U;
    int best_idx = -1;
    uint8_t min_margin;

    if (!s_hop.auto_hop_en || s_hop.mode != PFB_HOP_MODE_TRACK || s_hop.afh_en) {
        return;
    }
    pidx = hop_peer_index(s_hop.target_lap);
    if (pidx < 0 || s_hop.afh_cache_cnt[pidx] == 0U) {
        return;
    }
    n_ev = s_hop.recent_even_n;
    if (n_ev < 4U) {
        return;
    }
    for (i = 0U; i < n_ev; i++) {
        uint8_t b79 = bt_hop_connection_c(s_hop.uap_lap, s_hop.recent_even_clk[i],
                                          0U, NULL, NULL, 0U);
        if (b79 == s_hop.recent_even_ch[i]) {
            b79_hits++;
        }
    }
    for (c_idx = 0U; c_idx < s_hop.afh_cache_cnt[pidx]; c_idx++) {
        uint8_t bank[79];
        uint8_t ucnt = pfb_hop_build_used_bank(s_hop.afh_cache[pidx][c_idx], bank);
        uint8_t hits = 0U;
        for (i = 0U; i < n_ev; i++) {
            uint8_t ch = bt_hop_connection_c(s_hop.uap_lap, s_hop.recent_even_clk[i],
                                             1U, s_hop.afh_cache[pidx][c_idx], bank, ucnt);
            if (ch == s_hop.recent_even_ch[i]) {
                hits++;
            }
        }
        if (hits > best_hits) {
            best_hits = hits;
            best_idx = (int)c_idx;
        }
    }
    min_margin = (s_hop.same_ch_streak >= 2U) ? 1U : 2U;
    if (best_idx >= 0 && best_hits >= 4U && best_hits >= (uint8_t)(n_ev - 1U) &&
        best_hits >= (uint8_t)(b79_hits + min_margin)) {
        uint8_t had_pend = s_hop.afh_pending;
        uint8_t pend_en = s_hop.afh_pend_en;
        uint8_t pend_map[10];
        uint32_t pend_inst = s_hop.afh_instant;
        uint8_t chosen[10];
        char hex_now[21];
        char evt[96];

        memcpy(chosen, s_hop.afh_cache[pidx][best_idx], 10U);
        if (had_pend) {
            memcpy(pend_map, s_hop.afh_pend_map, 10U);
        }
        pfb_hop_update_afh(1U, chosen, 0U, 0U);
        hop_reset_auto_obs();
        hop_format_map_hex(chosen, hex_now);
        snprintf(evt, sizeof(evt), "EVT HOP AFH 1 %s NOW", hex_now);
        hop_emit_evt(evt);
        if (had_pend) {
            char hex_p[21];
            pfb_hop_update_afh(pend_en, pend_map, 1U, pend_inst);
            hop_format_map_hex(pend_map, hex_p);
            snprintf(evt, sizeof(evt), "EVT HOP AFH %u %s %07lX",
                     pend_en ? 1U : 0U, hex_p, (unsigned long)(pend_inst & 0x07FFFFFFUL));
            hop_emit_evt(evt);
        }
    }
}

static void hop_auto_on_pfbr_frame(const uint8_t hdr[32],
                                   const uint8_t *pay,
                                   uint32_t pay_len)
{
    uint32_t pkt_lap   = (uint32_t)hdr[24]
                       | ((uint32_t)hdr[25] << 8)
                       | ((uint32_t)hdr[26] << 16);
    uint8_t  pkt_rf_ch = hdr[6] & 0x7FU;
    uint64_t pkt_ts_ns = rd_u64_le_c(hdr + 8);
    int      pidx      = hop_peer_index(pkt_lap);
    uint8_t  pkt_uap   = 0U;
    uint8_t  uap_ok    = 0U;
    uint8_t  has_clk   = 0U;
    uint32_t pkt_clk   = 0U;
    pfb_fast_result_t dec;

    if (!s_hop.auto_hop_en || pidx < 0) {
        return;
    }

    /* 1) Check pending Role-Switch FHS hint: snap exact CLK[27:1] (+0/+1/+2) & slot phase
     *    on the very first packet from the new Master (eliminates FHS omitted-CLK1 error!). */
    if (s_hop.rsw_hint_valid) {
        if (pkt_ts_ns < s_hop.rsw_hint_ts_ns || (pkt_ts_ns - s_hop.rsw_hint_ts_ns) > 60000000ULL) {
            s_hop.rsw_hint_valid = 0U;
        } else if (pkt_lap == s_hop.rsw_hint_lap && pkt_ts_ns > s_hop.rsw_hint_ts_ns) {
            uint32_t el_slots = (uint32_t)(((pkt_ts_ns - s_hop.rsw_hint_ts_ns) + (BT_SLOT_NS / 2ULL)) / BT_SLOT_NS);
            uint32_t base_clk = (s_hop.rsw_hint_clk27_1 + el_slots) & 0x07FFFFFFU;
            uint32_t uap_lap_n = (((uint32_t)(s_hop.rsw_hint_uap & 0x0FU)) << 24) | s_hop.rsw_hint_lap;
            uint32_t extra;
            for (extra = 0U; extra <= 2U; extra++) {
                uint32_t cand = (base_clk + extra) & 0x07FFFFFFU;
                uint8_t exp_ch = bt_hop_connection_c(uap_lap_n, cand, 0U, NULL, NULL, 0U);
                if (exp_ch == pkt_rf_ch) {
                    uint8_t full_map[10];
                    char evt[128];
                    memset(full_map, 0xFF, sizeof(full_map));
                    full_map[9] &= 0x7FU;
                    s_hop.rsw_hint_valid = 0U;
                    pfb_hop_start_track_ex(s_hop.rsw_hint_lap, s_hop.rsw_hint_uap, cand,
                                           pkt_ts_ns, 0U, full_map, 1U);
                    snprintf(evt, sizeof(evt),
                             "EVT HOP TRACK %06lX %02X %07lX %llu 0 FFFFFFFFFFFFFFFFFF7F RSWITCH",
                             (unsigned long)(s_hop.rsw_hint_lap & 0xFFFFFFUL),
                             (unsigned)s_hop.rsw_hint_uap,
                             (unsigned long)(cand & 0x07FFFFFFUL),
                             (unsigned long long)pkt_ts_ns);
                    hop_emit_evt(evt);
                    break;
                }
            }
        }
    }

    /* 2) Paging ID burst preempt: active ACL links NEVER emit pay_len==0 ID frames.
     *    Require BOTH >= 300 ms after track anchor AND >= 600 ms silence on target_lap
     *    non-ID traffic (above 494 ms Sniff interval so TWS secondary-earbud Paging
     *    during Sniff sleep never preempts an active phone-to-earbud ACL link!). */
    if (pay_len == 0U && s_hop.mode == PFB_HOP_MODE_TRACK &&
        s_hop.pair_lap_a != 0U && s_hop.pair_lap_b != 0U &&
        pkt_ts_ns > s_hop.ts_anchor_ns &&
        (pkt_ts_ns - s_hop.ts_anchor_ns) >= 300000000ULL &&
        (s_hop.last_target_rx_ns == 0ULL ||
         (pkt_ts_ns >= s_hop.last_target_rx_ns &&
          (pkt_ts_ns - s_hop.last_target_rx_ns) >= 600000000ULL))) {
        if (s_hop.page_id_win_ns == 0ULL || pkt_ts_ns < s_hop.page_id_win_ns ||
            (pkt_ts_ns - s_hop.page_id_win_ns) > 100000000ULL) {
            s_hop.page_id_win_ns = pkt_ts_ns;
            s_hop.page_id_cnt    = 1U;
        } else if (s_hop.page_id_cnt < 255U) {
            s_hop.page_id_cnt++;
        }
        if (s_hop.page_id_cnt >= 6U) {
            hop_auto_enter_page_watch(pkt_ts_ns);
            return;
        }
    }

    if (pidx == 0 && s_hop.pair_uap_a_valid) {
        pkt_uap = s_hop.pair_uap_a;
        uap_ok  = 1U;
    } else if (pidx == 1 && s_hop.pair_uap_b_valid) {
        pkt_uap = s_hop.pair_uap_b;
        uap_ok  = 1U;
    } else if (s_hop.mode == PFB_HOP_MODE_TRACK && pkt_lap == s_hop.target_lap) {
        pkt_uap = s_hop.target_uap;
        uap_ok  = 1U;
    }

    if (pay_len > 0U && s_hop.mode == PFB_HOP_MODE_TRACK && pkt_lap == s_hop.target_lap) {
        s_hop.last_target_rx_ns = pkt_ts_ns;
        if (pkt_ts_ns >= s_hop.ts_anchor_ns) {
            uint64_t delta   = pkt_ts_ns - s_hop.ts_anchor_ns;
            uint32_t slot_no = (uint32_t)((delta + (BT_SLOT_NS / 2ULL)) / BT_SLOT_NS);
            pkt_clk = (s_hop.clk27_anchor + slot_no) & 0x07FFFFFFU;
            has_clk = 1U;

            if ((pkt_clk & 1U) == 0U) {
                s_hop.last_even_clk   = pkt_clk;
                s_hop.last_even_ch    = pkt_rf_ch;
                s_hop.last_even_valid = 1U;
                s_hop.recent_even_clk[s_hop.recent_even_wr] = pkt_clk;
                s_hop.recent_even_ch[s_hop.recent_even_wr]  = pkt_rf_ch;
                s_hop.recent_even_wr = (uint8_t)((s_hop.recent_even_wr + 1U) % 12U);
                if (s_hop.recent_even_n < 12U) {
                    s_hop.recent_even_n++;
                }
            } else if (s_hop.last_even_valid &&
                       (((pkt_clk - s_hop.last_even_clk) & 0x07FFFFFFU) == 1U)) {
                if (pkt_rf_ch == s_hop.last_even_ch) {
                    if (s_hop.same_ch_streak < 255U) {
                        s_hop.same_ch_streak++;
                    }
                } else {
                    s_hop.same_ch_streak = 0U;
                }
            }
            if (!s_hop.afh_en && (s_hop.same_ch_streak >= 2U || s_hop.recent_even_n >= 4U)) {
                hop_try_cached_afh_lock();
            }
        }
    }

    if (!uap_ok || !pay || pay_len < 8U) {
        return;
    }

    if (pay_len >= 38U &&
        pfb_bt_fast_decode_pfbr(hdr, pay, pay_len, pkt_uap,
                                has_clk, (uint8_t)(pkt_clk & 0x3FU),
                                s_hop.pair_lap_a, s_hop.pair_lap_b, &dec)) {
        /* Handled below */
    } else {
        dec.type = PFB_FAST_NONE;
    }

    /* 3) PAGE_WATCH fast BASIC-79 relock from known peer CLKN (e.g. if Page FHS was missed):
     *    Uses PPM-compensated extrapolation + dynamic +/-250 ppm window (<= +/-32 slots).
     *    |off| <= 2 locks on 1st packet (Ch + HEC + LT=1..6); |off| > 2 confirms on 2nd packet. */
    if (dec.type == PFB_FAST_NONE &&
        s_hop.mode == PFB_HOP_MODE_PAGE_WATCH &&
        s_hop.peer_clk_valid[pidx] &&
        pkt_ts_ns > s_hop.peer_ts_anchor_ns[pidx]) {
        uint64_t dt_ms    = (pkt_ts_ns - s_hop.peer_ts_anchor_ns[pidx]) / 1000000ULL;
        int      max_off  = 2 + (int)(dt_ms / 2500ULL); /* 250 ppm = 0.4 slots/s */
        uint32_t base_clk = hop_predict_peer_clk(pidx, pkt_ts_ns);
        uint32_t uap_lap_p = (((uint32_t)(pkt_uap & 0x0FU)) << 24) | pkt_lap;
        int      k;
        if (max_off > 32) {
            max_off = 32;
        }
        for (k = 0; k <= max_off * 2; k++) {
            int off = (k == 0) ? 0 : ((k & 1) ? ((k + 1) / 2) : -(k / 2));
            uint32_t cand = (uint32_t)(((int32_t)base_clk + off) & 0x07FFFFFF);
            uint8_t  lt = 0U, ptype = 0U;
            if (bt_hop_connection_c(uap_lap_p, cand, 0U, NULL, NULL, 0U) != pkt_rf_ch) {
                continue;
            }
            if (!pfb_bt_fast_check_hdr_clk6(pay, pay_len, pkt_uap, (uint8_t)(cand & 0x3FU), &lt, &ptype)) {
                continue;
            }
            if (ptype == 0x2U || lt < 1U || lt > 7U) {
                continue;
            }
            if (off >= -2 && off <= 2 && lt != 7U) {
                uint8_t full_map[10];
                char evt[128];
                memset(full_map, 0xFF, sizeof(full_map));
                full_map[9] &= 0x7FU;
                s_hop.pw_wide_valid = 0U;
                pfb_hop_start_track_ex(pkt_lap, pkt_uap, cand, pkt_ts_ns, 0U, full_map, 1U);
                snprintf(evt, sizeof(evt),
                         "EVT HOP TRACK %06lX %02X %07lX %llu 0 FFFFFFFFFFFFFFFFFF7F BASIC79",
                         (unsigned long)(pkt_lap & 0xFFFFFFUL),
                         (unsigned)pkt_uap,
                         (unsigned long)(cand & 0x07FFFFFFUL),
                         (unsigned long long)pkt_ts_ns);
                hop_emit_evt(evt);
                return;
            } else {
                if (s_hop.pw_wide_valid &&
                    s_hop.pw_wide_pidx == (uint8_t)pidx &&
                    s_hop.pw_wide_off == (int8_t)off &&
                    pkt_ts_ns > s_hop.pw_wide_ts_ns &&
                    (pkt_ts_ns - s_hop.pw_wide_ts_ns) <= 200000000ULL) {
                    uint8_t full_map[10];
                    char evt[128];
                    memset(full_map, 0xFF, sizeof(full_map));
                    full_map[9] &= 0x7FU;
                    s_hop.pw_wide_valid = 0U;
                    pfb_hop_start_track_ex(pkt_lap, pkt_uap, cand, pkt_ts_ns, 0U, full_map, 1U);
                    snprintf(evt, sizeof(evt),
                             "EVT HOP TRACK %06lX %02X %07lX %llu 0 FFFFFFFFFFFFFFFFFF7F BASIC79",
                             (unsigned long)(pkt_lap & 0xFFFFFFUL),
                             (unsigned)pkt_uap,
                             (unsigned long)(cand & 0x07FFFFFFUL),
                             (unsigned long long)pkt_ts_ns);
                    hop_emit_evt(evt);
                    return;
                }
                s_hop.pw_wide_valid = 1U;
                s_hop.pw_wide_pidx  = (uint8_t)pidx;
                s_hop.pw_wide_off   = (int8_t)off;
                s_hop.pw_wide_ts_ns = pkt_ts_ns;
                return;
            }
        }
        return;
    }

    if (dec.type == PFB_FAST_NONE) {
        return;
    }

    if (dec.type == PFB_FAST_FHS) {
        uint8_t full_map[10];
        char evt[128];
        /* Learn/refresh peer UAP directly from CRC-verified FHS */
        if (dec.fhs_lap == s_hop.pair_lap_a) {
            s_hop.pair_uap_a = dec.fhs_uap;
            s_hop.pair_uap_a_valid = 1U;
        } else if (dec.fhs_lap == s_hop.pair_lap_b) {
            s_hop.pair_uap_b = dec.fhs_uap;
            s_hop.pair_uap_b_valid = 1U;
        }
        /* Role-Switch FHS (hdr_lt_addr != 0): omits CLK1 & new Central slot phase.
         * Arm rsw_hint so the very first packet on fhs_lap snaps exact CLK[27:1] (+0/+1/+2)! */
        if (dec.hdr_lt_addr != 0U) {
            s_hop.rsw_hint_valid   = 1U;
            s_hop.rsw_hint_lap     = dec.fhs_lap;
            s_hop.rsw_hint_uap     = dec.fhs_uap;
            s_hop.rsw_hint_clk27_1 = dec.fhs_clk27_1;
            s_hop.rsw_hint_ts_ns   = pkt_ts_ns;
            s_hop.rsw_hint_lt      = dec.fhs_lt_addr;
            return;
        }
        /* Page FHS (hdr_lt_addr == 0): deduplicate back-to-back FHS retransmission */
        if (s_hop.mode == PFB_HOP_MODE_TRACK &&
            dec.fhs_lap == s_hop.target_lap &&
            pkt_ts_ns >= s_hop.ts_anchor_ns &&
            (pkt_ts_ns - s_hop.ts_anchor_ns) < 15000000ULL) {
            return;
        }
        memset(full_map, 0xFF, sizeof(full_map));
        full_map[9] &= 0x7FU;
        pfb_hop_start_track_ex(dec.fhs_lap, dec.fhs_uap, dec.fhs_clk27_1,
                               pkt_ts_ns, 0U, full_map, 1U);
        snprintf(evt, sizeof(evt),
                 "EVT HOP TRACK %06lX %02X %07lX %llu 0 FFFFFFFFFFFFFFFFFF7F FHS",
                 (unsigned long)(dec.fhs_lap & 0xFFFFFFUL),
                 (unsigned)dec.fhs_uap,
                 (unsigned long)(dec.fhs_clk27_1 & 0x07FFFFFFUL),
                 (unsigned long long)pkt_ts_ns);
        hop_emit_evt(evt);
    } else if (dec.type == PFB_FAST_LMP_SET_AFH &&
               s_hop.mode == PFB_HOP_MODE_TRACK &&
               pkt_lap == s_hop.target_lap &&
               has_clk) {
        int32_t delta = (int32_t)((dec.afh_instant - pkt_clk) & 0x07FFFFFFU);
        uint8_t bank[79];
        uint8_t nch;
        if (delta >= 0x04000000) {
            delta -= 0x08000000;
        }
        nch = pfb_hop_build_used_bank(dec.afh_map, bank);
        if (delta >= -64 && delta <= 3200 && (!dec.afh_en || (nch >= 20U && nch <= 79U))) {
            char hex_m[21];
            char evt[96];
            uint8_t use_inst = (delta > 0) ? 1U : 0U;
            /* Deduplicate repeated LMP_set_AFH retransmissions */
            if (use_inst && s_hop.afh_pending &&
                s_hop.afh_instant == dec.afh_instant &&
                s_hop.afh_pend_en == (dec.afh_en ? 1U : 0U) &&
                memcmp(s_hop.afh_pend_map, dec.afh_map, 10U) == 0) {
                return;
            }
            pfb_hop_update_afh(dec.afh_en, dec.afh_map, use_inst, dec.afh_instant);
            hop_format_map_hex(dec.afh_map, hex_m);
            if (use_inst) {
                snprintf(evt, sizeof(evt), "EVT HOP AFH %u %s %07lX",
                         dec.afh_en ? 1U : 0U, hex_m,
                         (unsigned long)(dec.afh_instant & 0x07FFFFFFUL));
            } else {
                snprintf(evt, sizeof(evt), "EVT HOP AFH %u %s NOW",
                         dec.afh_en ? 1U : 0U, hex_m);
            }
            hop_emit_evt(evt);
        }
    }
}

void pfb_hop_on_dma_bytes(const uint8_t *buf, uint32_t len)
{
    uint32_t pos = 0U;

    if (!s_hop.initialized || !buf || len == 0U) {
        return;
    }
    if (!s_hop.auto_hop_en && (s_hop.pl_hw || s_hop.mode != PFB_HOP_MODE_TRACK)) {
        return;
    }

    while (pos < len) {
        if (s_hop.pay_active) {
            uint32_t rem  = len - pos;
            uint32_t need = s_hop.pay_need - s_hop.pay_pos;
            uint32_t take = (rem < need) ? rem : need;
            if (take > 0U) {
                memcpy(s_hop.pay_buf + s_hop.pay_pos, buf + pos, take);
                s_hop.pay_pos += take;
                pos += take;
            }
            if (s_hop.pay_pos >= s_hop.pay_need) {
                s_hop.pay_active = 0U;
                hop_auto_on_pfbr_frame(s_hop.hdr_buf, s_hop.pay_buf, s_hop.pay_raw_len);
                s_hop.hdr_pos = 0U;
            }
            continue;
        }

        if (s_hop.skip_bytes > 0U) {
            uint32_t rem = len - pos;
            uint32_t take = (rem < s_hop.skip_bytes) ? rem : s_hop.skip_bytes;
            s_hop.skip_bytes -= take;
            pos += take;
            continue;
        }

        while (pos < len && s_hop.hdr_pos < 32U) {
            uint32_t rem  = len - pos;
            uint32_t need = 32U - s_hop.hdr_pos;
            uint32_t copy = (rem < need) ? rem : need;
            memcpy(s_hop.hdr_buf + s_hop.hdr_pos, buf + pos, copy);
            s_hop.hdr_pos += copy;
            pos += copy;
        }

        if (s_hop.hdr_pos == 32U) {
            uint32_t magic = rd_u32_le_c(s_hop.hdr_buf);
            if (magic == PFBR_MAGIC_U32 || magic == PFBS_MAGIC_U32) {
                uint16_t pay_len = (uint16_t)s_hop.hdr_buf[22]
                                 | ((uint16_t)(s_hop.hdr_buf[23] & 0x3FU) << 8);
                uint32_t aligned = ((uint32_t)pay_len + 7U) & ~7U;
                if (magic == PFBR_MAGIC_U32) {
                    if (!s_hop.pl_hw && s_hop.mode == PFB_HOP_MODE_TRACK) {
                        hop_process_pfbr_header(s_hop.hdr_buf);
                    }
                    if (s_hop.auto_hop_en) {
                        uint32_t pkt_lap = (uint32_t)s_hop.hdr_buf[24]
                                         | ((uint32_t)s_hop.hdr_buf[25] << 8)
                                         | ((uint32_t)s_hop.hdr_buf[26] << 16);
                        if (hop_peer_index(pkt_lap) >= 0) {
                            if (pay_len >= 8U && aligned <= sizeof(s_hop.pay_buf)) {
                                s_hop.pay_pos     = 0U;
                                s_hop.pay_need    = aligned;
                                s_hop.pay_raw_len = pay_len;
                                s_hop.pay_active  = 1U;
                                continue;
                            } else {
                                hop_auto_on_pfbr_frame(s_hop.hdr_buf, NULL, pay_len);
                            }
                        }
                    }
                }
                s_hop.skip_bytes = aligned;
                s_hop.hdr_pos    = 0U;
            } else {
                /* Shift by 8 bytes to re-align on 64-bit DMA boundary */
                memmove(s_hop.hdr_buf, s_hop.hdr_buf + 8, 24U);
                s_hop.hdr_pos = 24U;
            }
        }
    }
}

void pfb_hop_set_evt_cb(pfb_hop_evt_cb_t cb, void *user)
{
    s_hop.evt_cb   = cb;
    s_hop.evt_user = user;
}

void pfb_hop_set_pair_uaps(uint8_t uap_a, uint8_t uap_b, uint8_t valid_a, uint8_t valid_b)
{
    s_hop.pair_uap_a       = uap_a;
    s_hop.pair_uap_b       = uap_b;
    s_hop.pair_uap_a_valid = valid_a ? 1U : 0U;
    s_hop.pair_uap_b_valid = valid_b ? 1U : 0U;
}

void pfb_hop_set_auto_hop(uint8_t en)
{
    s_hop.auto_hop_en = en ? 1U : 0U;
    s_hop.pay_active  = 0U;
    hop_reset_auto_obs();
}

uint8_t pfb_hop_is_auto_enabled(void)
{
    return (s_hop.initialized && s_hop.auto_hop_en) ? 1U : 0U;
}

uint8_t pfb_hop_needs_dma_bytes(void)
{
    if (!s_hop.initialized) {
        return 0U;
    }
    if (s_hop.auto_hop_en) {
        return 1U;
    }
    return (!s_hop.pl_hw && s_hop.mode == PFB_HOP_MODE_TRACK) ? 1U : 0U;
}

uint8_t pfb_hop_is_active(void)
{
    return (s_hop.initialized && s_hop.mode != PFB_HOP_MODE_FIXED) ? 1U : 0U;
}

uint8_t pfb_hop_is_tracking(void)
{
    return (s_hop.initialized && s_hop.mode == PFB_HOP_MODE_TRACK) ? 1U : 0U;
}

void pfb_hop_format_stat(char *out, uint32_t cap, uint64_t now_ns)
{
    uint32_t cur_clk = 0U;
    const char *mstr = (s_hop.mode == PFB_HOP_MODE_TRACK)      ? "TRACK" :
                       (s_hop.mode == PFB_HOP_MODE_PAGE_WATCH) ? "PAGE"  :
                       (s_hop.mode == PFB_HOP_MODE_SWEEP)      ? "SWEEP" : "FIXED";
    if (s_hop.pl_hw) {
#ifndef PFB_HOP_HOST_TEST
        uint32_t st0     = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT0);
        uint32_t st_clk  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT_CLK);
        uint32_t sw_cnt  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT_SW_CNT);
        uint32_t hld_cnt = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT_HOLD_CNT);
        uint32_t hm_cnt  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT_HIT_CNT);
        int32_t  drf_ns  = (int32_t)Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT_DRIFT_NS);
        unsigned prof    = (unsigned)(st0 & 0x07U);
        unsigned lo_mhz  = (unsigned)((st0 >> 12) & 0xFFFFU);
        unsigned hits    = (unsigned)(hm_cnt & 0xFFFFU);
        unsigned misses  = (unsigned)((hm_cnt >> 16) & 0xFFFFU);
        cur_clk = st_clk & 0x07FFFFFFU;
        if (sniffer_s5_has_snf10_dsp()) {
            uint32_t dstat = sniffer_s5_get_dsp_stat();
            int32_t  ppm_q12 = (int32_t)(int16_t)(dstat & 0xFFFFU);
            int32_t  ppm_abs_x10 = ((ppm_q12 < 0 ? -ppm_q12 : ppm_q12) * 10L + 16L) / 32L; /* tenths*0.1 => ppm_x100/10 */
            int32_t  ppm_x10 = ((ppm_q12 < 0 ? -ppm_q12 : ppm_q12) * 10L + 160L) / 320L;
            unsigned pool_pk = (unsigned)((dstat >> 16) & 0xFFU);
            unsigned adj_sup = (unsigned)((dstat >> 24) & 0xFFU);
            (void)ppm_abs_x10;
            snprintf(out, cap,
                     "ACK HOP STAT hw=PL mode=%s prof=%u lo=%u lap=%06lX clk=%07lX afh=%u(%u) "
                     "hops=%lu holds=%lu hits=%u misses=%u drift_ns=%ld ppm=%s%ld.%ld pool=%u adj=%u",
                     mstr, prof, lo_mhz,
                     (unsigned long)s_hop.target_lap, (unsigned long)cur_clk,
                     (unsigned)s_hop.afh_en, (unsigned)s_hop.used_cnt,
                     (unsigned long)sw_cnt, (unsigned long)hld_cnt,
                     hits, misses, (long)drf_ns,
                     (ppm_q12 < 0 && ppm_x10 > 0) ? "-" : "+",
                     (long)(ppm_x10 / 10L), (long)(ppm_x10 % 10L),
                     pool_pk, adj_sup);
            return;
        }
        snprintf(out, cap,
                 "ACK HOP STAT hw=PL mode=%s prof=%u lo=%u lap=%06lX clk=%07lX afh=%u(%u) "
                 "hops=%lu holds=%lu hits=%u misses=%u drift_ns=%ld",
                 mstr, prof, lo_mhz,
                 (unsigned long)s_hop.target_lap, (unsigned long)cur_clk,
                 (unsigned)s_hop.afh_en, (unsigned)s_hop.used_cnt,
                 (unsigned long)sw_cnt, (unsigned long)hld_cnt,
                 hits, misses, (long)drf_ns);
        return;
#endif
    }
    if (s_hop.mode == PFB_HOP_MODE_TRACK && now_ns >= s_hop.ts_anchor_ns) {
        uint32_t slots = (uint32_t)((now_ns - s_hop.ts_anchor_ns) / BT_SLOT_NS);
        cur_clk = (s_hop.clk27_anchor + slots) & 0x07FFFFFFU;
    }
    snprintf(out, cap,
             "ACK HOP STAT mode=%s prof=%u lo=%u lap=%06lX clk=%07lX afh=%u(%u) "
             "hops=%lu stays=%lu rx=%lu hits=%lu sync=%lu",
             mstr,
             (unsigned)s_hop.cur_prof,
             (unsigned)(s_hop.initialized ? s_hop.profs[s_hop.cur_prof].lo_mhz : 0U),
             (unsigned long)s_hop.target_lap,
             (unsigned long)cur_clk,
             (unsigned)s_hop.afh_en,
             (unsigned)s_hop.used_cnt,
             (unsigned long)s_hop.hop_switches,
             (unsigned long)s_hop.hop_stays,
             (unsigned long)s_hop.track_rx_pkts,
             (unsigned long)s_hop.track_ch_hits,
             (unsigned long)s_hop.sync_adjusts);
}

void pfb_hop_format_page_stat(char *out, uint32_t cap)
{
#ifndef PFB_HOP_HOST_TEST
    if (sniffer_s5_has_page_watch()) {
        uint32_t pst  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF9_REG_HOP_PAGE_STAT);
        uint32_t st0  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF7_REG_HOP_STAT0);
        unsigned ch_a     = (unsigned)(pst & 0x7FU);
        unsigned ch_b     = (unsigned)((pst >> 8) & 0x7FU);
        unsigned locked   = (unsigned)((pst >> 15) & 1U);
        unsigned hit_ch   = (unsigned)((pst >> 16) & 0x7FU);
        unsigned hit_b    = (unsigned)((pst >> 24) & 1U);
        unsigned lock_cnt = (unsigned)((pst >> 25) & 0x7FU);
        unsigned prof     = (unsigned)(st0 & 0x07U);
        unsigned lo_mhz   = (unsigned)((st0 >> 12) & 0xFFFFU);
        snprintf(out, cap,
                 "ACK HOP PAGESTAT prof=%u lo=%u pair_only=%u chA=%u chB=%u locked=%u hit_ch=%u hit_b=%u locks=%u",
                 prof, lo_mhz, (unsigned)s_hop.pair_only, ch_a, ch_b, locked, hit_ch, hit_b, lock_cnt);
        return;
    }
#endif
    snprintf(out, cap, "ACK HOP PAGESTAT unsupported=1 pair_only=%u", (unsigned)s_hop.pair_only);
}

int32_t pfb_hop_set_rx_fir(uint8_t en)
{
#if !defined(PFB_HOP_HOST_TEST) && !defined(PFB_ETH_HOST_TEST)
    if (!s_hop.phy) {
        return -1;
    }
    return ad9361_set_rx_fir_en_dis(s_hop.phy, en ? 1U : 0U);
#else
    (void)en;
    return 0;
#endif
}

int32_t pfb_hop_get_rx_fir(uint8_t *en)
{
    if (!en) {
        return -1;
    }
#if !defined(PFB_HOP_HOST_TEST) && !defined(PFB_ETH_HOST_TEST)
    if (!s_hop.phy) {
        *en = 0U;
        return -1;
    }
    return ad9361_get_rx_fir_en_dis(s_hop.phy, en);
#else
    *en = 1U;
    return 0;
#endif
}

int32_t pfb_hop_set_rx_gain(uint8_t mode, int32_t gain_db, uint8_t set_gain_db)
{
    if (mode > 2U) {
        return -2;
    }
#if !defined(PFB_HOP_HOST_TEST) && !defined(PFB_ETH_HOST_TEST)
    if (!s_hop.phy) {
        return -1;
    }
    int32_t rc = ad9361_set_rx_gain_control_mode(s_hop.phy, 0U, mode);
    if (rc != 0) {
        return rc;
    }
    if (mode == 0U && set_gain_db) {
        if (gain_db < 0) {
            gain_db = 0;
        } else if (gain_db > 71) {
            gain_db = 71;
        }
        rc = ad9361_set_rx_rf_gain(s_hop.phy, 0U, gain_db);
    }
    return rc;
#else
    (void)gain_db;
    (void)set_gain_db;
    return 0;
#endif
}

int32_t pfb_hop_get_rx_gain(uint8_t *mode, int32_t *gain_db)
{
    if (!mode || !gain_db) {
        return -1;
    }
#if !defined(PFB_HOP_HOST_TEST) && !defined(PFB_ETH_HOST_TEST)
    if (!s_hop.phy) {
        *mode = 0U;
        *gain_db = 0;
        return -1;
    }
    int32_t rc = ad9361_get_rx_gain_control_mode(s_hop.phy, 0U, mode);
    if (rc != 0) {
        return rc;
    }
    return ad9361_get_rx_rf_gain(s_hop.phy, 0U, gain_db);
#else
    *mode = 0U;
    *gain_db = 50;
    return 0;
#endif
}
