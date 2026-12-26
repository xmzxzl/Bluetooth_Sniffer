/*******************************************************************************
 * File: pfb_hop_tracker.h
 * Description:
 *   ANTSDR-E310 Single-Board Classic Bluetooth BR/EDR Real-Time Frequency
 *   Hopping Tracker (Stage 5D).
 *
 *   Combines:
 *     - Bluetooth Core Spec Vol 2 Part B Section 2.6 79-ch & AFH Hop Kernel
 *     - AD9361 Hardware RX Fast-Lock Profile Switcher (~35 us switch time):
 *         * 48-ch Plan: 2 profiles (2422 / 2462 MHz)
 *     - Atomic PL CTRL[23:8] LO_MHz synchronization
 *     - 625 us Slot Scheduler & Live "PFBR" DMA Drift-Lock Loop
 ******************************************************************************/
#ifndef PFB_HOP_TRACKER_H_
#define PFB_HOP_TRACKER_H_

#include <stdint.h>

#ifndef PFB_HOP_HOST_TEST
#include "ad9361_api.h"
#else
struct ad9361_rf_phy;
#endif

#define PFB_HOP_MAX_PROFILES  2U

typedef enum {
    PFB_HOP_PLAN_48CH = 0
} pfb_hop_plan_t;

typedef enum {
    PFB_HOP_MODE_FIXED      = 0,
    PFB_HOP_MODE_SWEEP      = 1,
    PFB_HOP_MODE_TRACK      = 2,
    PFB_HOP_MODE_PAGE_WATCH = 3
} pfb_hop_mode_t;

typedef struct {
    uint16_t lo_mhz;
    uint8_t  ch_min;
    uint8_t  ch_max;
    uint8_t  hyst_min;
    uint8_t  hyst_max;
} pfb_hop_profile_t;

/* Pure Core Spec Vol 2 Part B Section 2.6 connection hop kernel */
uint8_t bt_hop_connection_c(uint32_t uap_lap,
                            uint32_t clk27_1,
                            uint8_t afh_en,
                            const uint8_t afh_bitmap[10],
                            const uint8_t used_bank[79],
                            uint8_t used_cnt);

/* Helper: build precomputed AFH used-channel table from 10-byte LSB bitmap */
uint8_t pfb_hop_build_used_bank(const uint8_t afh_bitmap[10], uint8_t used_bank[79]);

/* Select best profile with hysteresis for any band plan */
uint8_t pfb_hop_select_profile_plan(pfb_hop_plan_t plan, uint8_t cur_prof, uint8_t rf_ch);

/* Initialize AD9361 RX Fast-Lock profiles and arm Profile 0 */
int32_t pfb_hop_init(struct ad9361_rf_phy *phy, pfb_hop_plan_t plan);

/* Mode controls (callable from UDP control handler or main) */
void    pfb_hop_set_user_mode(uint8_t ble_en, uint8_t br_en, uint8_t edr_phase_en);
void    pfb_hop_set_user_ctrl(uint8_t requested_ctrl);
void    pfb_hop_set_pair_scope(uint8_t pair_only, uint32_t lap_a, uint32_t lap_b);
uint8_t pfb_hop_is_pair_only(void);
int32_t pfb_hop_set_fixed_profile(uint8_t prof);
void    pfb_hop_start_sweep(uint32_t dwell_ms);
void    pfb_hop_rescan(uint32_t dwell_ms);
void    pfb_hop_start_page_watch(uint32_t uap_lap_a,
                                 uint32_t uap_lap_b,
                                 uint8_t clk_a_valid,
                                 uint8_t clk_a_5b,
                                 uint8_t clk_b_valid,
                                 uint8_t clk_b_5b,
                                 uint32_t dwell_ms,
                                 uint8_t hold_ms);
/* SNF10: phase in elapsed 625 us slots within each peer's 1.28 s tick.
 * The original entry point loads zero phases. Older PL ignores both. */
void    pfb_hop_start_page_watch_ex(uint32_t uap_lap_a, uint32_t uap_lap_b,
                                    uint8_t clk_a_valid, uint8_t clk_a_5b,
                                    uint8_t clk_b_valid, uint8_t clk_b_5b,
                                    uint32_t dwell_ms, uint8_t hold_ms,
                                    uint16_t phase_a, uint16_t phase_b);
void    pfb_hop_start_track(uint32_t lap,
                            uint8_t uap,
                            uint32_t clk27_1,
                            uint64_t ts_anchor_ns,
                            uint8_t afh_en,
                            const uint8_t afh_map[10]);
void    pfb_hop_start_track_ex(uint32_t lap,
                               uint8_t uap,
                               uint32_t clk27_1,
                               uint64_t ts_anchor_ns,
                               uint8_t afh_en,
                               const uint8_t afh_map[10],
                               uint8_t focus_target);
void    pfb_hop_update_afh(uint8_t afh_en,
                           const uint8_t afh_map[10],
                           uint8_t use_instant,
                           uint32_t instant_clk27_1);
void    pfb_hop_stop(void);

/* Real-time loop hooks */
void    pfb_hop_service(uint64_t now_ns);
void    pfb_hop_on_dma_bytes(const uint8_t *buf, uint32_t len);

/* State queries & telemetry */
uint8_t pfb_hop_is_active(void);
uint8_t pfb_hop_is_tracking(void);
uint8_t pfb_hop_is_auto_enabled(void);
uint8_t pfb_hop_needs_dma_bytes(void);
void    pfb_hop_format_stat(char *out, uint32_t cap, uint64_t now_ns);
void    pfb_hop_format_page_stat(char *out, uint32_t cap);

/* Autonomous PS fast-reaction hop control (FHS / LMP_set_AFH / Cached AFH / Silence PAGE_WATCH) */
typedef void (*pfb_hop_evt_cb_t)(const char *evt_line, void *user);
void    pfb_hop_set_evt_cb(pfb_hop_evt_cb_t cb, void *user);
void    pfb_hop_set_pair_uaps(uint8_t uap_a, uint8_t uap_b, uint8_t valid_a, uint8_t valid_b);
void    pfb_hop_set_auto_hop(uint8_t en);

/* AD9361 RX FIR runtime toggle/query for live A/B comparison */
int32_t pfb_hop_set_rx_fir(uint8_t en);
int32_t pfb_hop_get_rx_fir(uint8_t *en);

/* AD9361 RX gain control runtime toggle/query (0=MGC, 1=Fast-Attack AGC, 2=Slow-Attack AGC) */
int32_t pfb_hop_set_rx_gain(uint8_t mode, int32_t gain_db, uint8_t set_gain_db);
int32_t pfb_hop_get_rx_gain(uint8_t *mode, int32_t *gain_db);

#endif /* PFB_HOP_TRACKER_H_ */
