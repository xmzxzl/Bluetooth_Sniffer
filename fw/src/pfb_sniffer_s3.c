/*******************************************************************************
 * File: pfb_sniffer_s3.c
 * Description:
 *   ANTSDR-E310 Stage 3 PS-side Real-Time BLE Connection Tracker & Closed-Loop
 *   Dynamic Access-Address (AA) Manager for `ble_sniffer_32ch_engine` (ver=SNF2).
 ******************************************************************************/
#include "pfb_sniffer_s3.h"
#include <stdio.h>
#include <string.h>
#include "xil_io.h"
#include "xil_cache.h"
#include "no_os_delay.h"

/* BLE LL Control Opcodes (Core Spec Vol 6 Part B Section 2.4.2) */
#define LL_OP_CONN_UPDATE_IND       0x00U
#define LL_OP_CHANNEL_MAP_IND       0x01U
#define LL_OP_TERMINATE_IND         0x02U
#define LL_OP_ENC_REQ               0x03U
#define LL_OP_ENC_RSP               0x04U
#define LL_OP_START_ENC_REQ         0x05U
#define LL_OP_START_ENC_RSP         0x06U
#define LL_OP_FEATURE_REQ           0x08U
#define LL_OP_FEATURE_RSP           0x09U
#define LL_OP_VERSION_IND           0x0CU
#define LL_OP_PERIPH_FEATURE_REQ    0x0EU
#define LL_OP_LENGTH_REQ            0x14U
#define LL_OP_LENGTH_RSP            0x15U
#define LL_OP_PHY_REQ               0x16U
#define LL_OP_PHY_RSP               0x17U
#define LL_OP_PHY_UPDATE_IND        0x18U

#define SNF_S3_PFBR_MAGIC               0x50464252U /* "PFBR" */
#define SNF8_VER_BLE2M_HOP_VAL          0x534E4638U /* "SNF8" */

#define SNF8_REG_BLE_HOP_CTRL_OFF       0x100U
#define SNF8_REG_BLE_HOP_AA_OFF         0x104U
#define SNF8_REG_BLE_HOP_CHM_LO_OFF     0x108U
#define SNF8_REG_BLE_HOP_CHM_HI_OFF     0x10CU
#define SNF8_REG_BLE_HOP_TIMING_OFF     0x110U
#define SNF8_REG_BLE_HOP_WIN_SZ_OFF     0x114U
#define SNF8_REG_BLE_HOP_ANCHOR_LO_OFF  0x118U
#define SNF8_REG_BLE_HOP_ANCHOR_HI_OFF  0x11CU
#define SNF8_REG_BLE_HOP_PEND_CHM_LO    0x120U
#define SNF8_REG_BLE_HOP_PEND_CHM_HI    0x124U
#define SNF8_REG_BLE_HOP_PEND_UPD0      0x128U
#define SNF8_REG_BLE_HOP_PEND_UPD1      0x12CU
#define SNF8_REG_BLE_HOP_STAT0          0x130U
#define SNF8_REG_BLE_HOP_STAT1          0x134U
#define SNF8_REG_BLE_HOP_STAT2          0x138U
#define SNF8_REG_BLE_2M_STAT            0x13CU

/* Internal tracker state */
static uint16_t            g_lo_mhz = 2417U;
static uint8_t             g_is_48ch = 0U;
static uint8_t             g_has_snf8 = 0U;
static uint8_t             g_pl_ble_hop_en = 0U;
static uint32_t            g_hop_aa = 0U;
static struct snf_s3_conn  g_conns[SNF_S3_MAX_CONNS];
static uint8_t             g_mac_filter_en = 0U;
static uint8_t             g_mac_filter_le[6]; /* Over-the-air LSB-first */

/* Ethernet streaming closed-loop tracker state */
static uint8_t             g_eth_track_en = 0U;
static uint32_t            g_eth_adv_crc_ok = 0U;
static uint32_t            g_eth_cind_cnt = 0U;
static uint32_t            g_eth_data_crc_ok = 0U;
static uint32_t            g_eth_2m_crc_ok = 0U;
static uint64_t            g_last_gc_ns = 0ULL;
static uint8_t             g_rx_hdr[32];
static uint32_t            g_rx_hdr_pos = 0U;
static uint8_t             g_rx_pay[256];
static uint32_t            g_rx_pay_pos = 0U;
static uint32_t            g_rx_pay_aligned = 0U;
static uint16_t            g_rx_pay_len = 0U;
static uint32_t            g_rx_skip_bytes = 0U;

/* -------------------------------------------------------------------------- */
/* Low-level register & unaligned little-endian helpers                        */
/* -------------------------------------------------------------------------- */
static inline void snf_wr(uint32_t off, uint32_t val)
{
    Xil_Out32(PFB_SNIFFER_BASEADDR + off, val);
}

static inline uint32_t snf_rd(uint32_t off)
{
    return Xil_In32(PFB_SNIFFER_BASEADDR + off);
}

static uint64_t snf_read_ts_ns(void)
{
    uint32_t hi1, lo, hi2;
    do {
        hi1 = snf_rd(SNF_REG_TS_HI);
        lo  = snf_rd(SNF_REG_TS_LO);
        hi2 = snf_rd(SNF_REG_TS_HI);
    } while (hi1 != hi2);
    return (((uint64_t)hi1) << 32) | (uint64_t)lo;
}

static void snf_set_hw_aa_slot(uint8_t slot, uint32_t aa_val, uint8_t enable)
{
    uint32_t mask;
    if (slot >= 8U) {
        return;
    }
    snf_wr(SNF_REG_AA_SLOT(slot), aa_val);
    mask = snf_rd(SNF_REG_AA_ENABLE);
    if (enable) {
        mask |= (1U << slot);
    } else {
        mask &= ~(1U << slot);
    }
    snf_wr(SNF_REG_AA_ENABLE, mask);
}

static void snf_dmac_clear_irq(struct axi_dmac *dmac)
{
    uint32_t pend = 0U;
    axi_dmac_read(dmac, AXI_DMAC_REG_IRQ_PENDING, &pend);
    if (pend) {
        axi_dmac_write(dmac, AXI_DMAC_REG_IRQ_PENDING, pend);
    }
}

static inline uint16_t rd_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t rd_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_u64_le(const uint8_t *p)
{
    return (uint64_t)rd_u32_le(p) | (((uint64_t)rd_u32_le(p + 4)) << 32);
}

static void snf_ble_hop_disarm(void)
{
    if (g_has_snf8) {
        snf_wr(SNF8_REG_BLE_HOP_CTRL_OFF, 0U);
    }
    g_hop_aa = 0U;
}

static void snf_ble_hop_arm_conn(uint32_t conn_aa,
                                 const uint8_t chm[5],
                                 uint8_t used_cnt,
                                 uint8_t hop_inc,
                                 uint8_t chsel,
                                 uint16_t interval,
                                 uint16_t win_off,
                                 uint8_t win_size,
                                 uint64_t anchor_ts_ns)
{
    uint32_t chm_lo;
    uint32_t chm_hi;
    uint32_t ctrl;
    if (!g_has_snf8 || !g_pl_ble_hop_en) {
        return;
    }
    if (used_cnt == 0U) {
        used_cnt = 1U;
    }
    chm_lo = rd_u32_le(chm);
    chm_hi = ((uint32_t)(chm[4] & 0x1FU))
           | (((uint32_t)(used_cnt & 0x3FU)) << 8)
           | (((uint32_t)(hop_inc  & 0x1FU)) << 16);

    snf_wr(SNF8_REG_BLE_HOP_AA_OFF,        conn_aa);
    snf_wr(SNF8_REG_BLE_HOP_CHM_LO_OFF,    chm_lo);
    snf_wr(SNF8_REG_BLE_HOP_CHM_HI_OFF,    chm_hi);
    snf_wr(SNF8_REG_BLE_HOP_TIMING_OFF,    ((uint32_t)interval & 0xFFFFU) | (((uint32_t)win_off) << 16));
    snf_wr(SNF8_REG_BLE_HOP_WIN_SZ_OFF,    ((uint32_t)win_size & 0xFFU) | (19U << 8) | (16U << 16));
    snf_wr(SNF8_REG_BLE_HOP_ANCHOR_LO_OFF, (uint32_t)(anchor_ts_ns & 0xFFFFFFFFULL));
    snf_wr(SNF8_REG_BLE_HOP_ANCHOR_HI_OFF, (uint32_t)(anchor_ts_ns >> 32));

    ctrl = (1U << 31)            /* arm_ev0 strobe */
         | (200U << 16)          /* lead_us = 200 us */
         | (32U  << 8)           /* blank_us = 32 us */
         | (1U   << 5)           /* holdoff_en */
         | (1U   << 4)           /* drift_en */
         | (1U   << 3)           /* pin_shift (E310 CTRL_IN[3:1]) */
         | ((chsel ? 1U : 0U) << 2)
         | (1U   << 1)           /* pin_en */
         | 1U;                   /* en */
    snf_wr(SNF8_REG_BLE_HOP_CTRL_OFF, ctrl);
    g_hop_aa = conn_aa;

    printf("[SNF-S8] Armed PL 40-Ch BLE Hop: AA=0x%08lX CSA#%u used=%u hop=%u Intv=%u WinOff=%u WinSz=%u\r\n",
           (unsigned long)conn_aa, (unsigned)(chsel ? 2U : 1U),
           (unsigned)used_cnt, (unsigned)hop_inc,
           (unsigned)interval, (unsigned)win_off, (unsigned)win_size);
}

/* -------------------------------------------------------------------------- */
/* Exact BLE CRC-24 verification (poly 0x00065B, LSB-first PDU -> MSB-first)   */
/* -------------------------------------------------------------------------- */
static inline uint8_t bit_rev8(uint8_t x)
{
    x = (uint8_t)(((x & 0xF0U) >> 4) | ((x & 0x0FU) << 4));
    x = (uint8_t)(((x & 0xCCU) >> 2) | ((x & 0x33U) << 2));
    x = (uint8_t)(((x & 0xAAU) >> 1) | ((x & 0x55U) << 1));
    return x;
}

static int ble_crc24_check(const uint8_t *pdu, uint16_t pdu_len,
                           const uint8_t rx_crc[3], uint32_t crc_init)
{
    uint32_t state = crc_init & 0x00FFFFFFU;
    uint16_t i;
    uint8_t b;

    for (i = 0U; i < pdu_len; i++) {
        uint8_t byte = pdu[i];
        for (b = 0U; b < 8U; b++) {
            uint32_t in_bit = (byte >> b) & 1U;
            uint32_t msb    = (state >> 23) & 1U;
            state = (state << 1) & 0x00FFFFFFU;
            if (in_bit ^ msb) {
                state ^= 0x00065BU;
            }
        }
    }

    uint8_t c0 = bit_rev8((uint8_t)((state >> 16) & 0xFFU));
    uint8_t c1 = bit_rev8((uint8_t)((state >>  8) & 0xFFU));
    uint8_t c2 = bit_rev8((uint8_t)(state & 0xFFU));
    return (rx_crc[0] == c0) && (rx_crc[1] == c1) && (rx_crc[2] == c2);
}

/* Count how many active channels in ChM[5] fall within active PFB window */
static uint8_t count_in_band_channels(uint16_t lo_mhz, const uint8_t chm[5],
                                      uint8_t *total_used_out)
{
    uint8_t ch;
    uint8_t total_used = 0U;
    uint8_t in_band = 0U;
    int32_t f_min = (int32_t)lo_mhz - (g_is_48ch ? 24 : 15);
    int32_t f_max = (int32_t)lo_mhz + (g_is_48ch ? 23 : 15);

    for (ch = 0U; ch < 37U; ch++) {
        if ((chm[ch >> 3] >> (ch & 7U)) & 1U) {
            int32_t rf_ch = (ch <= 10U) ? ((int32_t)ch + 1) : ((int32_t)ch + 2);
            int32_t freq_mhz = 2402 + 2 * rf_ch;
            total_used++;
            if (freq_mhz >= f_min && freq_mhz <= f_max) {
                in_band++;
            }
        }
    }
    if (total_used_out) {
        *total_used_out = total_used;
    }
    return in_band;
}

static void print_mac_le(const uint8_t mac_le[6])
{
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac_le[5], mac_le[4], mac_le[3], mac_le[2], mac_le[1], mac_le[0]);
}

/* -------------------------------------------------------------------------- */
/* Connection table management (Slots 1..7)                                    */
/* -------------------------------------------------------------------------- */
static struct snf_s3_conn *find_conn_by_aa(uint32_t aa)
{
    uint8_t i;
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        if (g_conns[i].active && g_conns[i].aa == aa) {
            return &g_conns[i];
        }
    }
    return NULL;
}

static struct snf_s3_conn *alloc_conn_slot(uint32_t aa)
{
    uint8_t i;
    uint8_t victim = 0U;
    uint64_t oldest_ts = 0xFFFFFFFFFFFFFFFFULL;

    /* 1. Reuse if this AA is already tracked */
    struct snf_s3_conn *existing = find_conn_by_aa(aa);
    if (existing) {
        return existing;
    }

    /* 2. Prefer any free slot */
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        if (!g_conns[i].active) {
            memset(&g_conns[i], 0, sizeof(g_conns[i]));
            g_conns[i].slot = (uint8_t)(i + 1U);
            return &g_conns[i];
        }
    }

    /* 3. Otherwise evict the least-recently-seen active connection */
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        if (g_conns[i].last_seen_ns < oldest_ts) {
            oldest_ts = g_conns[i].last_seen_ns;
            victim = i;
        }
    }
    printf("[SNF-S3] Evicting stale Slot=%u (AA=0x%08lX) for new connection.\r\n",
           (unsigned)g_conns[victim].slot, (unsigned long)g_conns[victim].aa);
    memset(&g_conns[victim], 0, sizeof(g_conns[victim]));
    g_conns[victim].slot = (uint8_t)(victim + 1U);
    return &g_conns[victim];
}

static void gc_expired_connections(uint64_t now_ts_ns)
{
    uint8_t i;
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        struct snf_s3_conn *c = &g_conns[i];
        if (!c->active) {
            continue;
        }
        if (c->terminating && now_ts_ns > c->term_ts_ns &&
            (now_ts_ns - c->term_ts_ns) > 100000000ULL) { /* 100 ms grace after LL_TERMINATE_IND */
            printf("[SNF-S3] Released Slot=%u AA=0x%08lX (terminated, data_pkts=%lu, crc_ok=%lu)\r\n",
                   (unsigned)c->slot, (unsigned long)c->aa,
                   (unsigned long)c->data_pkts, (unsigned long)c->crc_ok_pkts);
            snf_set_hw_aa_slot(c->slot, 0U, 0U);
            if (g_hop_aa == c->aa) {
                snf_ble_hop_disarm();
            }
            c->active = 0U;
            continue;
        }
        uint64_t timeout_ns = (uint64_t)c->timeout_10ms * 10000000ULL;
        if (timeout_ns < 5000000000ULL) {
            timeout_ns = 5000000000ULL; /* Minimum 5 s before reclaiming idle slot */
        }
        if (now_ts_ns > c->last_seen_ns && (now_ts_ns - c->last_seen_ns) > timeout_ns) {
            printf("[SNF-S3] Timeout release Slot=%u AA=0x%08lX (data_pkts=%lu, crc_ok=%lu)\r\n",
                   (unsigned)c->slot, (unsigned long)c->aa,
                   (unsigned long)c->data_pkts, (unsigned long)c->crc_ok_pkts);
            snf_set_hw_aa_slot(c->slot, 0U, 0U);
            if (g_hop_aa == c->aa) {
                snf_ble_hop_disarm();
            }
            c->active = 0U;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Real-time PFBS packet handler                                               */
/* -------------------------------------------------------------------------- */
static void handle_connect_ind(const uint8_t *pdu, uint8_t ble_ch, uint64_t ts_ns)
{
    const uint8_t *init_a  = pdu + 2;
    const uint8_t *adv_a   = pdu + 8;
    const uint8_t *ll_data = pdu + 14;

    if (g_mac_filter_en) {
        if (memcmp(init_a, g_mac_filter_le, 6) != 0 &&
            memcmp(adv_a,  g_mac_filter_le, 6) != 0) {
            return; /* Ignore connections not involving target MAC */
        }
    }

    uint32_t conn_aa   = rd_u32_le(ll_data + 0);
    uint32_t crc_init  = (uint32_t)ll_data[4]
                       | ((uint32_t)ll_data[5] << 8)
                       | ((uint32_t)ll_data[6] << 16);
    uint8_t  win_size  = ll_data[7];
    uint16_t win_off   = rd_u16_le(ll_data + 8);
    uint16_t interval  = rd_u16_le(ll_data + 10);
    uint16_t latency   = rd_u16_le(ll_data + 12);
    uint16_t timeout   = rd_u16_le(ll_data + 14);
    uint8_t  hop       = ll_data[21] & 0x1FU;

    if (conn_aa == 0U || conn_aa == 0xFFFFFFFFU || conn_aa == SNF_S3_BLE_ADV_AA) {
        return;
    }

    uint8_t  chsel     = (pdu[0] >> 5) & 1U;
    struct snf_s3_conn *c = alloc_conn_slot(conn_aa);
    c->active          = 1U;
    c->tx_add          = (pdu[0] >> 6) & 1U;
    c->rx_add          = (pdu[0] >> 7) & 1U;
    c->encrypted       = 0U;
    c->terminating     = 0U;
    c->chsel           = chsel;
    c->hop             = hop;
    c->aa              = conn_aa;
    c->crc_init        = crc_init;
    memcpy(c->init_a, init_a, 6);
    memcpy(c->adv_a,  adv_a,  6);
    memcpy(c->chm, ll_data + 16, 5);
    c->interval_1250us = interval;
    c->latency         = latency;
    c->timeout_10ms    = timeout;
    c->created_ts_ns   = ts_ns;
    c->last_seen_ns    = ts_ns;
    c->data_pkts       = 0U;
    c->crc_ok_pkts     = 0U;
    c->ctrl_pkts       = 0U;

    uint8_t total_ch = 0U;
    c->in_band_ch_cnt = count_in_band_channels(g_lo_mhz, c->chm, &total_ch);

    /* *** CLOSED-LOOP HARDWARE WRITE (< 20 us!): Load new AA into PL Slot 1..7 *** */
    snf_set_hw_aa_slot(c->slot, conn_aa, 1U);
    if (g_has_snf8 && g_pl_ble_hop_en) {
        snf_ble_hop_arm_conn(conn_aa, c->chm, total_ch, hop, chsel,
                             interval, win_off, win_size, ts_ns);
    }

    printf("\r\n[SNF-S3] *** CONNECT_IND LOCKED (Ch%u) *** Slot=%u AA=0x%08lX CRCInit=0x%06lX\r\n",
           (unsigned)ble_ch, (unsigned)c->slot,
           (unsigned long)conn_aa, (unsigned long)crc_init);
    printf("         InitA=");
    print_mac_le(init_a);
    printf(" -> AdvA=");
    print_mac_le(adv_a);
    printf("\r\n         CSA#%u | Intv=%lu.%02lu ms, WinOff=%lu.%02lu ms, WinSz=%u, Hop=%u, ChM=%02X%02X%02X%02X%02X (%u/%u in-band)\r\n",
           (unsigned)(chsel ? 2U : 1U),
           (unsigned long)((interval * 125U) / 100U), (unsigned long)((interval * 125U) % 100U),
           (unsigned long)((win_off  * 125U) / 100U), (unsigned long)((win_off  * 125U) % 100U),
           (unsigned)win_size, (unsigned)hop,
           c->chm[4], c->chm[3], c->chm[2], c->chm[1], c->chm[0],
           (unsigned)c->in_band_ch_cnt, (unsigned)total_ch);
}

static void handle_data_pdu(struct snf_s3_conn *c, const uint8_t *pdu,
                            uint16_t pdu_len, uint8_t ble_ch, uint64_t ts_ns)
{
    uint8_t llid = pdu[0] & 0x03U;
    uint8_t body_len = pdu[1];

    c->last_seen_ns = ts_ns;

    if (llid == 0x03U && body_len >= 1U && pdu_len >= 3U) {
        uint8_t op = pdu[2];
        c->ctrl_pkts++;
        switch (op) {
        case LL_OP_CONN_UPDATE_IND:
            if (body_len >= 12U && pdu_len >= 14U) {
                uint8_t  new_wsz  = pdu[3];
                uint16_t new_woff = rd_u16_le(pdu + 4);
                uint16_t new_intv = rd_u16_le(pdu + 6);
                uint16_t instant  = rd_u16_le(pdu + 12);
                c->interval_1250us = new_intv;
                if (g_has_snf8 && g_pl_ble_hop_en && c->aa == g_hop_aa) {
                    snf_wr(SNF8_REG_BLE_HOP_PEND_UPD0,
                           ((uint32_t)new_intv & 0xFFFFU) | (((uint32_t)new_woff) << 16));
                    snf_wr(SNF8_REG_BLE_HOP_PEND_UPD1,
                           (1U << 31) | (((uint32_t)instant) << 8) | ((uint32_t)new_wsz & 0xFFU));
                }
                printf("[SNF-S3] Slot=%u Ch%02u LL_CONNECTION_UPDATE_IND: Intv=%lu.%02lu ms, Instant=%u\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch,
                       (unsigned long)((new_intv * 125U) / 100U),
                       (unsigned long)((new_intv * 125U) % 100U),
                       (unsigned)instant);
            }
            break;
        case LL_OP_CHANNEL_MAP_IND:
            if (body_len >= 8U && pdu_len >= 10U) {
                uint8_t total_ch = 0U;
                uint16_t instant = rd_u16_le(pdu + 8);
                memcpy(c->chm, pdu + 3, 5);
                c->in_band_ch_cnt = count_in_band_channels(g_lo_mhz, c->chm, &total_ch);
                if (g_has_snf8 && g_pl_ble_hop_en && c->aa == g_hop_aa) {
                    uint8_t used = (total_ch == 0U) ? 1U : total_ch;
                    snf_wr(SNF8_REG_BLE_HOP_PEND_CHM_LO, rd_u32_le(c->chm));
                    snf_wr(SNF8_REG_BLE_HOP_PEND_CHM_HI,
                           (1U << 31) | (((uint32_t)instant) << 14) |
                           (((uint32_t)(used & 0x3FU)) << 8) | (uint32_t)(c->chm[4] & 0x1FU));
                }
                printf("[SNF-S3] Slot=%u Ch%02u LL_CHANNEL_MAP_IND: ChM=%02X%02X%02X%02X%02X (%u/%u, inst=%u)\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch,
                       c->chm[4], c->chm[3], c->chm[2], c->chm[1], c->chm[0],
                       (unsigned)c->in_band_ch_cnt, (unsigned)total_ch, (unsigned)instant);
            }
            break;
        case LL_OP_TERMINATE_IND:
            c->terminating = 1U;
            c->term_ts_ns  = ts_ns;
            printf("[SNF-S3] Slot=%u Ch%02u LL_TERMINATE_IND (reason=0x%02X)\r\n",
                   (unsigned)c->slot, (unsigned)ble_ch,
                   (unsigned)((body_len >= 2U) ? pdu[3] : 0U));
            break;
        case LL_OP_ENC_REQ:
        case LL_OP_ENC_RSP:
        case LL_OP_START_ENC_REQ:
            c->encrypted = 1U;
            printf("[SNF-S3] Slot=%u Ch%02u LL Encryption Handshake (opcode=0x%02X) -> supply LTK in Ellisys!\r\n",
                   (unsigned)c->slot, (unsigned)ble_ch, (unsigned)op);
            break;
        case LL_OP_VERSION_IND:
            printf("[SNF-S3] Slot=%u Ch%02u LL_VERSION_IND\r\n", (unsigned)c->slot, (unsigned)ble_ch);
            break;
        case LL_OP_FEATURE_REQ:
        case LL_OP_FEATURE_RSP:
        case LL_OP_PERIPH_FEATURE_REQ:
            printf("[SNF-S3] Slot=%u Ch%02u LL_FEATURE (op=0x%02X)\r\n",
                   (unsigned)c->slot, (unsigned)ble_ch, (unsigned)op);
            break;
        case LL_OP_PHY_REQ:
        case LL_OP_PHY_RSP:
            if (body_len >= 3U && pdu_len >= 5U) {
                printf("[SNF-S3] Slot=%u Ch%02u %s: TX_PHYS=0x%02X RX_PHYS=0x%02X%s\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch,
                       (op == LL_OP_PHY_REQ) ? "LL_PHY_REQ" : "LL_PHY_RSP",
                       (unsigned)pdu[3], (unsigned)pdu[4],
                       (((pdu[3] | pdu[4]) & 0x02U) ? " (2M advertised)" : ""));
            } else {
                printf("[SNF-S3] Slot=%u Ch%02u LL_PHY (op=0x%02X)\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch, (unsigned)op);
            }
            break;
        case LL_OP_PHY_UPDATE_IND:
            if (body_len >= 5U && pdu_len >= 7U) {
                uint8_t cp = pdu[3];
                uint8_t pc = pdu[4];
                uint16_t inst = rd_u16_le(pdu + 5);
                printf("[SNF-S3] Slot=%u Ch%02u LL_PHY_UPDATE_IND: C->P=0x%02X P->C=0x%02X Instant=%u%s\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch,
                       (unsigned)cp, (unsigned)pc, (unsigned)inst,
                       (((cp | pc) & 0x02U)
                            ? (g_has_snf8
                                   ? " [SNF8: Parallel 24-Ch LE 2M PFB ACTIVE!]"
                                   : " [WARN: Switched to LE 2M PHY - 1M PL cannot demodulate 2M!]")
                            : ""));
            } else {
                printf("[SNF-S3] Slot=%u Ch%02u LL_PHY_UPDATE_IND\r\n",
                       (unsigned)c->slot, (unsigned)ble_ch);
            }
            break;
        default:
            break;
        }
    } else if (llid == 0x02U && body_len >= 5U && pdu_len >= 7U && !c->encrypted) {
        uint16_t cid = rd_u16_le(pdu + 4);
        if (cid == 0x0006U) { /* SMP */
            printf("[SNF-S3] Slot=%u Ch%02u SMP Pairing PDU (code=0x%02X, len=%u)\r\n",
                   (unsigned)c->slot, (unsigned)ble_ch, (unsigned)pdu[6], (unsigned)body_len);
        } else if (cid == 0x0004U && c->crc_ok_pkts <= 25U) { /* ATT (throttled) */
            printf("[SNF-S3] Slot=%u Ch%02u ATT PDU (op=0x%02X, len=%u)\r\n",
                   (unsigned)c->slot, (unsigned)ble_ch, (unsigned)pdu[6], (unsigned)body_len);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Public Stage 3 API                                                          */
/* -------------------------------------------------------------------------- */
int32_t sniffer_s3_init(uint16_t lo_mhz, uint32_t env_thresh)
{
    uint8_t s;
    uint32_t ver = snf_rd(SNF_REG_VERSION);
    if (ver != 0x534E4632U) {
        printf("[SNF-S3][ERROR] Unexpected hardware VERSION=0x%08lX (expected 0x534E4632 'SNF2')!\r\n",
               (unsigned long)ver);
        return -1;
    }

    g_lo_mhz = lo_mhz;
    memset(g_conns, 0, sizeof(g_conns));

    snf_wr(SNF_REG_ENV_THRESH, env_thresh & 0x1FFFFU);
    snf_wr(SNF_REG_CH_ENABLE,  0xFFFFFFFFU);           /* Enable all 32 PFB channels */
    snf_wr(SNF_REG_AA_SLOT(0), SNF_S3_BLE_ADV_AA);     /* Slot 0 = BLE Advertising AA */
    for (s = 1U; s < 8U; s++) {
        snf_wr(SNF_REG_AA_SLOT(s), 0U);                /* Clear dynamic Slots 1..7 */
    }
    snf_wr(SNF_REG_AA_ENABLE,  0x01U);                 /* Start with Slot 0 enabled */
    snf_wr(SNF_REG_CTRL,       (((uint32_t)lo_mhz) << 8) | 0x01U);

    printf("[SNF-S3] Closed-Loop 32-Ch BLE Connection Tracker READY! ver=SNF2, LO=%u MHz, thresh=%lu\r\n",
           (unsigned)lo_mhz, (unsigned long)env_thresh);
    printf("[SNF-S3] Hardware Slots: Slot0=ADV(0x8E89BED6), Slots1..7=Dynamic Connections (max 7)\r\n");
    return 0;
}

void sniffer_s3_set_target_mac(const uint8_t mac_be[6], uint8_t enable)
{
    int i;
    g_mac_filter_en = enable ? 1U : 0U;
    if (enable && mac_be) {
        for (i = 0; i < 6; i++) {
            g_mac_filter_le[i] = mac_be[5 - i];
        }
        printf("[SNF-S3] Target MAC filter ENABLED: ");
        print_mac_le(g_mac_filter_le);
        printf("\r\n");
    } else {
        printf("[SNF-S3] Target MAC filter DISABLED (tracking all CONNECT_IND).\r\n");
    }
}

int32_t sniffer_s3_manual_track_aa(uint32_t aa, uint32_t crc_init)
{
    if (aa == 0U || aa == SNF_S3_BLE_ADV_AA) {
        return -1;
    }
    struct snf_s3_conn *c = alloc_conn_slot(aa);
    c->active        = 1U;
    c->aa            = aa;
    c->crc_init      = crc_init & 0x00FFFFFFU;
    c->timeout_10ms  = 3000U; /* 30 s manual retention */
    c->created_ts_ns = snf_read_ts_ns();
    c->last_seen_ns  = c->created_ts_ns;
    snf_set_hw_aa_slot(c->slot, aa, 1U);
    printf("[SNF-S3] Manual AA loaded: Slot=%u AA=0x%08lX CRCInit=0x%06lX\r\n",
           (unsigned)c->slot, (unsigned long)aa, (unsigned long)c->crc_init);
    return (int32_t)c->slot;
}

void sniffer_s3_print_connections(void)
{
    uint8_t i;
    uint8_t active_cnt = 0U;
    uint32_t hw_pkts  = snf_rd(SNF_REG_PKT_CNT);
    uint32_t hw_drops = snf_rd(SNF_REG_DROP_CNT);

    printf("\r\n================ [SNF-S3] Connection Tracker Summary ================\r\n");
    printf("PL Stats: hw_pkts=%lu, drops=%lu, aa_enable=0x%02lX\r\n",
           (unsigned long)hw_pkts, (unsigned long)hw_drops,
           (unsigned long)snf_rd(SNF_REG_AA_ENABLE));
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        struct snf_s3_conn *c = &g_conns[i];
        if (!c->active && c->data_pkts == 0U) {
            continue;
        }
        active_cnt++;
        printf("  Slot=%u [%s] AA=0x%08lX CRCInit=0x%06lX | DataPkts=%lu (CRC_OK=%lu, Ctrl=%lu) | %s\r\n",
               (unsigned)c->slot,
               c->active ? "ACTIVE" : "CLOSED",
               (unsigned long)c->aa, (unsigned long)c->crc_init,
               (unsigned long)c->data_pkts, (unsigned long)c->crc_ok_pkts,
               (unsigned long)c->ctrl_pkts,
               c->encrypted ? "ENCRYPTED" : "PLAIN");
    }
    if (active_cnt == 0U) {
        printf("  (No CONNECT_IND captured yet — connect a BLE peripheral near the antenna!)\r\n");
    }
    printf("=====================================================================\r\n");
}

static void process_one_pfbs_frame(const uint8_t hdr[32],
                                   const uint8_t *pay,
                                   uint16_t pay_len,
                                   uint32_t *adv_ok_cnt,
                                   uint32_t *cind_cnt,
                                   uint32_t *data_ok_cnt)
{
    uint16_t       ver_flags = rd_u16_le(hdr + 4);
    uint8_t        ble_ch    = hdr[7];
    uint64_t       ts_ns     = rd_u64_le(hdr + 8);
    uint32_t       aa_val    = rd_u32_le(hdr + 24);
    uint16_t       pdu_len   = (uint16_t)(pay_len - 3U);
    const uint8_t *rx_crc    = pay + pdu_len;
    uint8_t        aa_slot   = (uint8_t)(ver_flags & 0x0FU);
    uint8_t        phy_code  = (uint8_t)((ver_flags >> 8) & 0x0FU);

    if (pay_len < 5U || pay_len > 256U) {
        return;
    }

    if (aa_slot == 0U && aa_val == SNF_S3_BLE_ADV_AA) {
        if (ble_crc24_check(pay, pdu_len, rx_crc, SNF_S3_BLE_ADV_CRC_INIT)) {
            if (adv_ok_cnt) {
                (*adv_ok_cnt)++;
            }
            uint8_t pdu_type = pay[0] & 0x0FU;
            uint8_t adv_len  = pay[1];
            if (pdu_type == 0x05U && adv_len == 34U && pdu_len >= 36U) {
                if (cind_cnt) {
                    (*cind_cnt)++;
                }
                handle_connect_ind(pay, ble_ch, ts_ns);
            }
        }
    } else {
        struct snf_s3_conn *c = find_conn_by_aa(aa_val);
        if (c) {
            c->data_pkts++;
            if (ble_crc24_check(pay, pdu_len, rx_crc, c->crc_init)) {
                c->crc_ok_pkts++;
                if (data_ok_cnt) {
                    (*data_ok_cnt)++;
                }
                if (phy_code == 2U) {
                    g_eth_2m_crc_ok++;
                }
                handle_data_pdu(c, pay, pdu_len, ble_ch, ts_ns);
            }
        }
    }
}

int32_t sniffer_s3_run_tracking_capture(struct axi_dmac *rx_dmac,
                                        uint32_t dst_ddr_addr,
                                        uint32_t total_bytes,
                                        uint32_t duration_ms)
{
    int32_t status;
    uint32_t parse_off = 0U;
    uint32_t hw_write_off = 0U;
    uint32_t total_parsed_pkts = 0U;
    uint32_t adv_crc_ok = 0U;
    uint32_t conn_ind_cnt = 0U;
    uint32_t data_crc_ok = 0U;
    uint32_t elapsed_us = 0U;
    uint32_t duration_us = duration_ms * 1000U;
    uint32_t last_gc_us = 0U;

    if (!rx_dmac || total_bytes < 4096U) {
        return -1;
    }

    /* Pre-zero DDR3 capture buffer so we never confuse stale memory with PFBS frames */
    memset((void *)(uintptr_t)dst_ddr_addr, 0, total_bytes);
    Xil_DCacheFlushRange((uintptr_t)dst_ddr_addr, total_bytes);

    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_DISABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_ENABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_MASK, 0x0U);
    snf_dmac_clear_irq(rx_dmac);

    struct axi_dma_transfer xfer = {
        .size          = total_bytes,
        .transfer_done = 0,
        .cyclic        = NO,
        .src_addr      = 0U,
        .dest_addr     = dst_ddr_addr
    };

    status = axi_dmac_transfer_start(rx_dmac, &xfer);
    if (status < 0) {
        printf("[SNF-S3][ERROR] axi_dmac_transfer_start failed: %ld\r\n", (long)status);
        return status;
    }

    printf("[SNF-S3] Live closed-loop tracking STARTED (buf=%lu KB, max_time=%lu ms)...\r\n",
           (unsigned long)(total_bytes / 1024U), (unsigned long)duration_ms);
    printf("[SNF-S3] Listening on Ch37+Ch38+Data Ch0..12 for CONNECT_IND -> connect your BLE device NOW!\r\n");

    while (elapsed_us < duration_us) {
        uint32_t irq_pend = 0U;
        uint32_t dbg_dst  = 0U;
        uint8_t  dma_done = 0U;

        axi_dmac_read(rx_dmac, AXI_DMAC_REG_IRQ_PENDING, &irq_pend);
        if (irq_pend & AXI_DMAC_IRQ_EOT) {
            hw_write_off = total_bytes;
            dma_done = 1U;
        } else {
            axi_dmac_read(rx_dmac, AXI_DMAC_REG_CURRENT_DEST_ADDRESS, &dbg_dst);
            if (dbg_dst >= dst_ddr_addr && dbg_dst <= (dst_ddr_addr + total_bytes)) {
                uint32_t cur_off = dbg_dst - dst_ddr_addr;
                if (cur_off > hw_write_off) {
                    hw_write_off = cur_off;
                }
            }
        }

        /* Parse every complete newly-landed PFBS frame in real time */
        if (hw_write_off > parse_off) {
            uint32_t inv_start = (dst_ddr_addr + parse_off) & ~31U;
            uint32_t inv_end   = (dst_ddr_addr + hw_write_off + 31U) & ~31U;
            Xil_DCacheInvalidateRange((uintptr_t)inv_start, inv_end - inv_start);

            while (parse_off + 32U <= hw_write_off) {
                const uint8_t *fp = (const uint8_t *)(uintptr_t)(dst_ddr_addr + parse_off);
                uint32_t magic = rd_u32_le(fp);
                if (magic != SNF_S3_PFBS_MAGIC) {
                    parse_off += 8U;
                    continue;
                }

                uint16_t pay_len   = rd_u16_le(fp + 22);
                uint32_t aligned_pay = ((uint32_t)pay_len + 7U) & ~7U;

                if (pay_len < 5U || pay_len > 256U) {
                    parse_off += 8U;
                    continue;
                }
                if (parse_off + 32U + aligned_pay > hw_write_off) {
                    break; /* Tail bytes of this frame still being written by DMA */
                }

                total_parsed_pkts++;
                process_one_pfbs_frame(fp, fp + 32U, pay_len,
                                       &adv_crc_ok, &conn_ind_cnt, &data_crc_ok);

                parse_off += 32U + aligned_pay;
            }
        }

        if (dma_done) {
            printf("[SNF-S3] Capture buffer full (%lu KB) after %lu ms!\r\n",
                   (unsigned long)(total_bytes / 1024U), (unsigned long)(elapsed_us / 1000U));
            break;
        }

        /* Periodically reclaim terminated / timed-out connection slots every 250 ms */
        if ((elapsed_us - last_gc_us) >= 250000U) {
            last_gc_us = elapsed_us;
            gc_expired_connections(snf_read_ts_ns());
        }

        no_os_udelay(200);
        elapsed_us += 200U;
    }

    axi_dmac_transfer_stop(rx_dmac);
    snf_dmac_clear_irq(rx_dmac);

    if (hw_write_off > 0U) {
        Xil_DCacheInvalidateRange((uintptr_t)dst_ddr_addr, (hw_write_off + 31U) & ~31U);
    }

    printf("\r\n[SNF-S3] Session Done! captured=%lu bytes | parsed=%lu pkts (AdvCRC=%lu, CONNECT_IND=%lu, DataCRC=%lu)\r\n",
           (unsigned long)hw_write_off, (unsigned long)total_parsed_pkts,
           (unsigned long)adv_crc_ok, (unsigned long)conn_ind_cnt, (unsigned long)data_crc_ok);
    sniffer_s3_print_connections();

    uint32_t dump_words = (hw_write_off > 0U) ? ((hw_write_off + 3U) / 4U) : (total_bytes / 4U);
    printf("[SNF-S3] XSCT dump command (exact captured length):\r\n");
    printf("  mrd -bin -file E:/projects/FPGA_Works/BT_PFB/sim_data/stage3_conn.bin 0x%08lX %lu\r\n",
           (unsigned long)dst_ddr_addr, (unsigned long)dump_words);
    return (int32_t)hw_write_off;
}

/* -------------------------------------------------------------------------- */
/* Stage 7 / Ethernet Streaming Closed-Loop Integration                       */
/* -------------------------------------------------------------------------- */
static void reset_eth_rx_parser(void)
{
    g_rx_hdr_pos     = 0U;
    g_rx_pay_pos     = 0U;
    g_rx_pay_aligned = 0U;
    g_rx_pay_len     = 0U;
    g_rx_skip_bytes  = 0U;
}

void sniffer_s3_clear_dynamic_slots(void)
{
    uint8_t s;
    for (s = 1U; s < 8U; s++) {
        snf_wr(SNF_REG_AA_SLOT(s), 0U);
    }
    memset(g_conns, 0, sizeof(g_conns));
    snf_wr(SNF_REG_AA_ENABLE, snf_rd(SNF_REG_AA_ENABLE) & 0x01U);
    snf_ble_hop_disarm();
    reset_eth_rx_parser();
}

void sniffer_s3_eth_init(uint16_t lo_mhz, uint8_t is_48ch)
{
    g_lo_mhz          = lo_mhz;
    g_is_48ch         = is_48ch ? 1U : 0U;
    g_has_snf8        = (snf_rd(SNF_REG_VERSION) == SNF8_VER_BLE2M_HOP_VAL) ? 1U : 0U;
    g_pl_ble_hop_en   = 0U;
    g_hop_aa          = 0U;
    g_eth_track_en    = 0U;
    g_eth_adv_crc_ok  = 0U;
    g_eth_cind_cnt    = 0U;
    g_eth_data_crc_ok = 0U;
    g_eth_2m_crc_ok   = 0U;
    g_last_gc_ns      = 0ULL;

    snf_wr(SNF_REG_AA_SLOT(0), SNF_S3_BLE_ADV_AA);
    sniffer_s3_clear_dynamic_slots();
}

void sniffer_s3_set_pl_ble_hop_enable(uint8_t enable)
{
    g_pl_ble_hop_en = (g_has_snf8 && enable) ? 1U : 0U;
    if (!g_pl_ble_hop_en) {
        snf_ble_hop_disarm();
    }
    printf("[SNF-S8] PL 40-Ch BLE Hardware Hopping %s (snf8=%u)\r\n",
           g_pl_ble_hop_en ? "ENABLED" : "DISABLED",
           (unsigned)g_has_snf8);
}

uint8_t sniffer_s3_is_pl_ble_hop_enabled(void)
{
    return g_pl_ble_hop_en;
}

void sniffer_s3_set_eth_track_enable(uint8_t enable)
{
    g_eth_track_en = enable ? 1U : 0U;
    reset_eth_rx_parser();
    if (g_eth_track_en) {
        g_last_gc_ns = snf_read_ts_ns();
        snf_wr(SNF_REG_AA_SLOT(0), SNF_S3_BLE_ADV_AA);
        snf_wr(SNF_REG_AA_ENABLE, snf_rd(SNF_REG_AA_ENABLE) | 0x01U);
    }
    printf("[SNF-S3] Ethernet BLE closed-loop tracking %s (%uch, LO=%u MHz)\r\n",
           g_eth_track_en ? "ENABLED" : "DISABLED",
           g_is_48ch ? 48U : 32U,
           (unsigned)g_lo_mhz);
}

uint8_t sniffer_s3_is_eth_track_enabled(void)
{
    return g_eth_track_en;
}

int32_t sniffer_s3_set_slot_aa(uint8_t slot, uint32_t aa, uint32_t crc_init)
{
    if (slot < 1U || slot >= 8U) {
        return -1;
    }
    if (aa == 0U) {
        snf_set_hw_aa_slot(slot, 0U, 0U);
        memset(&g_conns[slot - 1U], 0, sizeof(g_conns[slot - 1U]));
        printf("[SNF-S3] Cleared AA Slot=%u\r\n", (unsigned)slot);
        return (int32_t)slot;
    }
    if (aa == 0xFFFFFFFFU || aa == SNF_S3_BLE_ADV_AA) {
        return -1;
    }

    struct snf_s3_conn *c = &g_conns[slot - 1U];
    memset(c, 0, sizeof(*c));
    c->active        = 1U;
    c->slot          = slot;
    c->aa            = aa;
    c->crc_init      = crc_init & 0x00FFFFFFU;
    c->timeout_10ms  = 3000U;
    c->created_ts_ns = snf_read_ts_ns();
    c->last_seen_ns  = c->created_ts_ns;

    snf_set_hw_aa_slot(slot, aa, 1U);
    printf("[SNF-S3] UDP AA loaded: Slot=%u AA=0x%08lX CRCInit=0x%06lX\r\n",
           (unsigned)slot, (unsigned long)aa, (unsigned long)c->crc_init);
    return (int32_t)slot;
}

void sniffer_s3_on_dma_bytes(const uint8_t *buf, uint32_t len)
{
    uint32_t pos = 0U;

    if (!g_eth_track_en || !buf || len == 0U) {
        return;
    }

    while (pos < len) {
        if (g_rx_skip_bytes > 0U) {
            uint32_t rem  = len - pos;
            uint32_t take = (rem < g_rx_skip_bytes) ? rem : g_rx_skip_bytes;
            g_rx_skip_bytes -= take;
            pos += take;
            continue;
        }

        if (g_rx_pay_aligned > 0U) {
            uint32_t rem  = len - pos;
            uint32_t need = g_rx_pay_aligned - g_rx_pay_pos;
            uint32_t copy = (rem < need) ? rem : need;
            if (g_rx_pay_pos < sizeof(g_rx_pay)) {
                uint32_t room = (uint32_t)sizeof(g_rx_pay) - g_rx_pay_pos;
                uint32_t n_cp = (copy < room) ? copy : room;
                memcpy(g_rx_pay + g_rx_pay_pos, buf + pos, n_cp);
            }
            g_rx_pay_pos += copy;
            pos += copy;

            if (g_rx_pay_pos == g_rx_pay_aligned) {
                process_one_pfbs_frame(g_rx_hdr, g_rx_pay, g_rx_pay_len,
                                       &g_eth_adv_crc_ok, &g_eth_cind_cnt, &g_eth_data_crc_ok);
                g_rx_pay_aligned = 0U;
                g_rx_pay_pos     = 0U;
                g_rx_pay_len     = 0U;
                g_rx_hdr_pos     = 0U;
            }
            continue;
        }

        while (pos < len && g_rx_hdr_pos < 32U) {
            uint32_t rem  = len - pos;
            uint32_t need = 32U - g_rx_hdr_pos;
            uint32_t copy = (rem < need) ? rem : need;
            memcpy(g_rx_hdr + g_rx_hdr_pos, buf + pos, copy);
            g_rx_hdr_pos += copy;
            pos += copy;
        }

        if (g_rx_hdr_pos == 32U) {
            uint32_t magic = rd_u32_le(g_rx_hdr);
            if (magic == SNF_S3_PFBS_MAGIC) {
                uint16_t pay_len = rd_u16_le(g_rx_hdr + 22);
                if (pay_len >= 5U && pay_len <= 256U) {
                    g_rx_pay_len     = pay_len;
                    g_rx_pay_aligned = ((uint32_t)pay_len + 7U) & ~7U;
                    g_rx_pay_pos     = 0U;
                } else {
                    memmove(g_rx_hdr, g_rx_hdr + 8, 24U);
                    g_rx_hdr_pos = 24U;
                }
            } else if (magic == SNF_S3_PFBR_MAGIC) {
                uint8_t phy = g_rx_hdr[5] & 0x0FU;
                uint16_t pay_len = rd_u16_le(g_rx_hdr + 22) & 0x3FFFU;
                /* Skip whole Classic records across DMA chunks. Never scan for
                 * BLE headers inside SNF10's 8-byte header + 6000 I/Q pairs. */
                if ((phy == 4U && pay_len == 0U) ||
                    (phy == 5U && pay_len >= 8U && pay_len <= 12008U && !(pay_len & 1U)) ||
                    ((phy == 2U || phy == 3U) && pay_len >= 5U && pay_len <= 8192U)) {
                    g_rx_skip_bytes = ((uint32_t)pay_len + 7U) & ~7U;
                    g_rx_hdr_pos    = 0U;
                } else {
                    memmove(g_rx_hdr, g_rx_hdr + 8, 24U);
                    g_rx_hdr_pos = 24U;
                }
            } else {
                memmove(g_rx_hdr, g_rx_hdr + 8, 24U);
                g_rx_hdr_pos = 24U;
            }
        }
    }
}

void sniffer_s3_service(uint64_t now_ts_ns)
{
    if (!g_eth_track_en) {
        return;
    }
    if (now_ts_ns >= g_last_gc_ns && (now_ts_ns - g_last_gc_ns) >= 250000000ULL) {
        g_last_gc_ns = now_ts_ns;
        gc_expired_connections(now_ts_ns);
    }
}

void sniffer_s3_format_stat(char *out, uint32_t out_sz)
{
    uint8_t i;
    uint8_t active_cnt = 0U;
    if (!out || out_sz == 0U) {
        return;
    }
    for (i = 0U; i < SNF_S3_MAX_CONNS; i++) {
        if (g_conns[i].active) {
            active_cnt++;
        }
    }
    snprintf(out, (size_t)out_sz,
             "ACK BLE STAT EN=%u HOP=%u CONNS=%u ADV_OK=%lu CIND=%lu DATA_OK=%lu P2M=%lu AAMASK=0x%02lX",
             (unsigned)g_eth_track_en,
             (unsigned)g_pl_ble_hop_en,
             (unsigned)active_cnt,
             (unsigned long)g_eth_adv_crc_ok,
             (unsigned long)g_eth_cind_cnt,
             (unsigned long)g_eth_data_crc_ok,
             (unsigned long)g_eth_2m_crc_ok,
             (unsigned long)(snf_rd(SNF_REG_AA_ENABLE) & 0xFFU));
}

void sniffer_s3_format_hop_stat(char *out, uint32_t out_sz)
{
    if (!out || out_sz == 0U) {
        return;
    }
    if (!g_has_snf8) {
        snprintf(out, (size_t)out_sz, "ERR BLE HOP NO_SNF8");
        return;
    }
    uint32_t st0 = snf_rd(SNF8_REG_BLE_HOP_STAT0);
    uint32_t st1 = snf_rd(SNF8_REG_BLE_HOP_STAT1);
    uint32_t st2 = snf_rd(SNF8_REG_BLE_HOP_STAT2);
    uint32_t p2m = snf_rd(SNF8_REG_BLE_2M_STAT);
    unsigned state  = (unsigned)((st0 >> 2) & 0x3U);
    unsigned ch     = (unsigned)((st0 >> 4) & 0x3FU);
    unsigned eff_lo = (unsigned)((st0 >> 12) & 0xFFFFU);
    unsigned ev     = (unsigned)(st1 & 0xFFFFU);
    unsigned hit    = (unsigned)((st1 >> 16) & 0xFFFFU);
    unsigned sw     = (unsigned)(st2 & 0xFFFFU);
    unsigned miss   = (unsigned)((st2 >> 16) & 0xFFFFU);
    snprintf(out, (size_t)out_sz,
             "ACK BLE HOP STAT EN=%u ST=%u AA=%08lX LO=%u CH=%u EV=%u HIT=%u MISS=%u SW=%u P2M_HW=%lu",
             (unsigned)g_pl_ble_hop_en, state, (unsigned long)g_hop_aa,
             eff_lo, ch, ev, hit, miss, sw, (unsigned long)p2m);
}
