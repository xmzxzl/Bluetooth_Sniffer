/*******************************************************************************
 * File: pfb_sniffer_s3.h
 * Description:
 *   ANTSDR-E310 Stage 3 PS-side Real-Time BLE Connection Tracker & Closed-Loop
 *   Dynamic Access-Address (AA) Manager for `ble_sniffer_32ch_engine` (ver=SNF2).
 *
 *   Key Capabilities (Zero Vivado Rebuild Required on top of Stage 2 Bitstream):
 *     1. Continuous 1 MB DDR3 DMA streaming with live tail-polling via
 *        `AXI_DMAC_REG_CURRENT_DEST_ADDRESS (0x434)` (< 2 ms reaction time).
 *     2. Real-time BLE CRC-24 validation (Advertising 0x555555 + per-connection
 *        dynamic CRCInit).
 *     3. Instant `CONNECT_IND` decoding -> < 20 us AXI4-Lite write into PL
 *        hardware AA Slots 1..7 (tracks up to 7 simultaneous BLE connections
 *        across all in-band Data Channels, e.g., Ch0..Ch12 @ LO=2417 MHz).
 *     4. Live LL Control PDU monitoring (`LL_CHANNEL_MAP_IND`, `LL_TERMINATE_IND`,
 *        `LL_ENC_REQ/RSP`, `LL_VERSION_IND`, `LL_FEATURE_REQ`, `LL_PHY_UPDATE_IND`)
 *        and automatic slot reclamation on terminate or supervision timeout.
 ******************************************************************************/
#ifndef PFB_SNIFFER_S3_H_
#define PFB_SNIFFER_S3_H_

#include <stdint.h>
#include "axi_dmac.h"

/* AXI4-Lite base address of ble_sniffer_0 (assigned in stage2_connect_sniffer.tcl) */
#ifndef PFB_SNIFFER_BASEADDR
#define PFB_SNIFFER_BASEADDR            0x43C00000U
#endif

/* Register byte offsets matching pfb_sniffer_ctrl_axilite.v */
#define SNF_REG_CTRL                    0x00U  /* [0]=capture_en, [23:8]=lo_mhz */
#define SNF_REG_ENV_THRESH              0x04U  /* [16:0]=min envelope threshold */
#define SNF_REG_CH_ENABLE               0x08U  /* [31:0]=32-ch enable mask */
#define SNF_REG_AA_ENABLE               0x0CU  /* [7:0]=AA slot enable mask */
#define SNF_REG_PKT_CNT                 0x10U  /* RO: total hardware packets emitted */
#define SNF_REG_DROP_CNT                0x14U  /* RO: descriptor queue drops */
#define SNF_REG_TS_LO                   0x18U  /* RO: timestamp_ns[31:0] */
#define SNF_REG_TS_HI                   0x1CU  /* RO: timestamp_ns[63:32] */
#define SNF_REG_AA_SLOT(n)              (0x20U + ((uint32_t)(n) * 4U)) /* n = 0..7 */
#define SNF_REG_VERSION                 0x40U  /* RO: 0x534E4632 ("SNF2") */

/* ADI AXI-DMAC live write pointer register (axi_dmac_regmap.v: 9'h10d << 2) */
#ifndef AXI_DMAC_REG_CURRENT_DEST_ADDRESS
#define AXI_DMAC_REG_CURRENT_DEST_ADDRESS 0x434U
#endif

#define SNF_S3_MAX_CONNS                7U     /* Hardware Slots 1..7 */
#define SNF_S3_BLE_ADV_AA               0x8E89BED6U
#define SNF_S3_BLE_ADV_CRC_INIT         0x00555555U
#define SNF_S3_PFBS_MAGIC               0x50464253U /* "PFBS" */

/* Default DDR3 capture buffer for Stage 3 live closed-loop session */
#define SNF_S3_DDR_BASE                 0x10000000U
#define SNF_S3_CAPTURE_BYTES            (1024U * 1024U) /* 1 MB (~14,000 pkts / ~20s) */

struct snf_s3_conn {
    uint8_t  active;
    uint8_t  slot;              /* Hardware AA slot 1..7 */
    uint8_t  tx_add;            /* InitA address type (0=Public, 1=Random) */
    uint8_t  rx_add;            /* AdvA address type (0=Public, 1=Random) */
    uint8_t  encrypted;         /* 1 if LL_ENC_REQ / LL_START_ENC_REQ seen */
    uint8_t  terminating;       /* 1 if LL_TERMINATE_IND seen (grace period) */
    uint8_t  chsel;             /* Channel selection algorithm: 0=CSA#1, 1=CSA#2 */
    uint8_t  hop;               /* Hop increment (5..16) */
    uint8_t  in_band_ch_cnt;    /* Active ChM channels falling in current 30 MHz window */
    uint32_t aa;                /* 32-bit Connection Access Address */
    uint32_t crc_init;          /* 24-bit Connection CRCInit */
    uint8_t  init_a[6];         /* Central MAC (over-the-air LSB-first) */
    uint8_t  adv_a[6];          /* Peripheral MAC (over-the-air LSB-first) */
    uint8_t  chm[5];            /* 37-bit BLE Data Channel Map */
    uint16_t interval_1250us;   /* Connection interval in 1.25 ms units */
    uint16_t latency;           /* Peripheral latency */
    uint16_t timeout_10ms;      /* Supervision timeout in 10 ms units */
    uint64_t created_ts_ns;     /* Hardware timestamp of CONNECT_IND */
    uint64_t last_seen_ns;      /* Last valid packet timestamp */
    uint64_t term_ts_ns;        /* Timestamp of LL_TERMINATE_IND */
    uint32_t data_pkts;         /* Total Data Channel frames matched by PL */
    uint32_t crc_ok_pkts;       /* Data Channel frames passing CRC-24 */
    uint32_t ctrl_pkts;         /* LL Control PDUs seen */
};

/**
 * Initialize PL 32-Ch Sniffer for Stage 3 connection tracking (resets Slots 1..7).
 */
int32_t sniffer_s3_init(uint16_t lo_mhz, uint32_t env_thresh);

/**
 * Optional MAC filter (MSB-first human order, e.g. {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF}).
 * When enabled, only CONNECT_IND frames whose InitA or AdvA matches target_mac
 * are loaded into PL hardware AA slots 1..7.
 */
void sniffer_s3_set_target_mac(const uint8_t mac_be[6], uint8_t enable);

/**
 * Manually pre-load a known Connection AA & CRCInit into hardware AA Slots 1..7.
 * Returns allocated slot (1..7) or -1 on error.
 */
int32_t sniffer_s3_manual_track_aa(uint32_t aa, uint32_t crc_init);

/**
 * Print summary table of all active & recently tracked BLE connections.
 */
void sniffer_s3_print_connections(void);

/**
 * Run a real-time closed-loop BLE connection tracking capture session:
 *   - Continuously streams all 15 in-band BLE channels into DDR3 via `rx_dmac`.
 *   - Polls live DMA destination pointer every ~200 us, parses new PFBS frames
 *     in real time, locks onto `CONNECT_IND`, and hot-loads new AAs into PL
 *     hardware Slots 1..7 within milliseconds (before the first Data Event!).
 *   - Runs until `total_bytes` is filled or `duration_ms` elapses.
 *   - Prints live connection events + final XSCT dump command.
 *
 * Returns total bytes captured in DDR3 (>= 0), or negative error code.
 */
int32_t sniffer_s3_run_tracking_capture(struct axi_dmac *rx_dmac,
                                        uint32_t dst_ddr_addr,
                                        uint32_t total_bytes,
                                        uint32_t duration_ms);

/* -------------------------------------------------------------------------- */
/* Stage 7 / Ethernet Streaming Closed-Loop Integration API (Zero FPGA Edit)  */
/* -------------------------------------------------------------------------- */
void    sniffer_s3_eth_init(uint16_t lo_mhz, uint8_t is_48ch);
void    sniffer_s3_set_eth_track_enable(uint8_t enable);
uint8_t sniffer_s3_is_eth_track_enabled(void);
void    sniffer_s3_set_pl_ble_hop_enable(uint8_t enable);
uint8_t sniffer_s3_is_pl_ble_hop_enabled(void);
void    sniffer_s3_clear_dynamic_slots(void);
int32_t sniffer_s3_set_slot_aa(uint8_t slot, uint32_t aa, uint32_t crc_init);
void    sniffer_s3_on_dma_bytes(const uint8_t *buf, uint32_t len);
void    sniffer_s3_service(uint64_t now_ts_ns);
void    sniffer_s3_format_stat(char *out, uint32_t out_sz);
void    sniffer_s3_format_hop_stat(char *out, uint32_t out_sz);

#endif /* PFB_SNIFFER_S3_H_ */
