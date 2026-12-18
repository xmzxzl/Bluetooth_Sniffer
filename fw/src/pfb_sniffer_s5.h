/*******************************************************************************
 * File: pfb_sniffer_s5.h
 * Description:
 *   ANTSDR-E310 Stage 5 PS-side Dual-Mode BLE + Classic Bluetooth BR/EDR Driver
 *   for `ble_sniffer_32ch_engine` (`VERSION = 0x534E4635 "SNF5"`).
 *
 *   Capabilities:
 *     - Simultaneous 32-channel capture across 31 Classic BR/EDR 1 MHz channels
 *       (e.g., LO=2417 MHz -> RF Ch 0..30 = 2402..2432 MHz) AND 15 BLE channels!
 *     - Built-in Bluetooth SIG BCH(64,30) Sync Word generator (`bt_lap_to_sync_word`):
 *       pass any 24-bit target LAP (from Bluetooth MAC XX:XX:XX:LA:PP:PP) and PS
 *       automatically programs PL Hardware Slots 2..3 (Slots 0..1 default to
 *       GIAC 0x9E8B33 & LIAC 0x9E8B00 for Inquiry / FHS / EIR discovery!).
 *     - Runtime switch between:
 *         * BR Bitstream Mode (`edr_phase_en = 0`): captures up to 5-slot DH5/DM5/FHS/EIR
 *         * EDR Hybrid Phase Mode (`edr_phase_en = 1`): captures BR Header + 8-bit 2-sps
 *           CORDIC phase for pi/4-DQPSK (2-DH1/2-EV3) & 8DPSK (3-DH1/3-EV3) decoding!
 ******************************************************************************/
#ifndef PFB_SNIFFER_S5_H_
#define PFB_SNIFFER_S5_H_

#include <stdint.h>
#include "axi_dmac.h"

#ifndef PFB_SNIFFER_BASEADDR
#define PFB_SNIFFER_BASEADDR              0x43C00000U
#endif

/* Shared / BLE registers (0x00..0x40) */
#define SNF5_REG_CTRL                     0x00U  /* [0]=ble_en,[1]=br_en,[2]=edr_phase,[5:3]=max_err,[23:8]=lo_mhz */
#define SNF5_REG_ENV_THRESH               0x04U
#define SNF5_REG_CH_ENABLE                0x08U
#define SNF5_REG_AA_ENABLE                0x0CU
#define SNF5_REG_BLE_PKT_CNT              0x10U
#define SNF5_REG_BLE_DROP_CNT             0x14U
#define SNF5_REG_TS_LO                    0x18U
#define SNF5_REG_TS_HI                    0x1CU
#define SNF5_REG_AA_SLOT(n)               (0x20U + ((uint32_t)(n) * 4U))
#define SNF5_REG_VERSION                  0x40U  /* RO: 0x534E4635 ("SNF5") / 0x534E4636 ("SNF6") */
#define SNF5_REG_CH_ENABLE_HI             0x80U  /* RW: [15:0] ch 32..47 enable mask ("SNF6") */

#define SNF5_VER_32CH                     0x534E4635U
#define SNF6_VER_48CH                     0x534E4636U
#define SNF7_VER_48CH_HOP                 0x534E4637U
#define SNF8_VER_BLE2M_HOP                0x534E4638U
#define SNF9_VER_PAIR_PAGE                0x534E4639U
#define SNF10_VER_DSP_IQ                  0x534E4641U  /* "SNFA": 16-slot BRAM pool, 16b IQ, CFO freeze, PPM */

/* Stage 7 PL Classic Hardware Hopping Registers ("SNF7"/"SNF8", 0x84..0xD4) */
#define SNF7_REG_HOP_CTRL                 0x84U
#define SNF7_REG_HOP_UAP_LAP              0x88U
#define SNF7_REG_HOP_LO_PROFS             0x8CU
#define SNF7_REG_HOP_HYST                 0x90U
#define SNF7_REG_HOP_ANCHOR_CLK           0x94U
#define SNF7_REG_HOP_ANCHOR_TS_LO         0x98U
#define SNF7_REG_HOP_ANCHOR_TS_HI         0x9CU
#define SNF7_REG_HOP_AFH_MAP0             0xA0U
#define SNF7_REG_HOP_AFH_MAP1             0xA4U
#define SNF7_REG_HOP_AFH_MAP2             0xA8U
#define SNF7_REG_HOP_AFH_INSTANT          0xACU
#define SNF7_REG_HOP_AFH_PEND0            0xB0U
#define SNF7_REG_HOP_AFH_PEND1            0xB4U
#define SNF7_REG_HOP_AFH_PEND2            0xB8U
#define SNF7_REG_HOP_STAT0                0xC0U
#define SNF7_REG_HOP_STAT_CLK             0xC4U
#define SNF7_REG_HOP_STAT_SW_CNT          0xC8U
#define SNF7_REG_HOP_STAT_HOLD_CNT        0xCCU
#define SNF7_REG_HOP_STAT_HIT_CNT         0xD0U
#define SNF7_REG_HOP_STAT_DRIFT_NS        0xD4U

/* Stage 8 PL BLE CSA#1/CSA#2 Hopping & LE 2M Registers ("SNF8", 0x100..0x13C) */
#define SNF8_REG_BLE_HOP_CTRL             0x100U
#define SNF8_REG_BLE_HOP_AA               0x104U
#define SNF8_REG_BLE_HOP_CHM_LO           0x108U
#define SNF8_REG_BLE_HOP_CHM_HI           0x10CU
#define SNF8_REG_BLE_HOP_TIMING           0x110U
#define SNF8_REG_BLE_HOP_WIN_SZ           0x114U
#define SNF8_REG_BLE_HOP_ANCHOR_LO        0x118U
#define SNF8_REG_BLE_HOP_ANCHOR_HI        0x11CU
#define SNF8_REG_BLE_HOP_PEND_CHM_LO      0x120U
#define SNF8_REG_BLE_HOP_PEND_CHM_HI      0x124U
#define SNF8_REG_BLE_HOP_PEND_UPD0        0x128U
#define SNF8_REG_BLE_HOP_PEND_UPD1        0x12CU
#define SNF8_REG_BLE_HOP_STAT0            0x130U
#define SNF8_REG_BLE_HOP_STAT1            0x134U
#define SNF8_REG_BLE_HOP_STAT2            0x138U
#define SNF8_REG_BLE_2M_STAT              0x13CU

/* Stage 9 Dual-MAC Page Watch & Pair-Only Filtering ("SNF9", 0xD8..0xE0) */
#define SNF9_REG_HOP_PAGE_CTRL            0xD8U
#define SNF9_REG_HOP_PAGE_PEER            0xDCU
#define SNF9_REG_HOP_PAGE_STAT            0xE0U

/* Stage 10 PL DSP Controls, Pool/PPM Telemetry and Page phase ("SNF10"/"SNFA") */
#define SNF10_REG_DSP_CTRL                0xE4U  /* [0]=cfo_frz,[1]=rel_end,[3:2]=snr_sh,[5:4]=adj,[7:6]=ble_err,[8]=ppm_en,[9]=edr_iq */
#define SNF10_REG_DSP_STAT                0xE8U  /* [15:0]=ppm_q12,[23:16]=pool_peak,[31:24]=adj_supp_cnt */
#define SNF10_REG_HOP_PAGE_PHASE          0xECU  /* [10:0]=A,[26:16]=B, slots; commit via PAGE_CTRL */

/* Classic BR/EDR registers (0x44..0x7C) */
#define SNF5_REG_BR_ENABLE                0x44U  /* [3:0] Sync Word slot enable mask */
#define SNF5_REG_BR_PKT_CNT               0x48U  /* RO: Classic "PFBR" packets emitted */
#define SNF5_REG_BR_DROP_CNT              0x4CU  /* RO: Classic descriptor queue drops */
#define SNF5_REG_BR_SW_LO(n)              (0x50U + ((uint32_t)(n) * 8U)) /* n = 0..3 */
#define SNF5_REG_BR_SW_HI(n)              (0x54U + ((uint32_t)(n) * 8U)) /* n = 0..3 */
#define SNF5_REG_BR_LAP(n)                (0x70U + ((uint32_t)(n) * 4U)) /* n = 0..3 */

#ifndef AXI_DMAC_REG_CURRENT_DEST_ADDRESS
#define AXI_DMAC_REG_CURRENT_DEST_ADDRESS 0x434U
#endif

#define SNF5_BT_GIAC_LAP                  0x9E8B33U
#define SNF5_BT_LIAC_LAP                  0x9E8B00U
#define SNF5_DDR_BASE                     0x10000000U
#define SNF5_CAPTURE_BYTES                (1024U * 1024U) /* 1 MB capture buffer */

/**
 * Compute official Bluetooth SIG 64-bit Sync Word (MSB=Barker, LSB=first OTA bit)
 * from any 24-bit LAP (Core Spec Vol 2 Part B Section 6.3.3).
 */
uint64_t bt_lap_to_sync_word(uint32_t lap);

/**
 * Query PL sniffer hardware VERSION register ("SNF5"=32ch, "SNF6"=48ch).
 */
uint32_t sniffer_s5_get_version(void);
uint8_t  sniffer_s5_is_48ch(void);
uint8_t  sniffer_s5_has_pl_hop(void);
uint8_t  sniffer_s5_has_ble_2m_hop(void);
uint8_t  sniffer_s5_has_page_watch(void);
uint8_t  sniffer_s5_has_snf10_dsp(void);
void     sniffer_s5_set_edr_iq_en(uint8_t iq_en);
uint32_t sniffer_s5_get_dsp_ctrl(void);
void     sniffer_s5_set_dsp_ctrl(uint32_t ctrl_val);
uint32_t sniffer_s5_get_dsp_stat(void);

/**
 * Initialize Stage 5 / Stage 6 Dual-Mode PL Sniffer (`ver=SNF5` 32ch or `SNF6` 48ch).
 *   - lo_mhz:       AD9361 RX LO frequency (e.g., 2417 -> RF Ch 0..30)
 *   - env_thresh:   Minimum |I|+|Q| burst envelope (e.g., 600)
 *   - ble_en:       1 to enable BLE ("PFBS"), 0 for Classic BR/EDR only
 *   - br_en:        1 to enable Classic BR/EDR ("PFBR")
 *   - edr_phase_en: 0 = BR bitstream (ID/FHS/EIR/DM/DH5), 1 = EDR 8-bit phase hybrid (2-DH1/3-DH1)
 *   - max_ac_err:   Allowed bit errors in 64-bit Sync Word (recommended: 2)
 */
int32_t sniffer_s5_init(uint16_t lo_mhz, uint32_t env_thresh,
                        uint8_t ble_en, uint8_t br_en,
                        uint8_t edr_phase_en, uint8_t max_ac_err);

/**
 * Program a 24-bit target Classic Bluetooth LAP into hardware Sync Word Slot (0..3).
 * Example: For BD_ADDR 11:22:33:AA:BB:CC, call `sniffer_s5_set_br_lap(2, 0xAABBCC, 1)`.
 */
void sniffer_s5_set_br_lap(uint8_t slot, uint32_t lap, uint8_t enable);
void sniffer_s5_set_br_slot_mask(uint8_t mask);

/**
 * Print live Dual-Mode PL packet & drop counters.
 */
void sniffer_s5_print_status(void);

/**
 * Capture Dual-Mode ("PFBS" BLE + "PFBR" Classic BR/EDR) hardware frames into DDR3
 * until `total_bytes` is filled or `duration_ms` elapses.
 */
int32_t sniffer_s5_capture(struct axi_dmac *rx_dmac,
                           uint32_t dst_ddr_addr,
                           uint32_t total_bytes,
                           uint32_t duration_ms);

#endif /* PFB_SNIFFER_S5_H_ */
