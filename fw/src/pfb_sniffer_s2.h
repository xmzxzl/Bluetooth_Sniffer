/*******************************************************************************
 * File: pfb_sniffer_s2.h
 * Description:
 *   ANTSDR-E310 Stage 2 PS-side Driver for PL 32-Channel Hardware BLE Sniffer
 *   (`ble_sniffer_32ch_engine`, AXI4-Lite @ 0x43C00000 + `axi_ad9361_adc_dma`).
 *
 *   Because PL compresses 256 MB/s IQ -> < 0.5 MB/s `"PFBS"` Air Packet frames,
 *   even a tiny 256 KB DMA capture holds ~10-20 seconds of ALL 15 BLE channels
 *   simultaneously!
 ******************************************************************************/
#ifndef PFB_SNIFFER_S2_H_
#define PFB_SNIFFER_S2_H_

#include <stdint.h>
#include "axi_dmac.h"

/* AXI4-Lite base address assigned in stage2_connect_sniffer.tcl */
#ifndef PFB_SNIFFER_BASEADDR
#define PFB_SNIFFER_BASEADDR    0x43C00000U
#endif

/* Register byte offsets matching pfb_sniffer_ctrl_axilite.v */
#define SNF_REG_CTRL            0x00U  /* [0]=capture_en, [23:8]=lo_mhz */
#define SNF_REG_ENV_THRESH      0x04U  /* [16:0]=min envelope threshold */
#define SNF_REG_CH_ENABLE       0x08U  /* [31:0]=32-ch enable mask */
#define SNF_REG_AA_ENABLE       0x0CU  /* [7:0]=AA slot enable mask */
#define SNF_REG_PKT_CNT         0x10U  /* RO: total hardware packets emitted */
#define SNF_REG_DROP_CNT        0x14U  /* RO: descriptor queue drops */
#define SNF_REG_TS_LO           0x18U  /* RO: timestamp_ns[31:0] */
#define SNF_REG_TS_HI           0x1CU  /* RO: timestamp_ns[63:32] */
#define SNF_REG_AA_SLOT(n)      (0x20U + ((uint32_t)(n) * 4U)) /* n = 0..7 */
#define SNF_REG_VERSION         0x40U  /* RO: 0x534E4632 ("SNF2") */

/* DDR3 capture region for Stage 2 hardware packet frames */
#define SNF_DMA_DDR_BASE        0x10000000U
#define SNF_DMA_CAPTURE_BYTES   (256U * 1024U) /* 256 KB ≈ 3,000~4,000 BLE packets! */

int32_t sniffer_s2_init(uint16_t lo_mhz, uint32_t env_thresh);
void    sniffer_s2_set_aa_slot(uint8_t slot, uint32_t aa_val, uint8_t enable);
void    sniffer_s2_print_status(void);

/**
 * Capture `total_bytes` of hardware `"PFBS"` frames from `ble_sniffer_0` via
 * `axi_ad9361_adc_dma` into DDR3 at `dst_ddr_addr` (with timeout_ms per block).
 */
int32_t sniffer_s2_capture_packets(struct axi_dmac *rx_dmac,
                                   uint32_t dst_ddr_addr,
                                   uint32_t total_bytes,
                                   uint32_t timeout_ms);

#endif /* PFB_SNIFFER_S2_H_ */
