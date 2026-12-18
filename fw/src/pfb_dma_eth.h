/*******************************************************************************
 * File: pfb_dma_eth.h
 * Description:
 *   ANTSDR-E310 Stage 1 Bluetooth Sniffer PS-side DMA Capture & Ethernet Streamer.
 *
 *   Supports two modes:
 *   1. Default (no extra BSP libs required):
 *      `pfb_dma_burst_capture()` captures N bytes (e.g. 16 MB = 1.0 sec of
 *      Ch38 + Ch37 @ 2 MSPS) into DDR3 at `PFB_DMA_DDR_BASE` (0x10000000).
 *      Dump to PC via Vitis XSCT in 1 command:
 *        mrd -bin -file E:/projects/FPGA_Works/BT_PFB/sim_data/pfb_dma_1s.bin 0x10000000 4194304
 *   2. Live Gigabit Ethernet TCP streaming (`#define PFB_ENABLE_LWIP`):
 *      Enable `lwip211` in Vitis Platform BSP settings, then call
 *      `pfb_eth_stream_server_run()` to stream continuous 64 KB DMA chunks
 *      over TCP port 5000 (static IP 192.168.1.10) directly to `ble_sniffer_host.py`.
 ******************************************************************************/
#ifndef PFB_DMA_ETH_H_
#define PFB_DMA_ETH_H_

#include <stdint.h>
#include "axi_dmac.h"

/* Uncomment after enabling `lwip211` in Vitis Platform BSP settings */
/* #define PFB_ENABLE_LWIP */

/* Dedicated DDR3 capture region (above No-OS code/stack, inside 512 MB DDR3) */
#define PFB_DMA_DDR_BASE        0x10000000U
#define PFB_DMA_BURST_BYTES     (16U * 1024U * 1024U)  /* 16 MB = 1.0 s @ Ch37+Ch38 */
#define PFB_DMA_CHUNK_BYTES     (64U * 1024U)          /* 64 KB = 4.0 ms per TCP chunk */

/* Default PL channel mask matching antsdr_pfb_out_pack.v (Ch38=bit9, Ch37=bit17) */
#define PFB_DEFAULT_CH_MASK     0x00020200U

/* Network streaming parameters (when PFB_ENABLE_LWIP is defined) */
#define PFB_ETH_PORT            5000U
#define PFB_STREAM_MAGIC        0x31424650U            /* "PFB1" little-endian */

/* 16-byte header prepended to every TCP IQ chunk sent to ble_sniffer_host.py */
typedef struct __attribute__((packed)) {
    uint32_t magic;         /* 0x31424650 ("PFB1") */
    uint32_t seq_num;       /* Monotonic chunk sequence number */
    uint32_t ch_mask;       /* 32-bit active channel mask (e.g. 0x00020200) */
    uint32_t payload_bytes; /* Byte length of following raw 64-bit DMA words */
} pfb_stream_hdr_t;

/**
 * Capture a contiguous multi-megabyte burst from `axi_ad9361_adc_dma` into DDR3
 * at `dst_ddr_addr`, invalidate D-Cache, and print XSCT dump instructions.
 * Returns 0 on success, negative on DMA error/timeout.
 */
int32_t pfb_dma_burst_capture(struct axi_dmac *rx_dmac,
                              uint32_t dst_ddr_addr,
                              uint32_t total_bytes);

#ifdef PFB_ENABLE_LWIP
/**
 * Start lwIP Gigabit Ethernet TCP server on 192.168.1.10:5000 and stream
 * continuous DMA IQ chunks to connected PC (`ble_sniffer_host.py`).
 */
int32_t pfb_eth_stream_server_run(struct axi_dmac *rx_dmac, uint32_t ch_mask);
#endif

#endif /* PFB_DMA_ETH_H_ */
