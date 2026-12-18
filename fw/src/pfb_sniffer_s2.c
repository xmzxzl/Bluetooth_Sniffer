/*******************************************************************************
 * File: pfb_sniffer_s2.c
 * Description:
 *   ANTSDR-E310 Stage 2 PS-side AXI4-Lite Control & Hardware Packet DMA Capture.
 ******************************************************************************/
#include "pfb_sniffer_s2.h"
#include <stdio.h>
#include "xil_io.h"
#include "xil_cache.h"

static inline void snf_wr(uint32_t off, uint32_t val)
{
    Xil_Out32(PFB_SNIFFER_BASEADDR + off, val);
}

static inline uint32_t snf_rd(uint32_t off)
{
    return Xil_In32(PFB_SNIFFER_BASEADDR + off);
}

static void snf_dmac_clear_irq(struct axi_dmac *dmac)
{
    uint32_t pend = 0;
    axi_dmac_read(dmac, AXI_DMAC_REG_IRQ_PENDING, &pend);
    if (pend) {
        axi_dmac_write(dmac, AXI_DMAC_REG_IRQ_PENDING, pend);
    }
}

int32_t sniffer_s2_init(uint16_t lo_mhz, uint32_t env_thresh)
{
    uint32_t ver = snf_rd(SNF_REG_VERSION);
    if (ver != 0x534E4632U) {
        printf("[SNF-S2][ERROR] Unexpected hardware VERSION=0x%08lX (expected 0x534E4632 'SNF2')!\r\n",
               (unsigned long)ver);
        return -1;
    }

    snf_wr(SNF_REG_ENV_THRESH, env_thresh & 0x1FFFFU);
    snf_wr(SNF_REG_CH_ENABLE,  0xFFFFFFFFU);     /* Enable all 32 channels */
    snf_wr(SNF_REG_AA_SLOT(0), 0x8E89BED6U);     /* BLE Advertising AA */
    snf_wr(SNF_REG_AA_ENABLE,  0x01U);           /* Enable Slot 0 */
    snf_wr(SNF_REG_CTRL,       (((uint32_t)lo_mhz) << 8) | 0x01U);

    printf("[SNF-S2] PL 32-Ch Hardware BLE Sniffer initialized! ver=SNF2, LO=%u MHz, thresh=%lu\r\n",
           (unsigned)lo_mhz, (unsigned long)env_thresh);
    return 0;
}

void sniffer_s2_set_aa_slot(uint8_t slot, uint32_t aa_val, uint8_t enable)
{
    if (slot >= 8U) {
        return;
    }
    snf_wr(SNF_REG_AA_SLOT(slot), aa_val);
    uint32_t mask = snf_rd(SNF_REG_AA_ENABLE);
    if (enable) {
        mask |= (1U << slot);
    } else {
        mask &= ~(1U << slot);
    }
    snf_wr(SNF_REG_AA_ENABLE, mask);
}

void sniffer_s2_print_status(void)
{
    uint32_t pkts  = snf_rd(SNF_REG_PKT_CNT);
    uint32_t drops = snf_rd(SNF_REG_DROP_CNT);
    uint32_t ts_lo = snf_rd(SNF_REG_TS_LO);
    uint32_t ts_hi = snf_rd(SNF_REG_TS_HI);
    printf("[SNF-S2] Status: hw_pkts=%lu, drops=%lu, ts_ns=0x%08lX%08lX\r\n",
           (unsigned long)pkts, (unsigned long)drops,
           (unsigned long)ts_hi, (unsigned long)ts_lo);
}

int32_t sniffer_s2_capture_packets(struct axi_dmac *rx_dmac,
                                   uint32_t dst_ddr_addr,
                                   uint32_t total_bytes,
                                   uint32_t timeout_ms)
{
    int32_t status;
    if (!rx_dmac || total_bytes == 0) {
        return -1;
    }

    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_DISABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_ENABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_MASK, 0x0);
    snf_dmac_clear_irq(rx_dmac);

    printf("[SNF-S2] Waiting for %lu bytes of 32-ch hardware PFBS packets (timeout=%lu ms)...\r\n",
           (unsigned long)total_bytes, (unsigned long)timeout_ms);

    struct axi_dma_transfer xfer = {
        .size          = total_bytes,
        .transfer_done = 0,
        .cyclic        = NO,
        .src_addr      = 0,
        .dest_addr     = dst_ddr_addr
    };

    status = axi_dmac_transfer_start(rx_dmac, &xfer);
    if (status < 0) {
        printf("[SNF-S2][ERROR] axi_dmac_transfer_start failed: %ld\r\n", (long)status);
        return status;
    }

    status = axi_dmac_transfer_wait_completion(rx_dmac, timeout_ms);
    snf_dmac_clear_irq(rx_dmac);
    Xil_DCacheInvalidateRange((uintptr_t)dst_ddr_addr, total_bytes);
    sniffer_s2_print_status();

    if (status < 0) {
        printf("[SNF-S2] Timeout reached (partial packets in DDR3 can still be dumped!)\r\n");
    } else {
        printf("[SNF-S2] Capture buffer full (%lu bytes)!\r\n", (unsigned long)total_bytes);
    }

    printf("[SNF-S2] XSCT dump command:\r\n");
    printf("  mrd -bin -file E:/projects/FPGA_Works/BT_PFB/sim_data/stage2_dma.bin 0x%08lX %lu\r\n",
           (unsigned long)dst_ddr_addr, (unsigned long)(total_bytes / 4U));
    return status;
}
