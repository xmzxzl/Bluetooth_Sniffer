/*******************************************************************************
 * File: pfb_sniffer_s5.c
 * Description:
 *   ANTSDR-E310 Stage 5 PS-side Dual-Mode BLE + Classic Bluetooth BR/EDR Driver.
 ******************************************************************************/
#include "pfb_sniffer_s5.h"
#include <stdio.h>
#include <string.h>
#include "xil_io.h"
#include "xil_cache.h"
#include "no_os_delay.h"

static inline void snf5_wr(uint32_t off, uint32_t val)
{
    Xil_Out32(PFB_SNIFFER_BASEADDR + off, val);
}

static inline uint32_t snf5_rd(uint32_t off)
{
    return Xil_In32(PFB_SNIFFER_BASEADDR + off);
}

static void snf5_dmac_clear_irq(struct axi_dmac *dmac)
{
    uint32_t pend = 0U;
    axi_dmac_read(dmac, AXI_DMAC_REG_IRQ_PENDING, &pend);
    if (pend) {
        axi_dmac_write(dmac, AXI_DMAC_REG_IRQ_PENDING, pend);
    }
}

/* Official Bluetooth Core Spec Vol 2 Part B Section 6.3.3 BCH(64,30) Sync Word */
uint64_t bt_lap_to_sync_word(uint32_t lap)
{
    const uint64_t pn64  = 0x83848D96BBCC54FCULL;
    const uint64_t g_bch = 0x0000000585713DA9ULL; /* Octal 260534236651 (35 bits) */
    uint64_t barker = (lap & 0x800000U) ? 0x13ULL : 0x2CULL;
    uint64_t info30 = (barker << 24) | ((uint64_t)(lap & 0xFFFFFFU));
    uint64_t x      = info30 ^ ((pn64 >> 34) & 0x3FFFFFFFULL);
    uint64_t rem    = x << 34;
    int bit;

    for (bit = 63; bit >= 34; bit--) {
        if ((rem >> bit) & 1ULL) {
            rem ^= (g_bch << (bit - 34));
        }
    }
    return ((x << 34) | rem) ^ pn64;
}

void sniffer_s5_set_br_lap(uint8_t slot, uint32_t lap, uint8_t enable)
{
    uint32_t mask;
    uint64_t sw;
    if (slot >= 4U) {
        return;
    }
    lap &= 0xFFFFFFU;
    sw = bt_lap_to_sync_word(lap);
    snf5_wr(SNF5_REG_BR_SW_LO(slot), (uint32_t)(sw & 0xFFFFFFFFULL));
    snf5_wr(SNF5_REG_BR_SW_HI(slot), (uint32_t)(sw >> 32));
    snf5_wr(SNF5_REG_BR_LAP(slot),   lap);

    mask = snf5_rd(SNF5_REG_BR_ENABLE);
    if (enable) {
        mask |= (1U << slot);
    } else {
        mask &= ~(1U << slot);
    }
    snf5_wr(SNF5_REG_BR_ENABLE, mask & 0x0FU);

    printf("[SNF-S5] Classic BR/EDR Slot %u %s: LAP=0x%06lX -> SW=0x%08lX%08lX\r\n",
           (unsigned)slot, enable ? "ENABLED" : "DISABLED",
           (unsigned long)lap,
           (unsigned long)(sw >> 32), (unsigned long)(sw & 0xFFFFFFFFULL));
}

uint32_t sniffer_s5_get_version(void)
{
    return snf5_rd(SNF5_REG_VERSION);
}

uint8_t sniffer_s5_is_48ch(void)
{
    uint32_t ver = snf5_rd(SNF5_REG_VERSION);
    return (ver == SNF6_VER_48CH || ver == SNF7_VER_48CH_HOP ||
            ver == SNF8_VER_BLE2M_HOP || ver == SNF9_VER_PAIR_PAGE ||
            ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
}

uint8_t sniffer_s5_has_pl_hop(void)
{
    uint32_t ver = snf5_rd(SNF5_REG_VERSION);
    return (ver == SNF7_VER_48CH_HOP || ver == SNF8_VER_BLE2M_HOP ||
            ver == SNF9_VER_PAIR_PAGE || ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
}

uint8_t sniffer_s5_has_ble_2m_hop(void)
{
    uint32_t ver = snf5_rd(SNF5_REG_VERSION);
    return (ver == SNF8_VER_BLE2M_HOP || ver == SNF9_VER_PAIR_PAGE ||
            ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
}

uint8_t sniffer_s5_has_page_watch(void)
{
    uint32_t ver = snf5_rd(SNF5_REG_VERSION);
    return (ver == SNF9_VER_PAIR_PAGE || ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
}

uint8_t sniffer_s5_has_snf10_dsp(void)
{
    return (snf5_rd(SNF5_REG_VERSION) == SNF10_VER_DSP_IQ) ? 1U : 0U;
}

uint32_t sniffer_s5_get_dsp_ctrl(void)
{
    return sniffer_s5_has_snf10_dsp() ? snf5_rd(SNF10_REG_DSP_CTRL) : 0U;
}

void sniffer_s5_set_dsp_ctrl(uint32_t ctrl_val)
{
    if (sniffer_s5_has_snf10_dsp()) {
        snf5_wr(SNF10_REG_DSP_CTRL, ctrl_val & 0x3FFU);
    }
}

void sniffer_s5_set_edr_iq_en(uint8_t iq_en)
{
    if (sniffer_s5_has_snf10_dsp()) {
        uint32_t v = snf5_rd(SNF10_REG_DSP_CTRL);
        if (iq_en) v |= (1U << 9);
        else       v &= ~(1U << 9);
        snf5_wr(SNF10_REG_DSP_CTRL, v);
    }
}

uint32_t sniffer_s5_get_dsp_stat(void)
{
    return sniffer_s5_has_snf10_dsp() ? snf5_rd(SNF10_REG_DSP_STAT) : 0U;
}

void sniffer_s5_set_br_slot_mask(uint8_t mask)
{
    snf5_wr(SNF5_REG_BR_ENABLE, (uint32_t)(mask & 0x0FU));
}

int32_t sniffer_s5_init(uint16_t lo_mhz, uint32_t env_thresh,
                        uint8_t ble_en, uint8_t br_en,
                        uint8_t edr_phase_en, uint8_t max_ac_err)
{
    uint32_t ver = snf5_rd(SNF5_REG_VERSION);
    uint8_t is48;
    uint8_t is7;
    uint8_t is8;
    uint8_t is9;
    uint8_t is10;
    int half_span;
    int rf_min;
    int rf_max;

    if (ver != SNF5_VER_32CH && ver != SNF6_VER_48CH &&
        ver != SNF7_VER_48CH_HOP && ver != SNF8_VER_BLE2M_HOP &&
        ver != SNF9_VER_PAIR_PAGE && ver != SNF10_VER_DSP_IQ) {
        printf("[SNF-S5][ERROR] Unexpected VERSION=0x%08lX (expected SNF5..SNFA)!\r\n",
               (unsigned long)ver);
        return -1;
    }
    is48 = (ver == SNF6_VER_48CH || ver == SNF7_VER_48CH_HOP ||
            ver == SNF8_VER_BLE2M_HOP || ver == SNF9_VER_PAIR_PAGE ||
            ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
    is7  = (ver == SNF7_VER_48CH_HOP || ver == SNF8_VER_BLE2M_HOP ||
            ver == SNF9_VER_PAIR_PAGE || ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
    is8  = (ver == SNF8_VER_BLE2M_HOP || ver == SNF9_VER_PAIR_PAGE ||
            ver == SNF10_VER_DSP_IQ) ? 1U : 0U;
    is10 = (ver == SNF10_VER_DSP_IQ) ? 1U : 0U;

    snf5_wr(SNF5_REG_ENV_THRESH, env_thresh & 0x1FFFFU);
    snf5_wr(SNF5_REG_CH_ENABLE,  0xFFFFFFFFU);
    if (is48) {
        snf5_wr(SNF5_REG_CH_ENABLE_HI, 0x0000FFFFU);
    }
    snf5_wr(SNF5_REG_AA_SLOT(0), 0x8E89BED6U);
    snf5_wr(SNF5_REG_AA_ENABLE,  ble_en ? 0x01U : 0x00U);

    /* Load default GIAC (Slot 0) & LIAC (Slot 1), clear Slots 2..3 */
    sniffer_s5_set_br_lap(0, SNF5_BT_GIAC_LAP, br_en ? 1U : 0U);
    sniffer_s5_set_br_lap(1, SNF5_BT_LIAC_LAP, br_en ? 1U : 0U);
    snf5_wr(SNF5_REG_BR_SW_LO(2), 0U);
    snf5_wr(SNF5_REG_BR_SW_HI(2), 0U);
    snf5_wr(SNF5_REG_BR_SW_LO(3), 0U);
    snf5_wr(SNF5_REG_BR_SW_HI(3), 0U);

    /* CTRL[6]=1 enables Hardware BCH(64,30) All-MAC Promiscuous Classic BR/EDR; CTRL[7]=BLE 2M PHY */
    uint32_t ctrl = (((uint32_t)lo_mhz) << 8)
                  | ((is8 && ble_en) ? (1U << 7) : 0U)
                  | (1U << 6)
                  | (((uint32_t)(max_ac_err & 0x7U)) << 3)
                  | ((edr_phase_en ? 1U : 0U) << 2)
                  | ((br_en        ? 1U : 0U) << 1)
                  | (ble_en        ? 1U : 0U);
    snf5_wr(SNF5_REG_CTRL, ctrl);

    half_span = is48 ? 24 : 16;
    rf_min = (int)lo_mhz - half_span - 2402;
    rf_max = (int)lo_mhz + (half_span - 1) - 2402;
    if (rf_min < 0) rf_min = 0;
    if (rf_max > 78) rf_max = 78;

    is9  = (ver == SNF9_VER_PAIR_PAGE || is10) ? 1U : 0U;
    printf("[SNF-%s] Dual-Mode %u-Ch ALL-MAC Sniffer READY! ver=%s, LO=%u MHz (BR RF Ch %d..%d), "
           "BLE=%u%s, BR/EDR=%u (%s, Promisc=ALL-MAC), max_err=%u\r\n",
           is10 ? "S10" : (is9 ? "S9" : (is8 ? "S8" : (is7 ? "S7" : (is48 ? "S6" : "S5")))),
           is48 ? 48U : 32U,
           is10 ? "SNF10" : (is9 ? "SNF9" : (is8 ? "SNF8" : (is7 ? "SNF7" : (is48 ? "SNF6" : "SNF5")))),
           (unsigned)lo_mhz, rf_min, rf_max,
           (unsigned)ble_en,
           (is8 && ble_en) ? "(1M+2M)" : "",
           (unsigned)br_en,
           edr_phase_en ? (is10 ? "EDR-16bIQ" : "EDR-8bPhase") : "BR-Bitstream",
           (unsigned)(max_ac_err & 0x7U));
    return 0;
}

void sniffer_s5_print_status(void)
{
    uint32_t ble_pkts  = snf5_rd(SNF5_REG_BLE_PKT_CNT);
    uint32_t ble_drops = snf5_rd(SNF5_REG_BLE_DROP_CNT);
    uint32_t br_pkts   = snf5_rd(SNF5_REG_BR_PKT_CNT);
    uint32_t br_drops  = snf5_rd(SNF5_REG_BR_DROP_CNT);
    printf("[SNF-S5] Status: BLE_pkts=%lu (drops=%lu) | Classic_BR/EDR_pkts=%lu (drops=%lu)\r\n",
           (unsigned long)ble_pkts, (unsigned long)ble_drops,
           (unsigned long)br_pkts,  (unsigned long)br_drops);
}

int32_t sniffer_s5_capture(struct axi_dmac *rx_dmac,
                           uint32_t dst_ddr_addr,
                           uint32_t total_bytes,
                           uint32_t duration_ms)
{
    int32_t status;
    uint32_t hw_write_off = 0U;
    uint32_t elapsed_ms = 0U;

    if (!rx_dmac || total_bytes < 4096U) {
        return -1;
    }

    memset((void *)(uintptr_t)dst_ddr_addr, 0, total_bytes);
    Xil_DCacheFlushRange((uintptr_t)dst_ddr_addr, total_bytes);

    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_DISABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_ENABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_MASK, 0x0U);
    snf5_dmac_clear_irq(rx_dmac);

    struct axi_dma_transfer xfer = {
        .size          = total_bytes,
        .transfer_done = 0,
        .cyclic        = NO,
        .src_addr      = 0U,
        .dest_addr     = dst_ddr_addr
    };

    status = axi_dmac_transfer_start(rx_dmac, &xfer);
    if (status < 0) {
        printf("[SNF-S5][ERROR] axi_dmac_transfer_start failed: %ld\r\n", (long)status);
        return status;
    }

    printf("[SNF-S5] Capturing Dual-Mode BLE + Classic BR/EDR (buf=%lu KB, time=%lu ms)...\r\n",
           (unsigned long)(total_bytes / 1024U), (unsigned long)duration_ms);
    printf("[SNF-S5] Tip: Open phone Bluetooth Settings (triggers GIAC Inquiry) or stream A2DP audio!\r\n");

    while (elapsed_ms < duration_ms) {
        uint32_t irq_pend = 0U;
        uint32_t dbg_dst  = 0U;

        axi_dmac_read(rx_dmac, AXI_DMAC_REG_IRQ_PENDING, &irq_pend);
        if (irq_pend & AXI_DMAC_IRQ_EOT) {
            hw_write_off = total_bytes;
            printf("[SNF-S5] Buffer full (%lu KB) at %lu ms!\r\n",
                   (unsigned long)(total_bytes / 1024U), (unsigned long)elapsed_ms);
            break;
        }

        axi_dmac_read(rx_dmac, AXI_DMAC_REG_CURRENT_DEST_ADDRESS, &dbg_dst);
        if (dbg_dst >= dst_ddr_addr && dbg_dst <= (dst_ddr_addr + total_bytes)) {
            hw_write_off = dbg_dst - dst_ddr_addr;
        }

        if ((elapsed_ms % 2000U) == 0U && elapsed_ms > 0U) {
            printf("[SNF-S5] t=%lu s | DDR3=%lu KB | ",
                   (unsigned long)(elapsed_ms / 1000U), (unsigned long)(hw_write_off / 1024U));
            sniffer_s5_print_status();
        }

        no_os_mdelay(10);
        elapsed_ms += 10U;
    }

    axi_dmac_transfer_stop(rx_dmac);
    snf5_dmac_clear_irq(rx_dmac);

    if (hw_write_off > 0U) {
        Xil_DCacheInvalidateRange((uintptr_t)dst_ddr_addr, (hw_write_off + 31U) & ~31U);
    }

    sniffer_s5_print_status();
    uint32_t dump_words = (hw_write_off > 0U) ? ((hw_write_off + 3U) / 4U) : (total_bytes / 4U);
    printf("[SNF-S5] XSCT dump command:\r\n");
    printf("  mrd -bin -file E:/projects/FPGA_Works/BT_PFB/sim_data/stage5_bredr.bin 0x%08lX %lu\r\n",
           (unsigned long)dst_ddr_addr, (unsigned long)dump_words);
    return (int32_t)hw_write_off;
}
