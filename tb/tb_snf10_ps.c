/* Offline only. Build with host GCC -O2 -fwhole-program, the Vitis app src
 * and BSP include paths. No FPGA, DMA, radio, socket or GEM access. */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "xil_io.h"
#include "../antsdr_e310_bt_pfb/app_e310_stage5/pfb_hop_tracker.h"
#include "../antsdr_e310_bt_pfb/app_e310_stage5/pfb_sniffer_s5.h"
#undef snprintf /* ad9361_util.h disables snprintf on Windows only */

static uint32_t regs[0x200 / 4];
static uint32_t phase_at_commit;
static unsigned mask_writes;
#define REG(off) regs[(off) / 4]
static void mock_write(uint32_t addr, uint32_t data)
{
    uint32_t off = addr - PFB_SNIFFER_BASEADDR;
    assert(off < sizeof(regs));
    if (off == SNF5_REG_BR_ENABLE) ++mask_writes;
    if (off == SNF9_REG_HOP_PAGE_CTRL) phase_at_commit = REG(SNF10_REG_HOP_PAGE_PHASE);
    REG(off) = data;
}
#define Xil_In32(addr) REG((addr) - PFB_SNIFFER_BASEADDR)
#define Xil_Out32(addr, data) mock_write((addr), (data))
#define ad9361_rx_fastlock_recall(phy, n) ((void)0)
#define PFB_ETH_HOST_TEST
#include "../antsdr_e310_bt_pfb/app_e310_stage3/pfb_sniffer_s3.c"
#include "../antsdr_e310_bt_pfb/app_e310_stage5/pfb_sniffer_s5.c"
#include "../antsdr_e310_bt_pfb/app_e310_stage5/pfb_hop_tracker.c"
#include "../antsdr_e310_bt_pfb/app_e310_stage5/pfb_eth_udp.c"

static char reply[512];
static int32_t eth_tx_raw(const uint8_t *frame, uint16_t len)
{
    assert(len >= 42 && len - 42 < sizeof(reply));
    memcpy(reply, frame + 42, len - 42);
    reply[len - 42] = 0;
    return 0;
}

static void cmd(const char *text, const char *prefix)
{
    pfb_eth_ctx_t ctx = {0};
    uint8_t mac[6] = {0}, stop = 0;
    reply[0] = 0;
    eth_handle_udp_cmd(&ctx, mac, 0, 0, (const uint8_t *)text, strlen(text), &stop);
    if (strncmp(reply, prefix, strlen(prefix)))
        fprintf(stderr, "command [%s]: expected [%s], got [%s]\n", text, prefix, reply);
    assert(!strncmp(reply, prefix, strlen(prefix)));
}

static void test_page(void)
{
    unsigned before;
    s_hop.initialized = s_hop.pl_hw = 1;
    s_hop.num_profs = 2;
    s_hop.profs = s_plan_48ch;
    REG(SNF5_REG_VERSION) = SNF10_VER_DSP_IQ;
    REG(SNF5_REG_BR_ENABLE) = 7;
    REG(SNF5_REG_BR_LAP(2)) = 0x123456;
    cmd("MODE 1 1 1 2 1", "ACK MODE 1 1 1");
    cmd("PAIR 1 010203 040506", "ACK PAIR 1");
    cmd("HOP PAGE 1010203 2040506 1 31 1 3 2 25 2047 2046", "ACK HOP PAGE ");
    assert(phase_at_commit == 0x07FE07FF && REG(SNF5_REG_BR_ENABLE) == 12);
    assert((REG(SNF7_REG_HOP_CTRL) & 0x13) == 0x12);
    assert((REG(SNF9_REG_HOP_PAGE_CTRL) & 15) == 15);
    cmd("HOP PAGE 1 2 1 2 1 3 2 25 0", "ERR HOP PAGE");
    cmd("HOP PAGE 1 2 1 2 1 3 2 25 1 2048", "ERR HOP PAGE");
    cmd("HOP PAGE 1 2 1 2 1 3 2 25 -1 12", "ERR HOP PAGE");
    cmd("HOP PAGE 1 2 1 2 1 3 2 25 1 2junk", "ERR HOP PAGE");
    assert(phase_at_commit == 0x07FE07FF);
    cmd("HOP PAGE 1010203 2040506 0 0 0 0 2 25", "ACK HOP PAGE ");
    assert(phase_at_commit == 0 && (REG(SNF7_REG_HOP_CTRL) & 16));
    REG(SNF7_REG_HOP_STAT_SW_CNT) = REG(SNF7_REG_HOP_STAT_HOLD_CNT) = UINT32_MAX;
    REG(SNF7_REG_HOP_STAT_HIT_CNT) = UINT32_MAX;
    REG(SNF7_REG_HOP_STAT_DRIFT_NS) = 0x80000000;
    REG(SNF10_REG_DSP_STAT) = 0xFF108000;
    cmd("HOP STAT", "ACK HOP STAT ");
    assert(strlen(reply) > 128 && strstr(reply, " pool=16 adj=255"));
    cmd("HOP STOP", "ACK HOP STOP");
    assert(!pfb_hop_is_pair_only() && !(REG(SNF9_REG_HOP_PAGE_CTRL) & 3));
    assert(REG(SNF5_REG_BR_ENABLE) == 7 && REG(SNF5_REG_BR_LAP(2)) == 0x123456);
    assert((REG(SNF5_REG_CTRL) & 0xC7) == 0xC7);
    before = mask_writes;
    cmd("PAIR 0", "ACK PAIR 0");
    cmd("MODE 1 0 0 2 1", "ACK MODE 1 0 0");
    cmd("HOP STOP", "ACK HOP STOP");
    assert(mask_writes == before && (REG(SNF5_REG_CTRL) & 0xC7) == 0xC1);
    cmd("PAIR 1 010203 040506", "ACK PAIR 1");
    cmd("MODE 1 1 2 4 0", "ACK MODE 0 1 2");
    assert((REG(SNF5_REG_CTRL) & 0xC7) == 0x06);
    cmd("HOP STOP", "ACK HOP STOP");
    assert((REG(SNF5_REG_CTRL) & 0xC7) == 0x87);
    assert(REG(SNF5_REG_BR_ENABLE) == 7);
    REG(SNF5_REG_VERSION) = SNF9_VER_PAIR_PAGE;
    REG(SNF10_REG_HOP_PAGE_PHASE) = 0xDEADBEEF;
    cmd("HOP PAGE 1 2 1 3 1 4 2 25 100 200", "ACK HOP PAGE ");
    assert(REG(SNF10_REG_HOP_PAGE_PHASE) == 0xDEADBEEF);
    cmd("HOP STOP", "ACK HOP STOP");
    assert(REG(SNF5_REG_BR_ENABLE) == 7);
}

static void test_dma(void)
{
    uint8_t hdr[32] = {0}, iq[12008] = {0};
    g_eth_track_en = 1;
    put_le32(hdr, SNF_S3_PFBR_MAGIC);
    hdr[5] = 0x54;
    sniffer_s3_on_dma_bytes(hdr, 17);
    sniffer_s3_on_dma_bytes(hdr + 17, 15);
    assert(!g_rx_hdr_pos && !g_rx_skip_bytes);
    hdr[5] = 0x55;
    put_le16(hdr + 22, sizeof(iq));
    sniffer_s3_on_dma_bytes(hdr, 32);
    assert(g_rx_skip_bytes == sizeof(iq));
    put_le32(iq + 8, SNF_S3_PFBS_MAGIC); /* misleading aligned magic in IQ */
    put_le16(iq + 30, 128);
    sniffer_s3_on_dma_bytes(iq, 9001);
    assert(g_rx_skip_bytes == sizeof(iq) - 9001 && !g_rx_pay_aligned);
    sniffer_s3_on_dma_bytes(iq + 9001, sizeof(iq) - 9001);
    put_le32(hdr, SNF_S3_PFBS_MAGIC);
    hdr[5] = 0x20;
    put_le16(hdr + 22, 11);
    sniffer_s3_on_dma_bytes(hdr, 32);
    assert(!g_rx_skip_bytes && g_rx_pay_aligned == 16 && g_rx_pay_len == 11);
    reset_eth_rx_parser();
    put_le32(hdr, SNF_S3_PFBR_MAGIC);
    hdr[5] = 0x55;
    put_le16(hdr + 22, sizeof(iq) + 2);
    sniffer_s3_on_dma_bytes(hdr, 32);
    assert(!g_rx_skip_bytes && g_rx_hdr_pos == 24); /* reject oversize */
}

int main(void)
{
    test_page();
    test_dma();
    puts("PASS: SNF10 PS PAGE, STOP, STAT and split DMA");
    return 0;
}
