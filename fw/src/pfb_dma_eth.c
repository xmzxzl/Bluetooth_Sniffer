/*******************************************************************************
 * File: pfb_dma_eth.c
 * Description:
 *   ANTSDR-E310 Stage 1 PS-side 64-bit DMA Burst Capture & lwIP TCP Streamer.
 ******************************************************************************/
#include "pfb_dma_eth.h"
#include <stdio.h>
#include <string.h>
#include "xil_cache.h"

/* Single axi_dmac transfer limit safety chunk (8 MB per descriptor call; clamped to max_length) */
#define PFB_MAX_SINGLE_XFER_BYTES (8U * 1024U * 1024U)

static void pfb_dmac_clear_pending_irq(struct axi_dmac *dmac)
{
    uint32_t pend = 0;
    axi_dmac_read(dmac, AXI_DMAC_REG_IRQ_PENDING, &pend);
    if (pend) {
        axi_dmac_write(dmac, AXI_DMAC_REG_IRQ_PENDING, pend);
    }
}

int32_t pfb_dma_burst_capture(struct axi_dmac *rx_dmac,
                              uint32_t dst_ddr_addr,
                              uint32_t total_bytes)
{
    int32_t status = 0;
    uint32_t offset = 0;
    uint32_t hw_max = PFB_MAX_SINGLE_XFER_BYTES;

    if (!rx_dmac || total_bytes == 0) {
        return -1;
    }

    /* Respect hardware X_LENGTH width and keep 64-byte alignment */
    if (rx_dmac->max_length > 0 && rx_dmac->max_length < hw_max) {
        hw_max = (rx_dmac->max_length + 1U) & ~0x3FU;
        if (hw_max == 0) {
            hw_max = 65536U;
        }
    }

    /* Reset DMAC cleanly and clear any stale SOT/EOT flags before starting */
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_DISABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_ENABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_MASK, 0x0);
    pfb_dmac_clear_pending_irq(rx_dmac);

    printf("[PFB-DMA] Starting capture: addr=0x%08lX, bytes=%lu (%.2f MB, max_chunk=%lu B)...\r\n",
           (unsigned long)dst_ddr_addr,
           (unsigned long)total_bytes,
           (double)total_bytes / (1024.0 * 1024.0),
           (unsigned long)hw_max);

    while (offset < total_bytes) {
        uint32_t remain = total_bytes - offset;
        uint32_t xfer_sz = (remain > hw_max) ? hw_max : remain;

        /* Must clear IRQ_PENDING before each polled transfer (ADI axi_dmac.c does not clear it) */
        pfb_dmac_clear_pending_irq(rx_dmac);

        struct axi_dma_transfer xfer = {
            .size          = xfer_sz,
            .transfer_done = 0,
            .cyclic        = NO,
            .src_addr      = 0,
            .dest_addr     = dst_ddr_addr + offset
        };

        status = axi_dmac_transfer_start(rx_dmac, &xfer);
        if (status < 0) {
            uint32_t q_reg = 0, ctrl_reg = 0;
            axi_dmac_read(rx_dmac, AXI_DMAC_REG_TRANSFER_SUBMIT, &q_reg);
            axi_dmac_read(rx_dmac, AXI_DMAC_REG_CTRL, &ctrl_reg);
            printf("[PFB-DMA][ERROR] axi_dmac_transfer_start failed: %ld (offset=%lu, submit=0x%lx, ctrl=0x%lx)\r\n",
                   (long)status, (unsigned long)offset, (unsigned long)q_reg, (unsigned long)ctrl_reg);
            return status;
        }

        status = axi_dmac_transfer_wait_completion(rx_dmac, 3000);
        if (status < 0) {
            printf("[PFB-DMA][ERROR] axi_dmac_transfer_wait_completion timeout: %ld (offset=%lu)\r\n",
                   (long)status, (unsigned long)offset);
            return status;
        }

        pfb_dmac_clear_pending_irq(rx_dmac);
        offset += xfer_sz;
    }

    Xil_DCacheInvalidateRange((uintptr_t)dst_ddr_addr, total_bytes);

    printf("[PFB-DMA] Capture complete! %lu bytes ready in DDR3.\r\n", (unsigned long)total_bytes);
    printf("[PFB-DMA] XSCT dump command:\r\n");
    printf("  mrd -bin -file E:/projects/FPGA_Works/BT_PFB/sim_data/pfb_dma_capture.bin 0x%08lX %lu\r\n",
           (unsigned long)dst_ddr_addr,
           (unsigned long)(total_bytes / 4U));
    return 0;
}

#ifdef PFB_ENABLE_LWIP
/* ============================================================================
 * Optional Live Gigabit Ethernet Streaming via Xilinx lwIP211 (Raw API)
 * Static IP: 192.168.1.10 / Netmask: 255.255.255.0 / TCP Port: 5000
 * ============================================================================ */
#include "xparameters.h"
#include "netif/xadapter.h"
#include "lwip/init.h"
#include "lwip/tcp.h"
#include "lwip/ip_addr.h"

static struct netif g_netif;
static struct tcp_pcb *g_client_pcb = NULL;
static volatile int g_client_connected = 0;

static err_t pfb_tcp_recv_cb(void *arg, struct tcp_pcb *tpcb, struct pbuf *p, err_t err)
{
    (void)arg;
    (void)err;
    if (!p) {
        tcp_close(tpcb);
        g_client_pcb = NULL;
        g_client_connected = 0;
        printf("[PFB-ETH] Client disconnected.\r\n");
        return ERR_OK;
    }
    tcp_recved(tpcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void pfb_tcp_err_cb(void *arg, err_t err)
{
    (void)arg;
    printf("[PFB-ETH] TCP error %d, resetting connection.\r\n", (int)err);
    g_client_pcb = NULL;
    g_client_connected = 0;
}

static err_t pfb_tcp_accept_cb(void *arg, struct tcp_pcb *newpcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !newpcb) {
        return ERR_VAL;
    }
    g_client_pcb = newpcb;
    g_client_connected = 1;
    tcp_recv(newpcb, pfb_tcp_recv_cb);
    tcp_err(newpcb, pfb_tcp_err_cb);
    printf("[PFB-ETH] PC client connected! Starting live DMA stream...\r\n");
    return ERR_OK;
}

static int tcp_send_blocking(struct tcp_pcb *pcb, const uint8_t *buf, uint32_t len)
{
    uint32_t sent = 0;
    while (sent < len && g_client_connected) {
        xemacif_input(&g_netif);
        uint32_t avail = tcp_sndbuf(pcb);
        if (avail == 0) {
            tcp_output(pcb);
            continue;
        }
        uint32_t chunk = (len - sent < avail) ? (len - sent) : avail;
        if (chunk > 8192U) {
            chunk = 8192U;
        }
        err_t e = tcp_write(pcb, buf + sent, chunk, TCP_WRITE_FLAG_COPY);
        if (e == ERR_OK) {
            sent += chunk;
        } else if (e == ERR_MEM) {
            tcp_output(pcb);
        } else {
            return -1;
        }
    }
    tcp_output(pcb);
    return g_client_connected ? 0 : -1;
}

int32_t pfb_eth_stream_server_run(struct axi_dmac *rx_dmac, uint32_t ch_mask)
{
    ip_addr_t ipaddr, netmask, gw;
    unsigned char mac_addr[6] = {0x00, 0x0A, 0x35, 0x00, 0x01, 0x10};

    IP4_ADDR(&ipaddr,  192, 168, 1, 10);
    IP4_ADDR(&netmask, 255, 255, 255, 0);
    IP4_ADDR(&gw,      192, 168, 1, 1);

    lwip_init();
    if (!xemac_add(&g_netif, &ipaddr, &netmask, &gw, mac_addr, XPAR_XEMACPS_0_BASEADDR)) {
        printf("[PFB-ETH][ERROR] xemac_add failed!\r\n");
        return -1;
    }
    netif_set_default(&g_netif);
    netif_set_up(&g_netif);

    struct tcp_pcb *listen_pcb = tcp_new();
    if (!listen_pcb || tcp_bind(listen_pcb, IP_ADDR_ANY, PFB_ETH_PORT) != ERR_OK) {
        printf("[PFB-ETH][ERROR] TCP bind port %u failed!\r\n", PFB_ETH_PORT);
        return -1;
    }
    listen_pcb = tcp_listen(listen_pcb);
    tcp_accept(listen_pcb, pfb_tcp_accept_cb);

    printf("[PFB-ETH] Listening on 192.168.1.10:%u (ch_mask=0x%08lX)...\r\n",
           PFB_ETH_PORT, (unsigned long)ch_mask);

    uint32_t seq = 0;
    uint32_t ping_addr[2] = {
        PFB_DMA_DDR_BASE,
        PFB_DMA_DDR_BASE + PFB_DMA_CHUNK_BYTES
    };
    int cur = 0;

    while (1) {
        xemacif_input(&g_netif);
        if (!g_client_connected || !g_client_pcb) {
            continue;
        }

        struct axi_dma_transfer xfer = {
            .size          = PFB_DMA_CHUNK_BYTES,
            .transfer_done = 0,
            .cyclic        = NO,
            .src_addr      = 0,
            .dest_addr     = ping_addr[cur]
        };

        pfb_dmac_clear_pending_irq(rx_dmac);
        if (axi_dmac_transfer_start(rx_dmac, &xfer) == 0 &&
            axi_dmac_transfer_wait_completion(rx_dmac, 500) == 0) {
            pfb_dmac_clear_pending_irq(rx_dmac);
            Xil_DCacheInvalidateRange((uintptr_t)ping_addr[cur], PFB_DMA_CHUNK_BYTES);

            pfb_stream_hdr_t hdr = {
                .magic         = PFB_STREAM_MAGIC,
                .seq_num       = seq++,
                .ch_mask       = ch_mask,
                .payload_bytes = PFB_DMA_CHUNK_BYTES
            };

            if (tcp_send_blocking(g_client_pcb, (const uint8_t *)&hdr, sizeof(hdr)) < 0 ||
                tcp_send_blocking(g_client_pcb, (const uint8_t *)(uintptr_t)ping_addr[cur], PFB_DMA_CHUNK_BYTES) < 0) {
                g_client_connected = 0;
            }
            cur ^= 1;
        }
    }
    return 0;
}
#endif /* PFB_ENABLE_LWIP */
