/*******************************************************************************
 * File: pfb_eth_udp.c
 * Description:
 *   ANTSDR-E310 Bare-Metal Gigabit Ethernet (Zynq-7020 GEM0 / xemacps)
 *   Zero-Dependency Real-Time UDP Streamer for 32-Ch Dual-Mode BLE + BR/EDR.
 ******************************************************************************/
#include "pfb_eth_udp.h"
#include "pfb_sniffer_s5.h"
#include "pfb_sniffer_s3.h"
#include "pfb_hop_tracker.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xparameters.h"
#include "xemacps.h"
#include "xemacps_bdring.h"
#include "xemacps_bd.h"
#include "xil_io.h"
#include "xil_cache.h"
#include "xil_mmu.h"
#include "no_os_delay.h"

/* Zynq-7020 SLCR registers for GEM0 RGMII clock divisor programming */
#define SLCR_LOCK_ADDR             0xF8000004U
#define SLCR_UNLOCK_ADDR           0xF8000008U
#define SLCR_GEM0_CLK_CTRL_ADDR    0xF8000140U
#define SLCR_UNLOCK_KEY            0x0000DF0DU
#define SLCR_LOCK_KEY              0x0000767BU

/* IEEE 802.3 Clause-22 standard PHY MII registers */
#define PHY_REG_BMCR               0U
#define PHY_REG_BMSR               1U
#define PHY_REG_ID1                2U
#define PHY_REG_ID2                3U
#define PHY_REG_ANAR               4U
#define PHY_REG_ANLPAR             5U
#define PHY_REG_1000_CTRL          9U
#define PHY_REG_1000_STAT          10U

/* Uncached DDR3 memory layout inside 1 MB section @ PFB_ETH_UNCACHED_BASE */
#define ETH_NUM_RX_BD              64U
#define ETH_NUM_TX_BD              64U
#define ETH_BUF_STRIDE             1600U
#define ETH_RX_BD_ADDR             (PFB_ETH_UNCACHED_BASE + 0x00000U)
#define ETH_TX_BD_ADDR             (PFB_ETH_UNCACHED_BASE + 0x01000U)
#define ETH_RX_BUF_BASE            (PFB_ETH_UNCACHED_BASE + 0x10000U)
#define ETH_TX_BUF_BASE            (PFB_ETH_UNCACHED_BASE + 0x30000U)

static XEmacPs s_emac;
static uint8_t s_eth_ready = 0U;
static uint32_t s_tx_buf_idx = 0U;
static uint16_t s_ip_id = 1U;
static uint32_t s_phy_addr = 32U;
static uint16_t s_phy_id1 = 0U;
static uint8_t  s_link_up = 0U;
static uint32_t s_rx_eth_frames = 0U;

static uint64_t read_pl_ts_ns(void);

/* HOP PAGE's optional suffix must contain both decimal slot phases or neither. */
static int parse_page_phases(const char *s, uint16_t phase[2])
{
    unsigned i;
    char *end;
    s += strspn(s, " \t\r\n");
    phase[0] = phase[1] = 0U;
    if (!*s) return 0;
    for (i = 0; i < 2U; ++i) {
        unsigned long v;
        if (*s < '0' || *s > '9') return -1;
        v = strtoul(s, &end, 10);
        if (v > 2047UL) return -1;
        phase[i] = (uint16_t)v;
        s = end + strspn(end, " \t\r\n");
    }
    return *s ? -1 : 0;
}

static int parse_u64_dec(const char *s, uint64_t *out)
{
    uint64_t v = 0ULL;
    int any = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ULL + (uint64_t)(*s - '0');
        s++;
        any = 1;
    }
    if (!any) {
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_hex_bytes(const char *s, uint8_t *out, uint32_t nbytes)
{
    uint32_t i;
    for (i = 0U; i < nbytes; i++) {
        uint8_t hi, lo;
        char c0 = s[2U * i];
        char c1 = s[2U * i + 1U];
        if (c0 >= '0' && c0 <= '9') hi = (uint8_t)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (uint8_t)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F') hi = (uint8_t)(c0 - 'A' + 10);
        else return -1;
        if (c1 >= '0' && c1 <= '9') lo = (uint8_t)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (uint8_t)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') lo = (uint8_t)(c1 - 'A' + 10);
        else return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* Byte-order helpers */
static inline void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)(v >> 8);
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint16_t inet_checksum(const uint8_t *buf, uint32_t len)
{
    uint32_t sum = 0U;
    uint32_t i = 0U;
    while (i + 1U < len) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1U];
        i += 2U;
    }
    if (i < len) {
        sum += ((uint32_t)buf[i] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

static void print_ipv4(uint32_t ip)
{
    printf("%u.%u.%u.%u",
           (unsigned)((ip >> 24) & 0xFFU),
           (unsigned)((ip >> 16) & 0xFFU),
           (unsigned)((ip >> 8) & 0xFFU),
           (unsigned)(ip & 0xFFU));
}

/* Reclaim any completed TX BDs so the TX ring never stalls */
static void eth_reclaim_tx_bds(void)
{
    XEmacPs_BdRing *txring = &XEmacPs_GetTxRing(&s_emac);
    XEmacPs_Bd *bdptr = NULL;
    u32 num = XEmacPs_BdRingFromHwTx(txring, ETH_NUM_TX_BD, &bdptr);
    if (num > 0U) {
        XEmacPs_BdRingFree(txring, num, bdptr);
    }
}

/* Low-level raw Ethernet frame TX (copies into next uncached TX slot) */
#ifdef PFB_ETH_HOST_TEST
static int32_t eth_tx_raw(const uint8_t *frame, uint16_t len);
#else
static int32_t eth_tx_raw(const uint8_t *frame, uint16_t len)
{
    XEmacPs_BdRing *txring = &XEmacPs_GetTxRing(&s_emac);
    XEmacPs_Bd *bdptr = NULL;
    uint8_t *txbuf;
    uint16_t wire_len = (len < 60U) ? 60U : len;
    uint32_t tries = 0U;

    if (!s_eth_ready || wire_len > 1514U) {
        return -1;
    }

    eth_reclaim_tx_bds();
    while (XEmacPs_BdRingAlloc(txring, 1U, &bdptr) != XST_SUCCESS) {
        eth_reclaim_tx_bds();
        if (++tries > 20000U) {
            return -2;
        }
    }

    txbuf = (uint8_t *)(uintptr_t)(ETH_TX_BUF_BASE + (s_tx_buf_idx * ETH_BUF_STRIDE));
    s_tx_buf_idx = (s_tx_buf_idx + 1U) % ETH_NUM_TX_BD;

    memcpy(txbuf, frame, len);
    if (wire_len > len) {
        memset(txbuf + len, 0, (size_t)(wire_len - len));
    }

    /* CRITICAL for Zynq GEM0 TX DMA:
     * Write Address, Length, and LAST bit FIRST while TX_USED=1, issue a DSB
     * barrier, and ONLY THEN clear TX_USED=0 so GEM0 never fetches a BD with
     * USED=0 and LAST=0 mid-update (which caused 50% alternating packet drops)!
     */
    XEmacPs_BdSetAddressTx(bdptr, (UINTPTR)txbuf);
    XEmacPs_BdSetLength(bdptr, (u32)wire_len);
    XEmacPs_BdSetLast(bdptr);
    __asm__ __volatile__("dsb" ::: "memory");
    XEmacPs_BdClearTxUsed(bdptr);
    __asm__ __volatile__("dsb" ::: "memory");

    if (XEmacPs_BdRingToHw(txring, 1U, bdptr) != XST_SUCCESS) {
        XEmacPs_BdRingUnAlloc(txring, 1U, bdptr);
        return -3;
    }
    XEmacPs_Transmit(&s_emac);
    return 0;
}
#endif

/* Send an ARP Request or ARP Reply */
static int32_t eth_send_arp(const pfb_eth_ctx_t *ctx,
                            uint16_t opcode,
                            const uint8_t target_mac[6],
                            uint32_t target_ip)
{
    uint8_t pkt[60];
    memset(pkt, 0, sizeof(pkt));

    if (opcode == 1U) {
        memset(pkt + 0, 0xFF, 6);          /* Broadcast Ethernet dst */
    } else {
        memcpy(pkt + 0, target_mac, 6);
    }
    memcpy(pkt + 6, ctx->board_mac, 6);
    put_be16(pkt + 12, 0x0806U);           /* EtherType = ARP */

    put_be16(pkt + 14, 1U);                /* HTYPE = Ethernet */
    put_be16(pkt + 16, 0x0800U);           /* PTYPE = IPv4 */
    pkt[18] = 6U;                          /* HLEN */
    pkt[19] = 4U;                          /* PLEN */
    put_be16(pkt + 20, opcode);            /* 1=Request, 2=Reply */
    memcpy(pkt + 22, ctx->board_mac, 6);
    put_be32(pkt + 28, ctx->board_ip);
    if (opcode == 2U) {
        memcpy(pkt + 32, target_mac, 6);
    }
    put_be32(pkt + 38, target_ip);

    return eth_tx_raw(pkt, 42U);
}

/* Send a raw IPv4 UDP packet to (dst_mac, dst_ip, dst_port) */
static int32_t eth_send_udp_to(const pfb_eth_ctx_t *ctx,
                               const uint8_t dst_mac[6],
                               uint32_t dst_ip,
                               uint16_t dst_port,
                               const uint8_t *payload,
                               uint16_t pay_len)
{
    uint8_t frame[1514];
    uint16_t udp_len = (uint16_t)(8U + pay_len);
    uint16_t ip_len  = (uint16_t)(20U + udp_len);
    uint16_t tot_len = (uint16_t)(14U + ip_len);
    uint16_t csum;

    if (tot_len > sizeof(frame)) {
        return -1;
    }

    /* Ethernet Header (14 B) */
    memcpy(frame + 0, dst_mac, 6);
    memcpy(frame + 6, ctx->board_mac, 6);
    put_be16(frame + 12, 0x0800U);

    /* IPv4 Header (20 B) */
    frame[14] = 0x45U;
    frame[15] = 0x00U;
    put_be16(frame + 16, ip_len);
    put_be16(frame + 18, s_ip_id++);
    put_be16(frame + 20, 0x4000U); /* Don't Fragment */
    frame[22] = 64U;               /* TTL */
    frame[23] = 17U;               /* Protocol = UDP */
    put_be16(frame + 24, 0U);
    put_be32(frame + 26, ctx->board_ip);
    put_be32(frame + 30, dst_ip);
    csum = inet_checksum(frame + 14, 20U);
    put_be16(frame + 24, csum);

    /* UDP Header (8 B) */
    put_be16(frame + 34, ctx->udp_port);
    put_be16(frame + 36, dst_port);
    put_be16(frame + 38, udp_len);
    put_be16(frame + 40, 0U); /* UDP checksum optional in IPv4 (RFC 768) */

    if (pay_len > 0U && payload != NULL) {
        memcpy(frame + 42, payload, pay_len);
    }

    return eth_tx_raw(frame, tot_len);
}

/* Program Zynq-7020 SLCR GEM0 RGMII clock divisors for 1000 / 100 / 10 Mbps */
static void eth_set_slcr_clk(uint16_t speed)
{
    uint32_t div0 = XPAR_XEMACPS_0_ENET_SLCR_1000Mbps_DIV0;
    uint32_t div1 = XPAR_XEMACPS_0_ENET_SLCR_1000Mbps_DIV1;
    uint32_t reg;

    if (speed == 100U) {
        div0 = XPAR_XEMACPS_0_ENET_SLCR_100Mbps_DIV0;
        div1 = XPAR_XEMACPS_0_ENET_SLCR_100Mbps_DIV1;
    } else if (speed == 10U) {
        div0 = XPAR_XEMACPS_0_ENET_SLCR_10Mbps_DIV0;
        div1 = XPAR_XEMACPS_0_ENET_SLCR_10Mbps_DIV1;
    }

    Xil_Out32(SLCR_UNLOCK_ADDR, SLCR_UNLOCK_KEY);
    reg = Xil_In32(SLCR_GEM0_CLK_CTRL_ADDR);
    reg &= ~((0x3FU << 20) | (0x3FU << 8));
    reg |= ((div1 & 0x3FU) << 20) | ((div0 & 0x3FU) << 8) | 0x01U;
    Xil_Out32(SLCR_GEM0_CLK_CTRL_ADDR, reg);
    Xil_Out32(SLCR_LOCK_ADDR, SLCR_LOCK_KEY);
}

/* Read negotiated speed from Marvell 88E151x (ID=0x0141) or generic Clause-22 PHY */
static uint16_t eth_phy_read_speed(XEmacPs *emac, uint32_t phy_addr, uint16_t id1, uint8_t *out_link_up)
{
    u16 bmsr = 0U, anar = 0U, anlpar = 0U, gctrl = 0U, gstat = 0U, pssr = 0U;
    uint16_t speed = 1000U;

    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_BMSR, &bmsr);
    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_BMSR, &bmsr);
    if (out_link_up) {
        *out_link_up = ((bmsr & 0x0004U) != 0U) ? 1U : 0U;
    }
    if ((bmsr & 0x0004U) == 0U) {
        return 1000U;
    }

    if (id1 == 0x0141U) {
        /* Marvell 88E1512/88E1518 Page 0 Reg 17 (Copper Specific Status Register) */
        XEmacPs_PhyWrite(emac, phy_addr, 22U, 0U);
        XEmacPs_PhyRead(emac, phy_addr, 17U, &pssr);
        if ((pssr & 0x0800U) != 0U) { /* Speed & Duplex Resolved */
            uint16_t sc = (uint16_t)((pssr >> 14) & 0x03U);
            if (sc == 2U) {
                return 1000U;
            } else if (sc == 1U) {
                return 100U;
            } else {
                return 10U;
            }
        }
    }

    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_1000_CTRL, &gctrl);
    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_1000_STAT, &gstat);
    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_ANAR, &anar);
    XEmacPs_PhyRead(emac, phy_addr, PHY_REG_ANLPAR, &anlpar);

    if (((gctrl & 0x0200U) && (gstat & 0x0800U)) ||
        ((gctrl & 0x0100U) && (gstat & 0x0400U))) {
        speed = 1000U;
    } else if (((anar & anlpar) & 0x0180U) != 0U) {
        speed = 100U;
    } else {
        speed = 10U;
    }
    return speed;
}

/* Standard IEEE 802.3 + Marvell 88E1512 RGMII Delay PHY init & speed detection */
static uint16_t eth_phy_autoneg_speed(XEmacPs *emac)
{
    uint32_t addr;
    u16 id1 = 0U, id2 = 0U, bmsr = 0U, reg = 0U;
    uint32_t wait_ms;
    uint16_t speed = 1000U;

    s_phy_addr = 32U;
    s_phy_id1  = 0U;
    s_link_up  = 0U;

    XEmacPs_SetMdioDivisor(emac, MDC_DIV_224);

    for (addr = 0U; addr < 32U; addr++) {
        if (XEmacPs_PhyRead(emac, addr, PHY_REG_ID1, &id1) == XST_SUCCESS &&
            XEmacPs_PhyRead(emac, addr, PHY_REG_ID2, &id2) == XST_SUCCESS) {
            if (id1 != 0xFFFFU && id1 != 0x0000U) {
                s_phy_addr = addr;
                s_phy_id1  = id1;
                break;
            }
        }
    }

    if (s_phy_addr >= 32U) {
        printf("[ETH][WARN] No MDIO PHY found; defaulting GEM0 to 1000 Mbps.\r\n");
        return 1000U;
    }

    printf("[ETH] Found PHY @ MDIO addr=%lu (ID=0x%04X:0x%04X)\r\n",
           (unsigned long)s_phy_addr, (unsigned)id1, (unsigned)id2);

    /* Marvell 88E1512/88E1518 (ID=0x0141): MUST enable RGMII TX/RX 2ns clock delay! */
    if (id1 == 0x0141U) {
        XEmacPs_PhyWrite(emac, s_phy_addr, 22U, 2U);       /* Select Page 2 (MAC Specific) */
        XEmacPs_PhyRead(emac, s_phy_addr, 21U, &reg);
        reg |= 0x0030U;                                     /* Bit 4: RGMII TX delay, Bit 5: RX delay */
        XEmacPs_PhyWrite(emac, s_phy_addr, 21U, reg);
        XEmacPs_PhyWrite(emac, s_phy_addr, 22U, 0U);       /* Back to Page 0 (Copper) */

        /* Advertise 10/100/1000 Full-Duplex & Soft-Reset + Restart Auto-Neg */
        XEmacPs_PhyWrite(emac, s_phy_addr, PHY_REG_ANAR, 0x01E1U);
        XEmacPs_PhyWrite(emac, s_phy_addr, PHY_REG_1000_CTRL, 0x0300U);
        XEmacPs_PhyWrite(emac, s_phy_addr, PHY_REG_BMCR, 0x9140U);
        no_os_mdelay(50);
        printf("[ETH] Marvell 88E1512 RGMII TX/RX delay enabled (Page2 Reg21=0x%04X), waiting for link...\r\n",
               (unsigned)reg);
    }

    for (wait_ms = 0U; wait_ms < 5000U; wait_ms += 50U) {
        XEmacPs_PhyRead(emac, s_phy_addr, PHY_REG_BMSR, &bmsr);
        XEmacPs_PhyRead(emac, s_phy_addr, PHY_REG_BMSR, &bmsr);
        if ((bmsr & 0x0024U) == 0x0024U) { /* Link Up + Auto-Neg Complete */
            break;
        }
        no_os_mdelay(50);
    }

    speed = eth_phy_read_speed(emac, s_phy_addr, s_phy_id1, &s_link_up);
    if (!s_link_up) {
        printf("[ETH][WARN] Ethernet cable not linked yet (BMSR=0x%04X); will auto-detect on plug-in!\r\n",
               (unsigned)bmsr);
        return 1000U;
    }

    printf("[ETH] Link UP! Negotiated speed = %u Mbps Full-Duplex.\r\n", (unsigned)speed);
    return speed;
}

int32_t pfb_eth_init(pfb_eth_ctx_t *ctx,
                     uint32_t board_ip,
                     uint32_t host_ip,
                     uint16_t udp_port)
{
    XEmacPs_Config *cfg;
    XEmacPs_Bd bd_template;
    XEmacPs_Bd *bdptr = NULL;
    XEmacPs_BdRing *rxring;
    XEmacPs_BdRing *txring;
    uint32_t i;
    LONG st;

    if (!ctx) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->board_ip  = board_ip;
    ctx->host_ip   = host_ip;
    ctx->udp_port  = udp_port;
    ctx->host_port = udp_port;
    ctx->board_mac[0] = 0x00U;
    ctx->board_mac[1] = 0x0AU;
    ctx->board_mac[2] = 0x35U;
    ctx->board_mac[3] = 0x00U;
    ctx->board_mac[4] = 0xE3U;
    ctx->board_mac[5] = 0x10U;

    /* Mark 1 MB Ethernet BD/Buffer section Non-Cacheable (zero cache hazards!) */
    Xil_SetTlbAttributes((INTPTR)PFB_ETH_UNCACHED_BASE, NORM_NONCACHE);
    {
        volatile uint32_t *bd_mem = (volatile uint32_t *)(uintptr_t)ETH_RX_BD_ADDR;
        for (i = 0U; i < (0x2000U / 4U); i++) {
            bd_mem[i] = 0U;
        }
    }

    cfg = XEmacPs_LookupConfig(XPAR_XEMACPS_0_DEVICE_ID);
    if (!cfg) {
        printf("[ETH][ERROR] XEmacPs_LookupConfig failed!\r\n");
        return -1;
    }

    st = XEmacPs_CfgInitialize(&s_emac, cfg, cfg->BaseAddress);
    if (st != XST_SUCCESS) {
        printf("[ETH][ERROR] XEmacPs_CfgInitialize failed: %ld\r\n", (long)st);
        return -2;
    }

    XEmacPs_Stop(&s_emac);
    XEmacPs_SetMacAddress(&s_emac, ctx->board_mac, 1U);
    XEmacPs_SetOptions(&s_emac,
                       XEMACPS_BROADCAST_OPTION |
                       XEMACPS_FCS_STRIP_OPTION |
                       XEMACPS_FCS_INSERT_OPTION);
    XEmacPs_ClearOptions(&s_emac,
                         XEMACPS_TX_CHKSUM_ENABLE_OPTION |
                         XEMACPS_RX_CHKSUM_ENABLE_OPTION);

    /* Auto-detect PHY speed and configure Zynq SLCR RGMII clock */
    ctx->link_speed = eth_phy_autoneg_speed(&s_emac);
    eth_set_slcr_clk(ctx->link_speed);
    XEmacPs_SetOperatingSpeed(&s_emac, ctx->link_speed);
    no_os_mdelay(10);

    /* Create RX BD Ring and pre-populate 64 uncached RX buffers */
    rxring = &XEmacPs_GetRxRing(&s_emac);
    XEmacPs_BdClear(&bd_template);
    st = XEmacPs_BdRingCreate(rxring,
                              (UINTPTR)ETH_RX_BD_ADDR,
                              (UINTPTR)ETH_RX_BD_ADDR,
                              XEMACPS_BD_ALIGNMENT,
                              ETH_NUM_RX_BD);
    if (st != XST_SUCCESS) {
        printf("[ETH][ERROR] RX BdRingCreate failed: %ld\r\n", (long)st);
        return -3;
    }
    XEmacPs_BdRingClone(rxring, &bd_template, XEMACPS_RECV);

    st = XEmacPs_BdRingAlloc(rxring, ETH_NUM_RX_BD, &bdptr);
    if (st != XST_SUCCESS) {
        return -4;
    }
    {
        XEmacPs_Bd *cur = bdptr;
        for (i = 0U; i < ETH_NUM_RX_BD; i++) {
            UINTPTR buf_addr = (UINTPTR)(ETH_RX_BUF_BASE + i * ETH_BUF_STRIDE);
            XEmacPs_BdSetAddressRx(cur, buf_addr);
            cur = XEmacPs_BdRingNext(rxring, cur);
        }
    }
    XEmacPs_BdRingToHw(rxring, ETH_NUM_RX_BD, bdptr);

    /* Create TX BD Ring */
    txring = &XEmacPs_GetTxRing(&s_emac);
    XEmacPs_BdClear(&bd_template);
    XEmacPs_BdSetStatus(&bd_template, XEMACPS_TXBUF_USED_MASK);
    st = XEmacPs_BdRingCreate(txring,
                              (UINTPTR)ETH_TX_BD_ADDR,
                              (UINTPTR)ETH_TX_BD_ADDR,
                              XEMACPS_BD_ALIGNMENT,
                              ETH_NUM_TX_BD);
    if (st != XST_SUCCESS) {
        printf("[ETH][ERROR] TX BdRingCreate failed: %ld\r\n", (long)st);
        return -5;
    }
    XEmacPs_BdRingClone(txring, &bd_template, XEMACPS_SEND);

    s_tx_buf_idx = 0U;
    XEmacPs_Start(&s_emac);
    s_eth_ready = 1U;

    printf("[ETH] GEM0 Ready! Board=");
    print_ipv4(ctx->board_ip);
    printf(" -> Host=");
    print_ipv4(ctx->host_ip);
    printf(":%u (%u Mbps)\r\n", (unsigned)ctx->udp_port, (unsigned)ctx->link_speed);

    /* Proactively ARP the default PC host */
    eth_send_arp(ctx, 1U, ctx->host_mac, ctx->host_ip);
    return 0;
}

static int parse_mac_colon(const char *s, uint8_t out_be[6])
{
    uint32_t idx = 0U;
    if (!s || !out_be) {
        return -1;
    }
    while (*s != '\0' && idx < 6U) {
        char c0, c1;
        uint8_t hi, lo;
        while (*s == ' ' || *s == '\t' || *s == ':' || *s == '-') {
            s++;
        }
        c0 = s[0];
        c1 = s[1];
        if (c0 == '\0' || c1 == '\0') {
            return -1;
        }
        if (c0 >= '0' && c0 <= '9') hi = (uint8_t)(c0 - '0');
        else if (c0 >= 'a' && c0 <= 'f') hi = (uint8_t)(c0 - 'a' + 10);
        else if (c0 >= 'A' && c0 <= 'F') hi = (uint8_t)(c0 - 'A' + 10);
        else return -1;

        if (c1 >= '0' && c1 <= '9') lo = (uint8_t)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') lo = (uint8_t)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') lo = (uint8_t)(c1 - 'A' + 10);
        else return -1;

        out_be[idx++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return (idx == 6U) ? 0 : -1;
}

/* Handle an incoming ASCII UDP Control command from the PC receiver */
static void eth_handle_udp_cmd(pfb_eth_ctx_t *ctx,
                               const uint8_t src_mac[6],
                               uint32_t src_ip,
                               uint16_t src_port,
                               const uint8_t *payload,
                               uint16_t pay_len,
                               uint8_t *stop_flag)
{
    char cmd[128];
    char ack[256]; /* HOP STAT includes signed drift, ppm, pool and adjacent count */
    uint16_t n = (pay_len < (sizeof(cmd) - 1U)) ? pay_len : (uint16_t)(sizeof(cmd) - 1U);
    memcpy(cmd, payload, n);
    cmd[n] = '\0';

    /* Always lock onto the PC host IP/MAC/port while keeping board listen port fixed! */
    memcpy(ctx->host_mac, src_mac, 6);
    ctx->host_ip        = src_ip;
    ctx->host_port      = src_port;
    ctx->host_mac_valid = 1U;
    ctx->rx_ctrl_cmds++;

    if (strncmp(cmd, "HELLO", 5) == 0 || strncmp(cmd, "START", 5) == 0) {
        const char *ver_s = sniffer_s5_has_snf10_dsp() ? "SNF10"
                          : (sniffer_s5_has_page_watch() ? "SNF9"
                          : (sniffer_s5_has_ble_2m_hop() ? "SNF8"
                          : (sniffer_s5_has_pl_hop() ? "SNF7" : "SNF6")));
        snprintf(ack, sizeof(ack), "ACK %s SPEED=%u",
                 ver_s,
                 (unsigned)ctx->link_speed);
        eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        printf("[ETH] PC Connected: ");
        print_ipv4(src_ip);
        printf(":%u (MAC %02X:%02X:%02X:%02X:%02X:%02X)\r\n",
               (unsigned)src_port,
               src_mac[0], src_mac[1], src_mac[2], src_mac[3], src_mac[4], src_mac[5]);
    } else if (strncmp(cmd, "LAP ", 4) == 0) {
        unsigned slot = 2U;
        unsigned long lap = 0UL;
        if (sscanf(cmd + 4, "%u %lx", &slot, &lap) == 2 && slot < 4U) {
            sniffer_s5_set_br_lap((uint8_t)slot, (uint32_t)lap, 1U);
            snprintf(ack, sizeof(ack), "ACK LAP %u %06lX", slot, lap & 0xFFFFFFUL);
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "PAIR ", 5) == 0) {
        unsigned pair_only = 0U;
        unsigned long lap_a = 0UL, lap_b = 0UL;
        unsigned long uap_a = 0UL, uap_b = 0UL;
        int np = sscanf(cmd + 5, "%u %lx %lx %lx %lx", &pair_only, &lap_a, &lap_b, &uap_a, &uap_b);
        if (np >= 1) {
            pfb_hop_set_pair_scope((uint8_t)(pair_only ? 1U : 0U), (uint32_t)lap_a, (uint32_t)lap_b);
            if (np >= 5) {
                pfb_hop_set_pair_uaps((uint8_t)(uap_a & 0xFFUL), (uint8_t)(uap_b & 0xFFUL), 1U, 1U);
                snprintf(ack, sizeof(ack), "ACK PAIR %u %06lX %06lX %02lX %02lX",
                         pair_only ? 1U : 0U, lap_a & 0xFFFFFFUL, lap_b & 0xFFFFFFUL,
                         uap_a & 0xFFUL, uap_b & 0xFFUL);
            } else {
                pfb_hop_set_pair_uaps(0U, 0U, 0U, 0U);
                snprintf(ack, sizeof(ack), "ACK PAIR %u %06lX %06lX",
                         pair_only ? 1U : 0U, lap_a & 0xFFFFFFUL, lap_b & 0xFFFFFFUL);
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "MODE ", 5) == 0) {
        unsigned ble_en = 1U, br_en = 1U, edr_mode = 0U, max_err = 4U, prom_en = 1U;
        if (sscanf(cmd + 5, "%u %u %u %u %u", &ble_en, &br_en, &edr_mode, &max_err, &prom_en) >= 3) {
            uint32_t ctrl = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
            unsigned edr_phase_bit = (edr_mode > 0U) ? 1U : 0U;
            unsigned eff_edr_mode = 0U;
            ctrl &= ~0x000000FFU;
            ctrl |= ((sniffer_s5_has_ble_2m_hop() && ble_en) ? (1U << 7) : 0U)
                  | ((prom_en ? 1U : 0U) << 6)
                  | ((max_err & 7U) << 3) | (edr_phase_bit << 2)
                  | ((br_en ? 1U : 0U) << 1) | (ble_en ? 1U : 0U);
            pfb_hop_set_user_ctrl((uint8_t)ctrl);
            if (pfb_hop_is_pair_only()) {
                ble_en = 0U;
                br_en = 1U;
                prom_en = 0U;
                ctrl = (ctrl & ~0xC3U) | 2U;
            }
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL, ctrl);
            if (sniffer_s5_has_snf10_dsp()) {
                uint8_t want_iq = (edr_mode >= 2U) ? 1U : 0U;
                sniffer_s5_set_edr_iq_en(want_iq);
                eff_edr_mode = edr_phase_bit ? (want_iq ? 2U : 1U) : 0U;
            } else {
                eff_edr_mode = edr_phase_bit;
            }
            {
                uint32_t cur_aa_en = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_AA_ENABLE);
                Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_AA_ENABLE,
                          ble_en ? (cur_aa_en | 0x01U) : 0x00U);
            }
            printf("[ETH] Live MODE switch: BLE=%u BR=%u EDR_Mode=%u max_err=%u Promisc=%u\r\n",
                   ble_en, br_en, eff_edr_mode, max_err, prom_en);
            snprintf(ack, sizeof(ack), "ACK MODE %u %u %u %u %u", ble_en, br_en, eff_edr_mode, max_err, prom_en);
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "DSP STAT", 8) == 0) {
        uint32_t dctrl = sniffer_s5_get_dsp_ctrl();
        uint32_t dstat = sniffer_s5_get_dsp_stat();
        int32_t  ppm_q12 = (int32_t)(int16_t)(dstat & 0xFFFFU);
        unsigned pool_pk = (unsigned)((dstat >> 16) & 0xFFU);
        unsigned adj_sup = (unsigned)((dstat >> 24) & 0xFFU);
        snprintf(ack, sizeof(ack), "ACK DSP STAT ctrl=0x%03lX ppm_q12=%ld pool_peak=%u adj_supp=%u",
                 (unsigned long)(dctrl & 0x3FFU), (long)ppm_q12, pool_pk, adj_sup);
        eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
    } else if (strncmp(cmd, "DSP ", 4) == 0) {
        unsigned cfo_frz = 1U, rel_end = 1U, snr_sh = 1U, adj_m = 1U, ble_err = 1U, ppm_en = 1U, edr_iq = 1U;
        uint32_t old_ctrl = sniffer_s5_get_dsp_ctrl();
        int np = sscanf(cmd + 4, "%u %u %u %u %u %u %u",
                        &cfo_frz, &rel_end, &snr_sh, &adj_m, &ble_err, &ppm_en, &edr_iq);
        if (np >= 6) {
            uint32_t iq_bit = (np >= 7) ? (edr_iq ? 1U : 0U) : ((old_ctrl >> 9) & 1U);
            uint32_t v = ((cfo_frz ? 1U : 0U) << 0)
                       | ((rel_end ? 1U : 0U) << 1)
                       | ((snr_sh & 3U) << 2)
                       | ((adj_m & 3U) << 4)
                       | ((ble_err & 3U) << 6)
                       | ((ppm_en ? 1U : 0U) << 8)
                       | (iq_bit << 9);
            sniffer_s5_set_dsp_ctrl(v);
            snprintf(ack, sizeof(ack), "ACK DSP %u %u %u %u %u %u %lu",
                     cfo_frz ? 1U : 0U, rel_end ? 1U : 0U, snr_sh & 3U,
                     adj_m & 3U, ble_err & 3U, ppm_en ? 1U : 0U, (unsigned long)iq_bit);
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "THRESH ", 7) == 0) {
        unsigned long thr = 400UL;
        if (sscanf(cmd + 7, "%lu", &thr) == 1) {
            Xil_Out32(PFB_SNIFFER_BASEADDR + SNF5_REG_ENV_THRESH, (uint32_t)(thr & 0x1FFFFUL));
            snprintf(ack, sizeof(ack), "ACK THRESH %lu", thr);
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "RXFIR", 5) == 0) {
        unsigned en = 0U;
        uint8_t cur = 0U;
        if (cmd[5] == ' ' && sscanf(cmd + 6, "%u", &en) == 1) {
            int32_t rc = pfb_hop_set_rx_fir(en ? 1U : 0U);
            if (rc == 0) {
                (void)pfb_hop_get_rx_fir(&cur);
                printf("[ETH] Live RXFIR switch: en=%u\r\n", (unsigned)cur);
                snprintf(ack, sizeof(ack), "ACK RXFIR %u", (unsigned)cur);
            } else {
                snprintf(ack, sizeof(ack), "ERR RXFIR %ld", (long)rc);
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else {
            int32_t rc = pfb_hop_get_rx_fir(&cur);
            if (rc == 0) {
                snprintf(ack, sizeof(ack), "ACK RXFIR %u", (unsigned)cur);
            } else {
                snprintf(ack, sizeof(ack), "ERR RXFIR %ld", (long)rc);
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "GAIN", 4) == 0) {
        static const char *const k_gmode_names[3] = {"MGC", "FAST_AGC", "SLOW_AGC"};
        unsigned req_mode = 0U;
        long req_db = 50L;
        uint8_t cur_mode = 0U;
        int32_t cur_db = 0;
        if (cmd[4] == ' ') {
            int np = sscanf(cmd + 5, "%u %ld", &req_mode, &req_db);
            if (np >= 1 && req_mode <= 2U) {
                int32_t rc = pfb_hop_set_rx_gain((uint8_t)req_mode, (int32_t)req_db, (np >= 2) ? 1U : 0U);
                if (rc == 0 && pfb_hop_get_rx_gain(&cur_mode, &cur_db) == 0) {
                    const char *mname = (cur_mode <= 2U) ? k_gmode_names[cur_mode] : "UNK";
                    printf("[ETH] Live GAIN switch: mode=%u(%s) db=%ld\r\n",
                           (unsigned)cur_mode, mname, (long)cur_db);
                    snprintf(ack, sizeof(ack), "ACK GAIN mode=%u(%s) db=%ld",
                             (unsigned)cur_mode, mname, (long)cur_db);
                } else {
                    snprintf(ack, sizeof(ack), "ERR GAIN %ld", (long)rc);
                }
            } else {
                snprintf(ack, sizeof(ack), "ERR GAIN ARGS");
            }
        } else {
            int32_t rc = pfb_hop_get_rx_gain(&cur_mode, &cur_db);
            if (rc == 0) {
                const char *mname = (cur_mode <= 2U) ? k_gmode_names[cur_mode] : "UNK";
                snprintf(ack, sizeof(ack), "ACK GAIN mode=%u(%s) db=%ld",
                         (unsigned)cur_mode, mname, (long)cur_db);
            } else {
                snprintf(ack, sizeof(ack), "ERR GAIN %ld", (long)rc);
            }
        }
        eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
    } else if (strncmp(cmd, "HOP ", 4) == 0) {
        const char *sub = cmd + 4;
        if (strncmp(sub, "PROF ", 5) == 0) {
            unsigned prof = 0U;
            if (sscanf(sub + 5, "%u", &prof) == 1 &&
                pfb_hop_set_fixed_profile((uint8_t)prof) == 0) {
                snprintf(ack, sizeof(ack), "ACK HOP PROF %u", prof);
            } else {
                snprintf(ack, sizeof(ack), "ERR HOP PROF");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "SWEEP ", 6) == 0) {
            unsigned long dwell = 200UL;
            if (sscanf(sub + 6, "%lu", &dwell) == 1) {
                pfb_hop_start_sweep((uint32_t)dwell);
                snprintf(ack, sizeof(ack), "ACK HOP SWEEP %lu", dwell);
                eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
            }
        } else if (strncmp(sub, "RESCAN ", 7) == 0) {
            unsigned long dwell = 200UL;
            if (sscanf(sub + 7, "%lu", &dwell) == 1) {
                pfb_hop_rescan((uint32_t)dwell);
                snprintf(ack, sizeof(ack), "ACK HOP RESCAN %lu", dwell);
                eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
            }
        } else if (strncmp(sub, "TRACK ", 6) == 0) {
            unsigned long lap = 0UL, uap = 0UL, clk27 = 0UL;
            unsigned afh_en = 0U;
            unsigned focus = sniffer_s5_has_pl_hop() ? 1U : 0U;
            char ts_str[32] = {0};
            char map_str[32] = {0};
            uint64_t ts_ns = 0ULL;
            uint8_t afh_map[10];
            memset(afh_map, 0xFF, sizeof(afh_map));
            afh_map[9] &= 0x7FU;
            if (sscanf(sub + 6, "%lx %lx %lx %31s %u %31s %u",
                       &lap, &uap, &clk27, ts_str, &afh_en, map_str, &focus) >= 5 &&
                parse_u64_dec(ts_str, &ts_ns) == 0) {
                if (strlen(map_str) >= 20U) {
                    parse_hex_bytes(map_str, afh_map, 10U);
                }
                pfb_hop_start_track_ex((uint32_t)lap, (uint8_t)uap, (uint32_t)clk27,
                                       ts_ns, (uint8_t)afh_en, afh_map, (uint8_t)focus);
                snprintf(ack, sizeof(ack), "ACK HOP TRACK %06lX %02lX %07lX AFH=%u FOCUS=%u",
                         lap & 0xFFFFFFUL, uap & 0xFFUL, clk27 & 0x07FFFFFFUL,
                         afh_en ? 1U : 0U, focus ? 1U : 0U);
            } else {
                snprintf(ack, sizeof(ack), "ERR HOP TRACK");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "AFH ", 4) == 0) {
            unsigned afh_en = 0U;
            char map_str[32] = {0};
            unsigned long inst_clk = 0UL;
            uint8_t afh_map[10];
            int n_parsed = sscanf(sub + 4, "%u %31s %lx", &afh_en, map_str, &inst_clk);
            if (n_parsed >= 2 && strlen(map_str) >= 20U &&
                parse_hex_bytes(map_str, afh_map, 10U) == 0) {
                pfb_hop_update_afh((uint8_t)afh_en, afh_map,
                                   (n_parsed >= 3) ? 1U : 0U, (uint32_t)inst_clk);
                snprintf(ack, sizeof(ack), "ACK HOP AFH %u %s",
                         afh_en ? 1U : 0U, (n_parsed >= 3) ? "PEND" : "NOW");
            } else {
                snprintf(ack, sizeof(ack), "ERR HOP AFH");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "AUTO ", 5) == 0) {
            unsigned en = 0U;
            if (sscanf(sub + 5, "%u", &en) == 1) {
                pfb_hop_set_auto_hop(en ? 1U : 0U);
                snprintf(ack, sizeof(ack), "ACK HOP AUTO %u", en ? 1U : 0U);
            } else {
                snprintf(ack, sizeof(ack), "ERR HOP AUTO");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "STOP", 4) == 0) {
            pfb_hop_stop();
            snprintf(ack, sizeof(ack), "ACK HOP STOP");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP ON", 6) == 0) {
            if (sniffer_s5_has_ble_2m_hop()) {
                pfb_hop_stop();
                sniffer_s3_set_pl_ble_hop_enable(1U);
                snprintf(ack, sizeof(ack), "ACK BLE HOP ON");
            } else {
                snprintf(ack, sizeof(ack), "ERR BLE HOP NO_SNF8");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP OFF", 7) == 0) {
            sniffer_s3_set_pl_ble_hop_enable(0U);
            snprintf(ack, sizeof(ack), "ACK BLE HOP OFF");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP STAT", 8) == 0) {
            sniffer_s3_format_hop_stat(ack, sizeof(ack));
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "PAGE ", 5) == 0) {
            unsigned long ul_a = 0UL, ul_b = 0UL;
            unsigned va = 0U, ca = 0U, vb = 0U, cb = 0U, dwell = 5U, hold = 25U;
            uint16_t phase[2] = {0U, 0U};
            int offset = 0;
            int fields = sscanf(sub + 5, "%lx %lx %u %u %u %u %u %u%n",
                                &ul_a, &ul_b, &va, &ca, &vb, &cb, &dwell, &hold, &offset);
            if (pay_len < sizeof(cmd) && fields >= 2 &&
                (fields < 8 || parse_page_phases(sub + 5 + offset, phase) == 0)) {
                pfb_hop_start_page_watch_ex((uint32_t)ul_a, (uint32_t)ul_b,
                                            (uint8_t)(va ? 1U : 0U), (uint8_t)(ca & 0x1FU),
                                            (uint8_t)(vb ? 1U : 0U), (uint8_t)(cb & 0x1FU),
                                            (uint32_t)dwell, (uint8_t)hold, phase[0], phase[1]);
                snprintf(ack, sizeof(ack), "ACK HOP PAGE %07lX %07lX dwell=%u hold=%u pair_only=%u",
                         ul_a & 0x0FFFFFFFUL, ul_b & 0x0FFFFFFFUL, dwell, hold,
                         (unsigned)pfb_hop_is_pair_only());
            } else {
                snprintf(ack, sizeof(ack), "ERR HOP PAGE");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "PAGESTAT", 8) == 0) {
            pfb_hop_format_page_stat(ack, sizeof(ack));
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "STAT", 4) == 0) {
            pfb_hop_format_stat(ack, sizeof(ack), read_pl_ts_ns());
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "BLE ", 4) == 0) {
        const char *sub = cmd + 4;
        if (strncmp(sub, "TRACK ON", 8) == 0) {
            const char *arg = sub + 8;
            uint8_t mac_be[6];
            while (*arg == ' ' || *arg == '\t') {
                arg++;
            }
            if (*arg == '\0') {
                sniffer_s3_clear_dynamic_slots();
                sniffer_s3_set_target_mac(NULL, 0U);
                sniffer_s3_set_eth_track_enable(1U);
                snprintf(ack, sizeof(ack), "ACK BLE TRACK ON ALL");
            } else if (parse_mac_colon(arg, mac_be) == 0) {
                sniffer_s3_clear_dynamic_slots();
                sniffer_s3_set_target_mac(mac_be, 1U);
                sniffer_s3_set_eth_track_enable(1U);
                snprintf(ack, sizeof(ack), "ACK BLE TRACK ON %02X:%02X:%02X:%02X:%02X:%02X",
                         mac_be[0], mac_be[1], mac_be[2], mac_be[3], mac_be[4], mac_be[5]);
            } else {
                snprintf(ack, sizeof(ack), "ERR BLE TRACK");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "TRACK OFF", 9) == 0) {
            sniffer_s3_set_eth_track_enable(0U);
            sniffer_s3_set_target_mac(NULL, 0U);
            sniffer_s3_clear_dynamic_slots();
            snprintf(ack, sizeof(ack), "ACK BLE TRACK OFF");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "AA CLEAR", 8) == 0) {
            sniffer_s3_clear_dynamic_slots();
            snprintf(ack, sizeof(ack), "ACK BLE AA CLEAR");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "AA ", 3) == 0) {
            unsigned slot = 0U;
            unsigned long aa = 0UL;
            unsigned long crc_init = 0x555555UL;
            if (sscanf(sub + 3, "%u %lx %lx", &slot, &aa, &crc_init) >= 2 &&
                sniffer_s3_set_slot_aa((uint8_t)slot, (uint32_t)aa, (uint32_t)crc_init) >= 0) {
                snprintf(ack, sizeof(ack), "ACK BLE AA %u %08lX %06lX",
                         slot, aa & 0xFFFFFFFFUL, crc_init & 0xFFFFFFUL);
            } else {
                snprintf(ack, sizeof(ack), "ERR BLE AA");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP ON", 6) == 0) {
            if (sniffer_s5_has_ble_2m_hop()) {
                pfb_hop_stop();
                sniffer_s3_set_pl_ble_hop_enable(1U);
                snprintf(ack, sizeof(ack), "ACK BLE HOP ON");
            } else {
                snprintf(ack, sizeof(ack), "ERR BLE HOP NO_SNF8");
            }
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP OFF", 7) == 0) {
            sniffer_s3_set_pl_ble_hop_enable(0U);
            snprintf(ack, sizeof(ack), "ACK BLE HOP OFF");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "HOP STAT", 8) == 0) {
            sniffer_s3_format_hop_stat(ack, sizeof(ack));
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else if (strncmp(sub, "STAT", 4) == 0) {
            sniffer_s3_format_stat(ack, sizeof(ack));
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        } else {
            snprintf(ack, sizeof(ack), "ERR BLE CMD");
            eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
        }
    } else if (strncmp(cmd, "STOP", 4) == 0) {
        if (stop_flag != NULL) {
            *stop_flag = 1U;
        }
        snprintf(ack, sizeof(ack), "ACK STOP");
        eth_send_udp_to(ctx, src_mac, src_ip, src_port, (const uint8_t *)ack, (uint16_t)strlen(ack));
    }
}

/* Handle ICMP Echo Request (Ping) so `ping 192.168.1.10` works immediately! */
static void eth_handle_icmp_ping(const pfb_eth_ctx_t *ctx,
                                 const uint8_t *rx,
                                 uint32_t rx_len,
                                 uint32_t ihl)
{
    uint8_t tx[1514];
    uint16_t ip_tot = get_be16(rx + 16);
    uint32_t tot_len = 14U + (uint32_t)ip_tot;
    uint32_t icmp_off = 14U + ihl;
    uint32_t icmp_len;

    if (tot_len > sizeof(tx) || tot_len > rx_len || icmp_off + 8U > tot_len) {
        return;
    }
    if (rx[icmp_off] != 8U) { /* Not ICMP Echo Request */
        return;
    }

    memcpy(tx, rx, tot_len);
    memcpy(tx + 0, rx + 6, 6);
    memcpy(tx + 6, ctx->board_mac, 6);
    put_be32(tx + 26, ctx->board_ip);
    put_be32(tx + 30, get_be32(rx + 26));
    put_be16(tx + 24, 0U);
    put_be16(tx + 24, inet_checksum(tx + 14, ihl));

    tx[icmp_off] = 0U; /* Echo Reply */
    put_be16(tx + icmp_off + 2U, 0U);
    icmp_len = tot_len - icmp_off;
    put_be16(tx + icmp_off + 2U, inet_checksum(tx + icmp_off, icmp_len));

    eth_tx_raw(tx, (uint16_t)tot_len);
}

int32_t pfb_eth_poll_rx(pfb_eth_ctx_t *ctx, uint8_t *stop_flag)
{
    XEmacPs_BdRing *rxring = &XEmacPs_GetRxRing(&s_emac);
    XEmacPs_Bd *bdptr = NULL;
    XEmacPs_Bd *cur;
    u32 num_rx;
    u32 i;

    if (!s_eth_ready || !ctx) {
        return 0;
    }

    num_rx = XEmacPs_BdRingFromHwRx(rxring, 16U, &bdptr);
    if (num_rx == 0U) {
        return 0;
    }
    s_rx_eth_frames += num_rx;

    cur = bdptr;
    for (i = 0U; i < num_rx; i++) {
        UINTPTR buf_addr = XEmacPs_BdGetBufAddr(cur) & ~((UINTPTR)3U);
        const uint8_t *pkt = (const uint8_t *)buf_addr;
        uint32_t len = XEmacPs_BdGetLength(cur);

        if (len >= 42U) {
            uint16_t eth_type = get_be16(pkt + 12);

            if (eth_type == 0x0806U) {
                /* ARP packet */
                uint16_t op = get_be16(pkt + 20);
                uint32_t spa = get_be32(pkt + 28);
                uint32_t tpa = get_be32(pkt + 38);
                if (op == 1U && tpa == ctx->board_ip) {
                    eth_send_arp(ctx, 2U, pkt + 22, spa);
                } else if (op == 2U && spa == ctx->host_ip) {
                    memcpy(ctx->host_mac, pkt + 22, 6);
                    ctx->host_mac_valid = 1U;
                    printf("[ETH] ARP Resolved Host MAC %02X:%02X:%02X:%02X:%02X:%02X\r\n",
                           ctx->host_mac[0], ctx->host_mac[1], ctx->host_mac[2],
                           ctx->host_mac[3], ctx->host_mac[4], ctx->host_mac[5]);
                }
            } else if (eth_type == 0x0800U && (pkt[14] >> 4) == 4U) {
                uint32_t ihl = (uint32_t)(pkt[14] & 0x0FU) * 4U;
                uint32_t dst_ip = get_be32(pkt + 30);
                if (dst_ip == ctx->board_ip && ihl >= 20U && (14U + ihl) <= len) {
                    uint8_t proto = pkt[23];
                    if (proto == 1U) {
                        eth_handle_icmp_ping(ctx, pkt, len, ihl);
                    } else if (proto == 17U && (14U + ihl + 8U) <= len) {
                        uint32_t uoff = 14U + ihl;
                        uint16_t src_port = get_be16(pkt + uoff);
                        uint16_t dst_port = get_be16(pkt + uoff + 2U);
                        uint16_t ulen     = get_be16(pkt + uoff + 4U);
                        if (dst_port == ctx->udp_port && ulen >= 8U && (uoff + ulen) <= len) {
                            eth_handle_udp_cmd(ctx, pkt + 6, get_be32(pkt + 26), src_port,
                                               pkt + uoff + 8U, (uint16_t)(ulen - 8U), stop_flag);
                        }
                    }
                }
            }
        }
        cur = XEmacPs_BdRingNext(rxring, cur);
    }

    /* Recycle RX BDs immediately back to GEM0 hardware */
    XEmacPs_BdRingFree(rxring, num_rx, bdptr);
    if (XEmacPs_BdRingAlloc(rxring, num_rx, &bdptr) == XST_SUCCESS) {
        cur = bdptr;
        for (i = 0U; i < num_rx; i++) {
            UINTPTR buf_addr = XEmacPs_BdGetBufAddr(cur) & ~((UINTPTR)3U);
            XEmacPs_BdSetAddressRx(cur, buf_addr);
            XEmacPs_BdClearRxNew(cur);
            XEmacPs_BdSetStatus(cur, 0U);
            cur = XEmacPs_BdRingNext(rxring, cur);
        }
        XEmacPs_BdRingToHw(rxring, num_rx, bdptr);
    }

    return (int32_t)num_rx;
}

int32_t pfb_eth_send_stream_chunk(pfb_eth_ctx_t *ctx,
                                  const uint8_t *data,
                                  uint16_t len,
                                  uint16_t flags)
{
    uint8_t udp_pay[12U + PFB_UDP_MAX_CHUNK_BYTES];
    int32_t st;

    if (!ctx || !ctx->host_mac_valid || len > PFB_UDP_MAX_CHUNK_BYTES) {
        return -1;
    }

    put_le32(udp_pay + 0,  PFB_UDP_STREAM_MAGIC);
    put_le32(udp_pay + 4,  ctx->udp_seq++);
    put_le16(udp_pay + 8,  len);
    put_le16(udp_pay + 10, flags);
    if (len > 0U && data != NULL) {
        memcpy(udp_pay + 12, data, len);
    }

    st = eth_send_udp_to(ctx, ctx->host_mac, ctx->host_ip, ctx->host_port,
                         udp_pay, (uint16_t)(12U + len));
    if (st == 0) {
        ctx->tx_pkts++;
        ctx->tx_bytes += len;
    }
    return st;
}

/* Submit one 256 KB ring segment directly into axi_dmac hardware queue */
static int32_t dmac_queue_segment(struct axi_dmac *rx_dmac, uint32_t dst_addr,
                                  uint32_t seg_bytes, uint32_t *out_tid)
{
    uint32_t qfull = 0U;
    uint32_t tid = 0U;

    axi_dmac_read(rx_dmac, AXI_DMAC_REG_TRANSFER_SUBMIT, &qfull);
    if (qfull & AXI_DMAC_QUEUE_FULL) {
        return -1;
    }
    axi_dmac_read(rx_dmac, AXI_DMAC_REG_TRANSFER_ID, &tid);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_FLAGS, 0U);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_DEST_ADDRESS, dst_addr);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_DEST_STRIDE, 0U);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_X_LENGTH, seg_bytes - 1U);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_Y_LENGTH, 0U);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_TRANSFER_SUBMIT, AXI_DMAC_TRANSFER_SUBMIT);

    if (out_tid) {
        *out_tid = tid & 0x03U;
    }
    return 0;
}

/* Stream a contiguous byte range [off .. end_off) from a DDR3 segment over UDP */
static void stream_ddr_range(pfb_eth_ctx_t *ctx,
                             uint32_t seg_base,
                             uint32_t start_off,
                             uint32_t end_off,
                             uint16_t stream_flags)
{
    uint32_t inv_start;
    uint32_t inv_end;
    uint32_t pos;

    if (end_off <= start_off) {
        return;
    }

    /* Invalidate cache lines covering [start_off, end_off) safely */
    inv_start = (seg_base + start_off) & ~31U;
    inv_end   = (seg_base + end_off + 31U) & ~31U;
    Xil_DCacheInvalidateRange((uintptr_t)inv_start, inv_end - inv_start);

    if (pfb_hop_needs_dma_bytes()) {
        pfb_hop_on_dma_bytes((const uint8_t *)(uintptr_t)(seg_base + start_off),
                             end_off - start_off);
    }
    if (sniffer_s3_is_eth_track_enabled()) {
        sniffer_s3_on_dma_bytes((const uint8_t *)(uintptr_t)(seg_base + start_off),
                                end_off - start_off);
    }

    pos = start_off;
    while (pos < end_off) {
        uint32_t rem = end_off - pos;
        uint16_t chunk = (rem > PFB_UDP_MAX_CHUNK_BYTES)
                       ? (uint16_t)PFB_UDP_MAX_CHUNK_BYTES
                       : (uint16_t)rem;
        pfb_hop_service(read_pl_ts_ns());
        pfb_eth_send_stream_chunk(ctx, (const uint8_t *)(uintptr_t)(seg_base + pos),
                                  chunk, stream_flags);
        pos += chunk;
    }
}

static void eth_hop_evt_cb(const char *evt_line, void *user)
{
    pfb_eth_ctx_t *ctx = (pfb_eth_ctx_t *)user;
    if (ctx && ctx->host_mac_valid && evt_line && evt_line[0] != '\0') {
        eth_send_udp_to(ctx, ctx->host_mac, ctx->host_ip, ctx->host_port,
                        (const uint8_t *)evt_line, (uint16_t)strlen(evt_line));
    }
}

static uint64_t read_pl_ts_ns(void)
{
    uint32_t hi1, lo, hi2;
    do {
        hi1 = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_TS_HI);
        lo  = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_TS_LO);
        hi2 = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_TS_HI);
    } while (hi1 != hi2);
    return (((uint64_t)hi1) << 32) | (uint64_t)lo;
}

int32_t sniffer_s5_eth_stream_run(struct axi_dmac *rx_dmac,
                                  uint32_t board_ip,
                                  uint32_t host_ip,
                                  uint16_t udp_port,
                                  uint32_t duration_ms)
{
    pfb_eth_ctx_t eth;
    uint32_t seg_tid[PFB_ETH_DMA_NUM_SEGS];
    uint32_t active_seg = 0U;
    uint32_t seg_rd_off = 0U;
    uint32_t elapsed_ms = 0U;
    uint32_t idle_loops = 0U;
    uint32_t last_stat_ms = 0U;
    uint32_t last_arp_ms = 0U;
    uint64_t t0_ns;
    uint8_t  stop_flag = 0U;
    uint32_t ctrl_reg;
    uint16_t stream_flags;

    if (!rx_dmac) {
        return -1;
    }

    if (pfb_eth_init(&eth, board_ip, host_ip, udp_port) != 0) {
        return -2;
    }

    /* Reset & prepare 4x256KB zero-gap ping-pong DMA ring */
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_DISABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_CTRL, AXI_DMAC_CTRL_ENABLE);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_MASK, 0x0U);
    axi_dmac_write(rx_dmac, AXI_DMAC_REG_IRQ_PENDING, 0xFFU);

    memset(seg_tid, 0, sizeof(seg_tid));
    /* Pre-arm Segment 0 and Segment 1 in AXI-DMAC hardware queue! */
    dmac_queue_segment(rx_dmac, PFB_ETH_DMA_RING_BASE + 0U * PFB_ETH_DMA_SEG_BYTES,
                       PFB_ETH_DMA_SEG_BYTES, &seg_tid[0]);
    dmac_queue_segment(rx_dmac, PFB_ETH_DMA_RING_BASE + 1U * PFB_ETH_DMA_SEG_BYTES,
                       PFB_ETH_DMA_SEG_BYTES, &seg_tid[1]);

    printf("[ETH-STREAM] Real-time Gigabit UDP streaming STARTED (port=%u, duration=%s)!\r\n",
           (unsigned)udp_port, (duration_ms == 0U) ? "INFINITE (send UDP STOP to exit)" : "TIMED");
    printf("[ETH-STREAM] Run on PC: python bt_live_udp_receiver.py --board-ip 192.168.1.10\r\n");

    sniffer_s3_eth_init(2422U);
    sniffer_s3_set_eth_track_enable(1U);
    pfb_hop_set_evt_cb(eth_hop_evt_cb, &eth);
    if (sniffer_s5_has_ble_2m_hop()) {
        sniffer_s3_set_pl_ble_hop_enable(0U);
    }

    t0_ns = read_pl_ts_ns();

    while (!stop_flag && (duration_ms == 0U || elapsed_ms < duration_ms)) {
        uint32_t seg_base = PFB_ETH_DMA_RING_BASE + active_seg * PFB_ETH_DMA_SEG_BYTES;
        uint32_t xfer_done = 0U;
        uint32_t cur_dst   = 0U;
        uint32_t hw_off    = seg_rd_off;
        uint8_t  did_work  = 0U;

        /* 0. Exact wall-clock elapsed_ms from PL 10ns hardware timer (immune to busy traffic!) */
        uint64_t now_ns = read_pl_ts_ns();
        elapsed_ms = (uint32_t)((now_ns - t0_ns) / 1000000ULL);
        pfb_hop_service(now_ns);
        sniffer_s3_service(now_ns);

        /* 1. Service ARP / ICMP Ping / Live UDP Control Commands */
        pfb_eth_poll_rx(&eth, &stop_flag);
        eth_reclaim_tx_bds();

        ctrl_reg = Xil_In32(PFB_SNIFFER_BASEADDR + SNF5_REG_CTRL);
        stream_flags = (uint16_t)(((ctrl_reg & 0x04U) ? 1U : 0U)
                                | ((ctrl_reg & 0x02U) ? 2U : 0U)
                                | ((ctrl_reg & 0x01U) ? 4U : 0U));

        /* 2. Check if active 256 KB segment finished in AXI-DMAC */
        axi_dmac_read(rx_dmac, AXI_DMAC_REG_TRANSFER_DONE, &xfer_done);
        if ((xfer_done & (1U << seg_tid[active_seg])) != 0U) {
            if (eth.host_mac_valid && seg_rd_off < PFB_ETH_DMA_SEG_BYTES) {
                stream_ddr_range(&eth, seg_base, seg_rd_off, PFB_ETH_DMA_SEG_BYTES, stream_flags);
            }
            active_seg = (active_seg + 1U) % PFB_ETH_DMA_NUM_SEGS;
            seg_rd_off = 0U;
            {
                uint32_t next_q = (active_seg + 1U) % PFB_ETH_DMA_NUM_SEGS;
                dmac_queue_segment(rx_dmac,
                                   PFB_ETH_DMA_RING_BASE + next_q * PFB_ETH_DMA_SEG_BYTES,
                                   PFB_ETH_DMA_SEG_BYTES,
                                   &seg_tid[next_q]);
            }
            idle_loops = 0U;
            did_work = 1U;
        } else {
            /* 3. Stream live newly-written bytes from the active segment (<2 ms latency!) */
            axi_dmac_read(rx_dmac, AXI_DMAC_REG_CURRENT_DEST_ADDRESS, &cur_dst);
            if (cur_dst >= seg_base && cur_dst <= (seg_base + PFB_ETH_DMA_SEG_BYTES)) {
                hw_off = (cur_dst - seg_base) & ~7U;
            }
            if (hw_off > seg_rd_off) {
                uint32_t avail = hw_off - seg_rd_off;
                uint32_t idle_flush = (pfb_hop_is_auto_enabled() ||
                                       (sniffer_s3_is_eth_track_enabled() && !pfb_hop_is_tracking()))
                                    ? 4U : 16U;
                if (avail >= PFB_UDP_MAX_CHUNK_BYTES || (idle_loops >= idle_flush && avail >= 32U)) {
                    if (eth.host_mac_valid) {
                        stream_ddr_range(&eth, seg_base, seg_rd_off, hw_off, stream_flags);
                    }
                    seg_rd_off = hw_off;
                    idle_loops = 0U;
                    did_work = 1U;
                }
            }
        }

        /* 4. Periodic 1s PHY hot-plug + ARP retry, and 2s UART telemetry */
        if ((elapsed_ms - last_arp_ms) >= 1000U) {
            last_arp_ms = elapsed_ms;
            if (!s_link_up && s_phy_addr < 32U) {
                uint8_t now_up = 0U;
                uint16_t spd = eth_phy_read_speed(&s_emac, s_phy_addr, s_phy_id1, &now_up);
                if (now_up) {
                    s_link_up = 1U;
                    eth.link_speed = spd;
                    eth_set_slcr_clk(spd);
                    XEmacPs_SetOperatingSpeed(&s_emac, spd);
                    printf("[ETH] Hot-Plug Link UP! Speed = %u Mbps Full-Duplex.\r\n", (unsigned)spd);
                }
            }
            if (s_link_up && !eth.host_mac_valid) {
                eth_send_arp(&eth, 1U, eth.host_mac, eth.host_ip);
            }
        }

        if ((elapsed_ms - last_stat_ms) >= 2000U) {
            last_stat_ms = elapsed_ms;
            if (!pfb_hop_is_tracking()) {
                printf("[ETH-STREAM] t=%lus | link=%s(%uM) | rx_eth=%lu | UDP_tx=%lu (%lu KB) | host=%s | ",
                       (unsigned long)(elapsed_ms / 1000U),
                       s_link_up ? "UP" : "DOWN",
                       (unsigned)eth.link_speed,
                       (unsigned long)s_rx_eth_frames,
                       (unsigned long)eth.tx_pkts,
                       (unsigned long)(eth.tx_bytes / 1024U),
                       eth.host_mac_valid ? "LINKED" : "WAIT_ARP/HELLO");
                sniffer_s5_print_status();
            }
        }

        if (!did_work) {
            uint32_t delay_us = pfb_hop_is_active()
                              ? 10U
                              : (sniffer_s3_is_eth_track_enabled() ? 50U : 200U);
            no_os_udelay(delay_us);
            idle_loops++;
        }
    }

    axi_dmac_transfer_stop(rx_dmac);
    printf("[ETH-STREAM] Stopped. Total UDP=%lu pkts (%lu KB).\r\n",
           (unsigned long)eth.tx_pkts, (unsigned long)(eth.tx_bytes / 1024U));
    return (int32_t)eth.tx_bytes;
}
