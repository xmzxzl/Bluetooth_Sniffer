/*******************************************************************************
 * File: pfb_eth_udp.h
 * Description:
 *   ANTSDR-E310 Bare-Metal Gigabit Ethernet (Zynq-7020 GEM0 / xemacps)
 *   Zero-Dependency Real-Time UDP Streamer for 32-Ch Dual-Mode BLE + BR/EDR.
 *
 *   Features:
 *     - Zero Vitis BSP changes needed (uses built-in xilinx `xemacps` driver)
 *     - IEEE 802.3 Clause-22 PHY auto-discovery (RTL8211E/F, 88E1512, YT8511..)
 *     - Automatic Zynq SLCR GEM0 RGMII clock setup (1000 / 100 / 10 Mbps)
 *     - Built-in ARP responder, ICMP Ping responder, and live UDP control RX
 *     - Zero-gap 4x4MB ping-pong AXI-DMAC ring -> continuous UDP streaming
 ******************************************************************************/
#ifndef PFB_ETH_UDP_H_
#define PFB_ETH_UDP_H_

#include <stdint.h>
#include "axi_dmac.h"

/* Default Network Configuration (Board = 192.168.1.10, PC = 192.168.1.100:5000) */
#define PFB_ETH_BOARD_IP_DEFAULT   0xC0A8010AU  /* 192.168.1.10  */
#define PFB_ETH_HOST_IP_DEFAULT    0xC0A80164U  /* 192.168.1.100 */
#define PFB_ETH_UDP_PORT_DEFAULT   5000U

/* Dedicated 1 MB Non-Cacheable DDR3 section for GEM0 BD rings & Eth buffers */
#define PFB_ETH_UNCACHED_BASE      0x11000000U

/* 4 x 4 MB Ping-Pong DDR3 DMA Ring Buffer (0x12000000 .. 0x12FFFFFF) */
#define PFB_ETH_DMA_RING_BASE      0x12000000U
#define PFB_ETH_DMA_SEG_BYTES      (4U * 1024U * 1024U)
#define PFB_ETH_DMA_NUM_SEGS       4U

/* UDP Stream Header ("BTUD", 12 bytes, little-endian) */
#define PFB_UDP_STREAM_MAGIC       0x44555442U  /* "BTUD" */
#define PFB_UDP_MAX_CHUNK_BYTES    1440U        /* Multiple of 8B, total Eth <= 1494B */

typedef struct {
    uint32_t board_ip;       /* Host-order IPv4, e.g. 0xC0A8010A = 192.168.1.10  */
    uint32_t host_ip;        /* Host-order IPv4, e.g. 0xC0A80164 = 192.168.1.100 */
    uint16_t udp_port;       /* Board listening UDP control port (default 5000)  */
    uint16_t host_port;      /* PC destination UDP port (auto-learned on HELLO)  */
    uint8_t  board_mac[6];   /* Board MAC (default 00:0A:35:00:E3:10)            */
    uint8_t  host_mac[6];    /* Learned via ARP or UDP HELLO from PC             */
    uint8_t  host_mac_valid; /* 1 once PC MAC is learned                         */
    uint16_t link_speed;     /* Negotiated speed: 1000 / 100 / 10 Mbps           */
    uint32_t udp_seq;        /* Monotonic UDP stream packet sequence counter     */
    uint32_t tx_pkts;        /* Total UDP data packets transmitted               */
    uint32_t tx_bytes;       /* Total DMA payload bytes transmitted              */
    uint32_t rx_ctrl_cmds;   /* Total UDP control commands processed             */
} pfb_eth_ctx_t;

/* Initialize Zynq GEM0 + PHY Auto-Negotiation + Uncached BD Rings */
int32_t pfb_eth_init(pfb_eth_ctx_t *ctx,
                     uint32_t board_ip,
                     uint32_t host_ip,
                     uint16_t udp_port);

/* Poll RX ring: handles ARP, ICMP Ping, and live UDP Control commands */
int32_t pfb_eth_poll_rx(pfb_eth_ctx_t *ctx, uint8_t *stop_flag);

/* Send one raw UDP payload chunk (with 12-byte "BTUD" header) */
int32_t pfb_eth_send_stream_chunk(pfb_eth_ctx_t *ctx,
                                  const uint8_t *data,
                                  uint16_t len,
                                  uint16_t flags);

/*
 * Run Continuous Zero-Gap AXI-DMAC -> Gigabit Ethernet Real-Time Streaming!
 *   - duration_ms == 0 : Run indefinitely until PC sends UDP "STOP"
 *   - duration_ms >  0 : Stream for specified milliseconds (or until "STOP")
 *   - Automatically handles ARP, Ping, and live UDP commands ("HELLO",
 *     "LAP <slot> <hex>", "MODE <ble> <br> <edr_phase> <err>", "THRESH <v>", "STOP")
 */
int32_t sniffer_s5_eth_stream_run(struct axi_dmac *rx_dmac,
                                  uint32_t board_ip,
                                  uint32_t host_ip,
                                  uint16_t udp_port,
                                  uint32_t duration_ms);

#endif /* PFB_ETH_UDP_H_ */
