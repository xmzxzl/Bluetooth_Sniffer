/*
 * pfb_bt_fast_decode.h - Lightweight Classic BT GFSK FHS & LMP_set_AFH decoder
 *                        for Zynq PS fast-reaction hop tracking (< 100 us).
 *
 * Supports SNF10 phy=5 (16-bit Complex IQ @ 2 sps), phy=3 (8-bit phase @ 2 sps),
 * and phy=2 (hard bits). Zero dynamic allocation, C99 portable.
 */
#ifndef PFB_BT_FAST_DECODE_H_
#define PFB_BT_FAST_DECODE_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PFB_FAST_NONE        = 0,
    PFB_FAST_FHS         = 1,
    PFB_FAST_LMP_SET_AFH = 2
} pfb_fast_type_t;

typedef struct {
    pfb_fast_type_t type;
    uint8_t         hdr_lt_addr;
    uint8_t         matched_clk6_1;
    /* Valid when type == PFB_FAST_FHS */
    uint32_t        fhs_lap;
    uint8_t         fhs_uap;
    uint16_t        fhs_nap;
    uint32_t        fhs_clk27_1;
    uint8_t         fhs_lt_addr;
    /* Valid when type == PFB_FAST_LMP_SET_AFH */
    uint32_t        afh_instant;
    uint8_t         afh_en;
    uint8_t         afh_map[10];
} pfb_fast_result_t;

/* Compute 64-bit Classic BT BCH(64,30) Sync Word (with PN64 XOR applied). */
uint64_t pfb_bt_lap_to_sync_word(uint32_t lap);

/*
 * Verify 54-bit FEC 1/3 header + whitening CLK[6:1] + HEC CRC-8 on a PFBR payload.
 * Returns 1 on exact HEC match (writing 3-bit LT_ADDR and 4-bit TYPE), else 0.
 */
int pfb_bt_fast_check_hdr_clk6(const uint8_t *pay,
                               uint32_t pay_len,
                               uint8_t pkt_uap,
                               uint8_t clk6_1,
                               uint8_t *out_lt,
                               uint8_t *out_type);

/*
 * Fast-decode a single PFBR frame (32-byte header + payload bytes).
 *
 * Parameters:
 *   hdr32       : 32-byte PFBR header
 *   pay         : payload buffer of length pay_len
 *   pay_len     : payload length in bytes
 *   pkt_uap     : known 8-bit UAP for hdr's LAP
 *   has_clk_est : 1 if est_clk6_1 is known (e.g. TRACK mode), 0 otherwise (PAGE_WATCH)
 *   est_clk6_1  : estimated CLK[6:1] (0..63) when has_clk_est == 1
 *   pair_lap_a  : peer A 24-bit LAP (used to validate decoded FHS LAP)
 *   pair_lap_b  : peer B 24-bit LAP (used to validate decoded FHS LAP)
 *   out         : decoded result (out->type == PFB_FAST_NONE if no match)
 *
 * Returns 1 if a valid CRC-16 verified FHS or LMP_set_AFH was decoded, else 0.
 */
int pfb_bt_fast_decode_pfbr(const uint8_t hdr32[32],
                            const uint8_t *pay,
                            uint32_t pay_len,
                            uint8_t pkt_uap,
                            uint8_t has_clk_est,
                            uint8_t est_clk6_1,
                            uint32_t pair_lap_a,
                            uint32_t pair_lap_b,
                            pfb_fast_result_t *out);

#ifdef __cplusplus
}
#endif

#endif /* PFB_BT_FAST_DECODE_H_ */
