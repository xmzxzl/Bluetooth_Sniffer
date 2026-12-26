/*
 * pfb_bt_fast_decode.c - Lightweight Classic BT GFSK FHS & LMP_set_AFH decoder
 *                        for Zynq PS fast-reaction hop tracking.
 */
#include "pfb_bt_fast_decode.h"

#include <string.h>

/* Classic BT BCH(64,30) constants (Core Spec Vol 2 Part B §6.3.3) */
#define BT_PN64   0x83848D96BBCC54FCULL
#define BT_G_BCH  0x585713DA9ULL

/* Precomputed 32-entry syndrome -> bit-flip index (0..14, or 0xFF = none/uncorrectable) */
static uint8_t s_ham15_syn_err[32];
static uint8_t s_ham15_init = 0U;

static uint8_t ham15_syndrome(uint16_t cw15)
{
    /* Exact Bluetooth Core Spec Vol 2 Part B §7.4.2 FEC 2/3 shortened Hamming(15,10)
     * Generator g(D) = D^5 + D^4 + D^2 + 1 (taps 0, 2, 4).
     * Input cw15: bit 0..9 = data (LSB-first), bit 10..14 = parity. */
    uint8_t r0 = 0U, r1 = 0U, r2 = 0U, r3 = 0U, r4 = 0U;
    int i;
    for (i = 0; i < 15; i++) {
        uint8_t b = (uint8_t)((cw15 >> i) & 1U);
        uint8_t fb = (uint8_t)(b ^ r4);
        r4 = (uint8_t)(r3 ^ fb);
        r3 = r2;
        r2 = (uint8_t)(r1 ^ fb);
        r1 = r0;
        r0 = fb;
    }
    return (uint8_t)(r0 | (r1 << 1) | (r2 << 2) | (r3 << 3) | (r4 << 4));
}

static void ham15_init_table(void)
{
    int i;
    if (s_ham15_init) {
        return;
    }
    memset(s_ham15_syn_err, 0xFF, sizeof(s_ham15_syn_err));
    s_ham15_syn_err[0] = 0xFEU; /* no error */
    for (i = 0; i < 15; i++) {
        uint8_t s = ham15_syndrome((uint16_t)(1U << i));
        s_ham15_syn_err[s & 31U] = (uint8_t)i;
    }
    s_ham15_init = 1U;
}

uint64_t pfb_bt_lap_to_sync_word(uint32_t lap)
{
    uint32_t l24 = lap & 0xFFFFFFU;
    uint32_t barker = (l24 & 0x800000U) ? 0x13U : 0x2CU;
    uint64_t x = ((uint64_t)barker << 24) | (uint64_t)l24;
    uint64_t x_tilde = x ^ (BT_PN64 >> 34);
    uint64_t rem = x_tilde << 34;
    int bit;
    for (bit = 63; bit >= 34; bit--) {
        if ((rem >> bit) & 1ULL) {
            rem ^= (BT_G_BCH << (bit - 34));
        }
    }
    return ((x_tilde << 34) | (rem & 0x3FFFFFFFFULL)) ^ BT_PN64;
}

/* Classic BT 7-bit whitening LFSR: g(D) = D^7 + D^4 + 1 */
static uint8_t bt_whiten_step(uint8_t *state)
{
    uint8_t s = *state;
    uint8_t out = (uint8_t)((s >> 6) & 1U);
    uint8_t ns = (uint8_t)(((s << 1) & 0x7EU) | out);
    if (out) {
        ns ^= (1U << 4);
    }
    *state = ns;
    return out;
}

/* Classic BT HEC CRC-8: g(D) = D^8 + D^7 + D^5 + D^2 + D + 1 */
static uint8_t bt_hec_crc8(uint16_t hdr10_lsb, uint8_t uap)
{
    uint8_t reg = uap; /* bit i = stage i */
    int i;
    uint8_t out = 0U;
    for (i = 0; i < 10; i++) {
        uint8_t b = (uint8_t)((hdr10_lsb >> i) & 1U);
        uint8_t fb = (uint8_t)(((reg >> 7) & 1U) ^ b);
        reg = (uint8_t)((reg << 1) & 0xFFU);
        if (fb) {
            /* taps {0, 1, 2, 5, 7} */
            reg ^= 0xA7U;
        }
    }
    /* Output is reversed(reg): bit 0 of HEC = reg[7] */
    for (i = 0; i < 8; i++) {
        if ((reg >> (7 - i)) & 1U) {
            out |= (uint8_t)(1U << i);
        }
    }
    return out;
}

/* Classic BT Payload CRC-16: g(D) = D^16 + D^12 + D^5 + 1, UAP in lower 8 stages */
static uint16_t bt_crc16_bytes(const uint8_t *data, int nbytes, uint8_t uap)
{
    uint16_t reg = (uint16_t)uap; /* lower 8 stages = UAP, upper 8 stages = 0 */
    int i, b;
    uint16_t out = 0U;
    for (i = 0; i < nbytes; i++) {
        uint8_t byte = data[i];
        for (b = 0; b < 8; b++) {
            uint8_t bit = (uint8_t)((byte >> b) & 1U);
            uint8_t fb = (uint8_t)(((reg >> 15) & 1U) ^ bit);
            reg = (uint16_t)((reg << 1) & 0xFFFFU);
            if (fb) {
                /* taps {0, 5, 12} */
                reg ^= 0x1021U;
            }
        }
    }
    for (i = 0; i < 16; i++) {
        if ((reg >> (15 - i)) & 1U) {
            out |= (uint16_t)(1U << i);
        }
    }
    return out;
}

/* Unwhiten 18-bit header and return raw 18-bit value */
static uint32_t unwhiten_hdr18(uint32_t hdr18_w, uint8_t clk6_1, uint8_t *out_wstate)
{
    uint8_t st = (uint8_t)((clk6_1 & 0x3FU) | 0x40U);
    uint32_t res = 0U;
    int i;
    for (i = 0; i < 18; i++) {
        uint8_t wb = bt_whiten_step(&st);
        if (((hdr18_w >> i) & 1U) ^ wb) {
            res |= (1U << i);
        }
    }
    if (out_wstate) {
        *out_wstate = st;
    }
    return res;
}

/* Decode 240-bit FEC 2/3 payload (16 blocks of 15 bits -> 160 bits = 20 bytes)
 * and unwhiten continuing from header whitening state `wstate_after_hdr`. */
static int decode_fec23_20bytes(const uint8_t *bits240,
                                int n_bits,
                                uint8_t wstate_after_hdr,
                                uint8_t out20[20])
{
    int blk, k;
    uint8_t st = wstate_after_hdr;
    int bit_out = 0;

    if (n_bits < 240) {
        return -1;
    }
    ham15_init_table();
    memset(out20, 0, 20U);

    for (blk = 0; blk < 16; blk++) {
        uint16_t cw = 0U;
        uint8_t syn, err_idx;
        for (k = 0; k < 15; k++) {
            if (bits240[blk * 15 + k]) {
                cw |= (uint16_t)(1U << k);
            }
        }
        syn = ham15_syndrome(cw);
        err_idx = s_ham15_syn_err[syn & 31U];
        if (err_idx < 15U) {
            cw ^= (uint16_t)(1U << err_idx);
        }
        for (k = 0; k < 10; k++) {
            uint8_t wb = bt_whiten_step(&st);
            uint8_t db = (uint8_t)(((cw >> k) & 1U) ^ wb);
            if (db) {
                out20[bit_out >> 3] |= (uint8_t)(1U << (bit_out & 7));
            }
            bit_out++;
        }
    }
    return 0;
}

/* Read N bits (LSB-first) from byte array */
static uint64_t read_bits_lsb(const uint8_t *bytes, int start_bit, int nbits)
{
    uint64_t val = 0ULL;
    int i;
    for (i = 0; i < nbits; i++) {
        int idx = start_bit + i;
        if ((bytes[idx >> 3] >> (idx & 7)) & 1U) {
            val |= (1ULL << i);
        }
    }
    return val;
}

/* Evaluate decoded 20 bytes as FHS or DM1 LMP_set_AFH */
static int eval_payload_20b(const uint8_t p20[20],
                            uint8_t ptype,
                            uint8_t hdr_lt,
                            uint8_t clk6_1,
                            uint8_t pkt_uap,
                            uint32_t pair_lap_a,
                            uint32_t pair_lap_b,
                            pfb_fast_result_t *out)
{
    if (ptype == 0x2U) {
        /* FHS: 18 bytes payload + 2 bytes CRC-16 */
        uint16_t rx_crc = (uint16_t)p20[18] | ((uint16_t)p20[19] << 8);
        uint16_t exp_crc = bt_crc16_bytes(p20, 18, pkt_uap);
        uint64_t par34;
        uint32_t fhs_lap;
        uint64_t exp_sw;
        if (rx_crc != exp_crc) {
            return 0;
        }
        par34 = read_bits_lsb(p20, 0, 34);
        fhs_lap = (uint32_t)read_bits_lsb(p20, 34, 24);
        if (fhs_lap != (pair_lap_a & 0xFFFFFFU) && fhs_lap != (pair_lap_b & 0xFFFFFFU)) {
            return 0;
        }
        exp_sw = pfb_bt_lap_to_sync_word(fhs_lap);
        if ((exp_sw & 0x3FFFFFFFFULL) != par34) {
            return 0;
        }
        out->type           = PFB_FAST_FHS;
        out->hdr_lt_addr    = hdr_lt;
        out->matched_clk6_1 = clk6_1;
        out->fhs_lap        = fhs_lap;
        out->fhs_uap        = (uint8_t)read_bits_lsb(p20, 64, 8);
        out->fhs_nap        = (uint16_t)read_bits_lsb(p20, 72, 16);
        out->fhs_lt_addr    = (uint8_t)read_bits_lsb(p20, 112, 3);
        out->fhs_clk27_1    = (uint32_t)((read_bits_lsb(p20, 115, 26) << 1) & 0x07FFFFFFU);
        return 1;
    }

    if (ptype == 0x3U) {
        /* DM1 LMP_set_AFH: pay_hdr (1B: LLID=3, len=16) + 16B LMP body + 2B CRC-16 = 19B */
        uint8_t llid = p20[0] & 0x03U;
        uint8_t plen = (p20[0] >> 3) & 0x1FU;
        uint8_t op;
        uint16_t rx_crc, exp_crc;
        if (llid != 3U || plen != 16U) {
            return 0;
        }
        op = (p20[1] >> 1) & 0x7FU;
        if (op != 60U) { /* LMP_set_AFH */
            return 0;
        }
        rx_crc = (uint16_t)p20[17] | ((uint16_t)p20[18] << 8);
        exp_crc = bt_crc16_bytes(p20, 17, pkt_uap);
        if (rx_crc != exp_crc) {
            return 0;
        }
        out->type           = PFB_FAST_LMP_SET_AFH;
        out->hdr_lt_addr    = hdr_lt;
        out->matched_clk6_1 = clk6_1;
        out->afh_instant    = ((uint32_t)p20[2]
                            | ((uint32_t)p20[3] << 8)
                            | ((uint32_t)p20[4] << 16)
                            | ((uint32_t)p20[5] << 24)) & 0x07FFFFFFU;
        out->afh_en         = p20[6] & 1U;
        memcpy(out->afh_map, p20 + 7, 10U);
        out->afh_map[9] &= 0x7FU;
        return 1;
    }

    return 0;
}

/* Demodulate 240 GFSK bits from SNF10 phy=5 (2-sps 16-bit I/Q, starting at pay[8..])
 * or phy=3 (2-sps 8-bit phase, starting at pay[8..]) and test candidate bitstreams. */
static int try_gfsk_edr_candidates(const uint8_t *pay,
                                   uint32_t pay_len,
                                   uint8_t phy,
                                   int16_t cfo_raw,
                                   uint8_t ptype,
                                   uint8_t hdr_lt,
                                   uint8_t clk6_1,
                                   uint8_t wstate_after_hdr,
                                   uint8_t pkt_uap,
                                   uint32_t pair_lap_a,
                                   uint32_t pair_lap_b,
                                   pfb_fast_result_t *out)
{
    uint8_t prefix6[6];
    uint8_t bits244[244];
    uint8_t p20[20];
    int i, phase_off, shift;

    if (pay_len < 16U) {
        return 0;
    }
    /* Extract prefix6 = bits[58..63] of pay[0..7] */
    for (i = 0; i < 6; i++) {
        int bi = 58 + i;
        prefix6[i] = (uint8_t)((pay[bi >> 3] >> (bi & 7)) & 1U);
    }

    if (phy == 5U) {
        /* SNF10 16-bit Complex I/Q = {Q_int8, I_int8} LE @ 2 sps -> 2 bytes per complex sample */
        const int8_t *iq = (const int8_t *)(pay + 8);
        int n_samp = (int)((pay_len - 8U) / 2U);
        float cfo_2step = (float)cfo_raw * (4.0f * 3.14159265f / 65536.0f);
        float c2 = cfo_2step * cfo_2step;
        /* Exact Taylor approximation for |cfo_2step| <= 0.6 rad (zero libm dependency) */
        float cos2 = 1.0f - 0.5f * c2 + (1.0f / 24.0f) * c2 * c2;
        float sin2 = cfo_2step * (1.0f - (1.0f / 6.0f) * c2);
        /* Need at least ~466 samples for 234 symbols at 2 sps */
        if (n_samp < 466) {
            return 0;
        }
        if (n_samp > 512) {
            n_samp = 512;
        }
        for (phase_off = 0; phase_off < 2; phase_off++) {
            uint8_t raw_syms[250];
            int n_sym = 0;
            for (i = phase_off; i + 2 < n_samp && n_sym < 244; i += 2) {
                int32_t i0 = (int32_t)iq[i * 2];
                int32_t q0 = (int32_t)iq[i * 2 + 1];
                int32_t i2 = (int32_t)iq[(i + 2) * 2];
                int32_t q2 = (int32_t)iq[(i + 2) * 2 + 1];
                /* w = z[i+2] * conj(z[i]) */
                float re = (float)(i2 * i0 + q2 * q0);
                float im = (float)(q2 * i0 - i2 * q0);
                float im_rot = im * cos2 - re * sin2;
                raw_syms[n_sym++] = (im_rot > 0.0f) ? 1U : 0U;
            }
            for (shift = 0; shift <= 1; shift++) {
                int avail = n_sym - shift;
                if (avail + 6 < 240) {
                    continue;
                }
                memcpy(bits244, prefix6, 6U);
                memcpy(bits244 + 6, raw_syms + shift, 234U);
                if (decode_fec23_20bytes(bits244, 240, wstate_after_hdr, p20) == 0 &&
                    eval_payload_20b(p20, ptype, hdr_lt, clk6_1, pkt_uap, pair_lap_a, pair_lap_b, out)) {
                    return 1;
                }
            }
        }
        return 0;
    }

    if (phy == 3U) {
        /* 8-bit signed CORDIC phase @ 2 sps */
        const int8_t *ph = (const int8_t *)(pay + 8);
        int n_samp = (int)(pay_len - 8U);
        int cfo_2i = (int)((cfo_raw * 2) >> 8);
        if (n_samp < 470) {
            return 0;
        }
        if (n_samp > 512) {
            n_samp = 512;
        }
        for (phase_off = 0; phase_off < 2; phase_off++) {
            uint8_t raw_syms[250];
            int n_sym = 0;
            for (i = phase_off; i + 2 < n_samp && n_sym < 244; i += 2) {
                int d = (int)ph[i + 2] - (int)ph[i];
                if (d > 127) d -= 256;
                else if (d < -128) d += 256;
                raw_syms[n_sym++] = (d - cfo_2i > 0) ? 1U : 0U;
            }
            for (shift = 0; shift <= 1; shift++) {
                if (n_sym - shift + 6 < 240) {
                    continue;
                }
                memcpy(bits244, prefix6, 6U);
                memcpy(bits244 + 6, raw_syms + shift, 234U);
                if (decode_fec23_20bytes(bits244, 240, wstate_after_hdr, p20) == 0 &&
                    eval_payload_20b(p20, ptype, hdr_lt, clk6_1, pkt_uap, pair_lap_a, pair_lap_b, out)) {
                    return 1;
                }
            }
        }
        return 0;
    }

    return 0;
}

int pfb_bt_fast_check_hdr_clk6(const uint8_t *pay,
                               uint32_t pay_len,
                               uint8_t pkt_uap,
                               uint8_t clk6_1,
                               uint8_t *out_lt,
                               uint8_t *out_type)
{
    uint32_t hdr18_w = 0U;
    int corr_hdr = 0;
    int i;
    uint32_t h18;

    if (!pay || pay_len < 8U) {
        return 0;
    }
    for (i = 0; i < 18; i++) {
        int bidx = 4 + i * 3;
        int b0 = (pay[bidx >> 3] >> (bidx & 7)) & 1;
        int b1 = (pay[(bidx + 1) >> 3] >> ((bidx + 1) & 7)) & 1;
        int b2 = (pay[(bidx + 2) >> 3] >> ((bidx + 2) & 7)) & 1;
        int s = b0 + b1 + b2;
        if (s >= 2) {
            hdr18_w |= (1U << i);
        }
        if (s == 1 || s == 2) {
            corr_hdr++;
        }
    }
    if (corr_hdr > 3) {
        return 0;
    }
    h18 = unwhiten_hdr18(hdr18_w, clk6_1, NULL);
    if (bt_hec_crc8((uint16_t)(h18 & 0x3FFU), pkt_uap) != (uint8_t)((h18 >> 10) & 0xFFU)) {
        return 0;
    }
    if (out_lt) {
        *out_lt = (uint8_t)(h18 & 0x07U);
    }
    if (out_type) {
        *out_type = (uint8_t)((h18 >> 3) & 0x0FU);
    }
    return 1;
}

int pfb_bt_fast_decode_pfbr(const uint8_t hdr32[32],
                            const uint8_t *pay,
                            uint32_t pay_len,
                            uint8_t pkt_uap,
                            uint8_t has_clk_est,
                            uint8_t est_clk6_1,
                            uint32_t pair_lap_a,
                            uint32_t pair_lap_b,
                            pfb_fast_result_t *out)
{
    uint16_t ver_flags = (uint16_t)hdr32[4] | ((uint16_t)hdr32[5] << 8);
    uint8_t  phy       = (uint8_t)((ver_flags >> 8) & 0x0FU);
    int16_t  cfo_raw   = (int16_t)((uint16_t)hdr32[20] | ((uint16_t)hdr32[21] << 8));
    uint32_t hdr18_w   = 0U;
    int      corr_hdr  = 0;
    int      i;
    uint8_t  clk_cands[64];
    int      n_cands   = 0;
    int      ci;

    if (!out || !pay) {
        return 0;
    }
    out->type = PFB_FAST_NONE;

    /* Minimum payload size check: need at least 240 payload bits */
    if (phy == 2U) {
        if (pay_len < 38U) { /* 58 header bits + 240 payload bits = 298 bits = 38 bytes */
            return 0;
        }
    } else if (phy == 5U) {
        if (pay_len < 920U) { /* 8B hdr + ~456+ IQ samples * 2B (FHS/LMP_set_AFH ~1014-1022B) */
            return 0;
        }
    } else if (phy == 3U) {
        if (pay_len < 478U) { /* 8B hdr + ~470 phase bytes */
            return 0;
        }
    } else {
        return 0;
    }

    /* Decode 54-bit FEC 1/3 header from pay[0..7] bits[4..57] */
    for (i = 0; i < 18; i++) {
        int bidx = 4 + i * 3;
        int b0 = (pay[bidx >> 3] >> (bidx & 7)) & 1;
        int b1 = (pay[(bidx + 1) >> 3] >> ((bidx + 1) & 7)) & 1;
        int b2 = (pay[(bidx + 2) >> 3] >> ((bidx + 2) & 7)) & 1;
        int s = b0 + b1 + b2;
        if (s >= 2) {
            hdr18_w |= (1U << i);
        }
        if (s == 1 || s == 2) {
            corr_hdr++;
        }
    }
    if (corr_hdr > 4) {
        return 0;
    }

    /* Build candidate CLK[6:1] list */
    if (has_clk_est) {
        static const int8_t k_offs[3] = {0, 1, -1};
        for (i = 0; i < 3; i++) {
            uint8_t c = (uint8_t)((est_clk6_1 + k_offs[i]) & 0x3FU);
            uint32_t h18 = unwhiten_hdr18(hdr18_w, c, NULL);
            if (bt_hec_crc8((uint16_t)(h18 & 0x3FFU), pkt_uap) == (uint8_t)((h18 >> 10) & 0xFFU)) {
                clk_cands[n_cands++] = c;
                break;
            }
        }
    }
    /* Fallback: full 64-seed scan for unlocked PAGE_WATCH or off-clock FHS */
    if (n_cands == 0) {
        for (i = 0; i < 64; i++) {
            uint32_t h18 = unwhiten_hdr18(hdr18_w, (uint8_t)i, NULL);
            uint8_t ptype = (uint8_t)((h18 >> 3) & 0x0FU);
            if (has_clk_est && ptype != 0x2U) {
                continue; /* When locked, only allow off-clock FHS fallback */
            }
            if (ptype != 0x2U && ptype != 0x3U) {
                continue;
            }
            if (bt_hec_crc8((uint16_t)(h18 & 0x3FFU), pkt_uap) == (uint8_t)((h18 >> 10) & 0xFFU)) {
                clk_cands[n_cands++] = (uint8_t)i;
            }
        }
    }

    for (ci = 0; ci < n_cands; ci++) {
        uint8_t c6 = clk_cands[ci];
        uint8_t wstate = 0U;
        uint32_t h18 = unwhiten_hdr18(hdr18_w, c6, &wstate);
        uint8_t hdr_lt = (uint8_t)(h18 & 0x07U);
        uint8_t ptype  = (uint8_t)((h18 >> 3) & 0x0FU);
        if (ptype != 0x2U && ptype != 0x3U) {
            continue;
        }
        if (phy == 2U) {
            uint8_t bits240[240];
            uint8_t p20[20];
            for (i = 0; i < 240; i++) {
                int bi = 58 + i;
                bits240[i] = (uint8_t)((pay[bi >> 3] >> (bi & 7)) & 1U);
            }
            if (decode_fec23_20bytes(bits240, 240, wstate, p20) == 0 &&
                eval_payload_20b(p20, ptype, hdr_lt, c6, pkt_uap, pair_lap_a, pair_lap_b, out)) {
                return 1;
            }
        } else {
            if (try_gfsk_edr_candidates(pay, pay_len, phy, cfo_raw, ptype, hdr_lt, c6, wstate,
                                        pkt_uap, pair_lap_a, pair_lap_b, out)) {
                return 1;
            }
        }
    }

    return 0;
}
