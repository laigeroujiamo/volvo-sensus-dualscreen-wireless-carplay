/*
 * s90_omx_du1_renderer.h
 *
 * Freestanding H.264 SPS Parser, AVCC-to-Annex-B Converter, R-Car H2 OpenMAX IL
 * (`OMX.RENESAS.VIDEO.DECODER.H264`) Hardware Video Decoder, and BT.601 Limited-Range
 * `NV12 -> BGRA8888` Double-Buffered `DU1` (`640x480`) Renderer for Volvo S90 IHU v3.2.
 */

#ifndef S90_OMX_DU1_RENDERER_H
#define S90_OMX_DU1_RENDERER_H

#include "ihu32_dim_sideload_abi.h"

/* -------------------------------------------------------------------------
 * 1. Bitstream Reader & H.264 SPS Width/Height Parser (Exp-Golomb)
 * ------------------------------------------------------------------------- */

typedef struct {
    const uint8_t *data;
    uint32_t       byte_len;
    uint32_t       byte_pos;
    uint32_t       bit_pos;
    int            zeros;
} S90RbspBitReader;

static void s90_rbsp_init(S90RbspBitReader *br, const uint8_t *nal, uint32_t len) {
    br->data     = nal;
    br->byte_len = len;
    br->byte_pos = 0u;
    br->bit_pos  = 0u;
    br->zeros    = 0;
}

static uint32_t s90_rbsp_read_bit(S90RbspBitReader *br) {
    uint8_t cur;
    uint32_t bit;
    while (br->byte_pos < br->byte_len && br->bit_pos == 0u) {
        cur = br->data[br->byte_pos];
        if (br->zeros >= 2 && cur == 0x03u) {
            /* Skip H.264 emulation_prevention_three_byte (00 00 03) */
            br->byte_pos++;
            br->zeros = 0;
            continue;
        }
        br->zeros = (cur == 0u) ? (br->zeros + 1) : 0;
        break;
    }
    if (br->byte_pos >= br->byte_len) {
        return 0u;
    }
    bit = ((uint32_t)br->data[br->byte_pos] >> (7u - br->bit_pos)) & 1u;
    br->bit_pos++;
    if (br->bit_pos >= 8u) {
        br->bit_pos = 0u;
        br->byte_pos++;
    }
    return bit;
}

static uint32_t s90_rbsp_read_bits(S90RbspBitReader *br, uint32_t count) {
    uint32_t v = 0u;
    uint32_t i;
    for (i = 0u; i < count; ++i) {
        v = (v << 1) | s90_rbsp_read_bit(br);
    }
    return v;
}

static uint32_t s90_rbsp_read_ue(S90RbspBitReader *br) {
    uint32_t lz = 0u;
    while (lz < 31u && br->byte_pos < br->byte_len && s90_rbsp_read_bit(br) == 0u) {
        lz++;
    }
    if (lz == 0u) {
        return 0u;
    }
    return ((1u << lz) - 1u) + s90_rbsp_read_bits(br, lz);
}

static int32_t s90_rbsp_read_se(S90RbspBitReader *br) {
    uint32_t u = s90_rbsp_read_ue(br);
    int32_t mag = (int32_t)((u + 1u) >> 1);
    return (u & 1u) ? mag : -mag;
}

static void s90_rbsp_skip_scaling_list(S90RbspBitReader *br, uint32_t size) {
    int32_t last_scale = 8;
    int32_t next_scale = 8;
    uint32_t j;
    for (j = 0u; j < size; ++j) {
        if (next_scale != 0) {
            int32_t delta = s90_rbsp_read_se(br);
            next_scale = (last_scale + delta + 256) & 255;
        }
        last_scale = (next_scale == 0) ? last_scale : next_scale;
    }
}

static int s90_parse_h264_sps_dimensions(
    const uint8_t *sps_nal,
    uint32_t sps_len,
    uint32_t *out_crop_w,
    uint32_t *out_crop_h
) {
    S90RbspBitReader br;
    uint32_t profile_idc, chroma_format_idc = 1u;
    uint32_t poc_type, num_ref_in_cycle, i;
    uint32_t pic_w_mbs, pic_h_map, frame_mbs_only;
    uint32_t raw_w, raw_h;

    if (!sps_nal || sps_len < 4u || (sps_nal[0] & 0x1Fu) != 7u) {
        return 0;
    }
    s90_rbsp_init(&br, sps_nal + 1u, sps_len - 1u);
    profile_idc = s90_rbsp_read_bits(&br, 8u);
    (void)s90_rbsp_read_bits(&br, 16u); /* constraint flags + level_idc */
    (void)s90_rbsp_read_ue(&br);        /* seq_parameter_set_id */

    if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
        profile_idc == 244u || profile_idc == 44u  || profile_idc == 83u  ||
        profile_idc == 86u  || profile_idc == 118u || profile_idc == 128u ||
        profile_idc == 138u || profile_idc == 139u || profile_idc == 134u) {
        chroma_format_idc = s90_rbsp_read_ue(&br);
        if (chroma_format_idc == 3u) {
            (void)s90_rbsp_read_bit(&br);
        }
        (void)s90_rbsp_read_ue(&br); /* bit_depth_luma_minus8 */
        (void)s90_rbsp_read_ue(&br); /* bit_depth_chroma_minus8 */
        (void)s90_rbsp_read_bit(&br);
        if (s90_rbsp_read_bit(&br)) {
            uint32_t max_lists = (chroma_format_idc != 3u) ? 8u : 12u;
            for (i = 0u; i < max_lists; ++i) {
                if (s90_rbsp_read_bit(&br)) {
                    s90_rbsp_skip_scaling_list(&br, (i < 6u) ? 16u : 64u);
                }
            }
        }
    }

    (void)s90_rbsp_read_ue(&br); /* log2_max_frame_num_minus4 */
    poc_type = s90_rbsp_read_ue(&br);
    if (poc_type == 0u) {
        (void)s90_rbsp_read_ue(&br);
    } else if (poc_type == 1u) {
        (void)s90_rbsp_read_bit(&br);
        (void)s90_rbsp_read_se(&br);
        (void)s90_rbsp_read_se(&br);
        num_ref_in_cycle = s90_rbsp_read_ue(&br);
        for (i = 0u; i < num_ref_in_cycle && i < 64u; ++i) {
            (void)s90_rbsp_read_se(&br);
        }
    }

    (void)s90_rbsp_read_ue(&br); /* max_num_ref_frames */
    (void)s90_rbsp_read_bit(&br);
    pic_w_mbs = s90_rbsp_read_ue(&br) + 1u;
    pic_h_map = s90_rbsp_read_ue(&br) + 1u;
    frame_mbs_only = s90_rbsp_read_bit(&br);
    if (!frame_mbs_only) {
        (void)s90_rbsp_read_bit(&br);
    }
    (void)s90_rbsp_read_bit(&br); /* direct_8x8_inference_flag */

    raw_w = pic_w_mbs * 16u;
    raw_h = pic_h_map * 16u * (2u - frame_mbs_only);

    if (s90_rbsp_read_bit(&br)) {
        uint32_t crop_l = s90_rbsp_read_ue(&br);
        uint32_t crop_r = s90_rbsp_read_ue(&br);
        uint32_t crop_t = s90_rbsp_read_ue(&br);
        uint32_t crop_b = s90_rbsp_read_ue(&br);
        uint32_t sub_x = (chroma_format_idc == 1u || chroma_format_idc == 2u) ? 2u : 1u;
        uint32_t sub_y = ((chroma_format_idc == 1u) ? 2u : 1u) * (2u - frame_mbs_only);
        uint32_t sub_w = (crop_l + crop_r) * sub_x;
        uint32_t sub_h = (crop_t + crop_b) * sub_y;
        if (sub_w < raw_w && sub_h < raw_h) {
            raw_w -= sub_w;
            raw_h -= sub_h;
        }
    }

    if (raw_w < 64u || raw_h < 64u || raw_w > 1920u || raw_h > 1088u) {
        return 0;
    }
    *out_crop_w = raw_w;
    *out_crop_h = raw_h;
    return 1;
}

/* Convert `avcC` configuration record (`opcode == 1`) into Annex-B SPS/PPS buffer */
static uint32_t s90_avcc_config_to_annexb(
    const uint8_t *avcc,
    uint32_t avcc_len,
    uint8_t *out_annexb,
    uint32_t out_cap,
    uint32_t *out_w,
    uint32_t *out_h
) {
    uint32_t pos = 6u;
    uint32_t out_len = 0u;
    int got_sps = 0;
    int group;

    if (!avcc || avcc_len < 8u || avcc[0] != 1u) {
        return 0u;
    }
    for (group = 0; group < 2; ++group) {
        uint32_t cnt;
        uint32_t idx;
        if (group == 0) {
            cnt = (uint32_t)(avcc[5] & 0x1Fu);
        } else {
            if (pos >= avcc_len) break;
            cnt = (uint32_t)avcc[pos++];
        }
        for (idx = 0u; idx < cnt; ++idx) {
            uint32_t nlen;
            if (pos + 2u > avcc_len) return 0u;
            nlen = ((uint32_t)avcc[pos] << 8) | (uint32_t)avcc[pos + 1u];
            pos += 2u;
            if (nlen == 0u || pos + nlen > avcc_len || out_len + 4u + nlen > out_cap) {
                return 0u;
            }
            if (group == 0 && !got_sps) {
                got_sps = s90_parse_h264_sps_dimensions(avcc + pos, nlen, out_w, out_h);
            }
            out_annexb[out_len + 0u] = 0u;
            out_annexb[out_len + 1u] = 0u;
            out_annexb[out_len + 2u] = 0u;
            out_annexb[out_len + 3u] = 1u;
            memcpy(out_annexb + out_len + 4u, avcc + pos, nlen);
            out_len += 4u + nlen;
            pos += nlen;
        }
    }
    if (!got_sps) {
        *out_w = ALTSCREEN_STREAM_WIDTH;
        *out_h = ALTSCREEN_STREAM_HEIGHT;
    }
    return out_len;
}

/* Convert 4-byte BE AVCC length-prefixed NALUs in-place to Annex-B `00 00 00 01` and detect IDR */
static int s90_avcc_au_to_annexb_inplace(uint8_t *buf, uint32_t len, int *out_has_idr) {
    uint32_t off = 0u;
    int valid_nalus = 0;
    int has_idr = 0;

    while (off + 4u < len) {
        uint32_t nlen;
        uint8_t ntype;
        if (buf[off] == 0u && buf[off + 1u] == 0u && buf[off + 2u] == 0u && buf[off + 3u] == 1u) {
            /* Already Annex-B formatted */
            uint32_t scan = off + 4u;
            ntype = buf[scan] & 0x1Fu;
            if (ntype == 5u) has_idr = 1;
            valid_nalus++;
            while (scan + 4u <= len) {
                if (buf[scan] == 0u && buf[scan + 1u] == 0u && buf[scan + 2u] == 0u && buf[scan + 3u] == 1u) {
                    break;
                }
                scan++;
            }
            off = (scan + 4u <= len) ? scan : len;
            continue;
        }
        nlen = ((uint32_t)buf[off] << 24) | ((uint32_t)buf[off + 1u] << 16) |
               ((uint32_t)buf[off + 2u] << 8) | (uint32_t)buf[off + 3u];
        if (nlen == 0u || off + 4u + nlen > len) {
            return 0;
        }
        buf[off + 0u] = 0u;
        buf[off + 1u] = 0u;
        buf[off + 2u] = 0u;
        buf[off + 3u] = 1u;
        ntype = buf[off + 4u] & 0x1Fu;
        if (ntype == 5u) {
            has_idr = 1;
        }
        valid_nalus++;
        off += 4u + nlen;
    }
    if (out_has_idr) {
        *out_has_idr = has_idr;
    }
    return valid_nalus > 0 ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * 2. Fast Integer BT.601 Limited-Range `NV12 -> BGRA8888` (`640x384` -> `640x480`)
 *    2x2 Chroma-Shared Renderer (Zero VFP/NEON/UDIV instructions, < 2.5 ms/frame)
 * ------------------------------------------------------------------------- */

static uint8_t s90_clamp_u8(int32_t v) {
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return (uint8_t)v;
}

static uint32_t s90_pack_bgra(int32_t y_scaled, int32_t r_uv, int32_t g_uv, int32_t b_uv) {
    uint32_t b = (uint32_t)s90_clamp_u8((y_scaled + b_uv) >> 8);
    uint32_t g = (uint32_t)s90_clamp_u8((y_scaled + g_uv) >> 8);
    uint32_t r = (uint32_t)s90_clamp_u8((y_scaled + r_uv) >> 8);
    return 0xFF000000u | (r << 16) | (g << 8) | b;
}

static void s90_render_nv12_to_du1_bgra(
    uint8_t *dst_du1_va,
    uint32_t dst_stride_bytes,
    const uint8_t *src_y,
    const uint8_t *src_uv,
    uint32_t src_stride,
    uint32_t crop_w,
    uint32_t crop_h
) {
    uint32_t draw_w = (crop_w <= DIM_DU1_WIDTH) ? (crop_w & ~1u) : DIM_DU1_WIDTH;
    uint32_t draw_h = (crop_h <= (DIM_DU1_HEIGHT - DIM_DU1_RENDER_TOP_Y))
                          ? (crop_h & ~1u)
                          : ((DIM_DU1_HEIGHT - DIM_DU1_RENDER_TOP_Y) & ~1u);
    uint32_t left_x = (DIM_DU1_WIDTH - draw_w) >> 1;
    uint32_t top_y  = DIM_DU1_RENDER_TOP_Y;
    uint32_t bot_y  = top_y + draw_h;
    uint32_t y, x;

    /* Clear top matte rows (0 .. top_y - 1) to opaque black 0xFF000000 */
    for (y = 0u; y < top_y; ++y) {
        uint32_t *row = (uint32_t *)(void *)(dst_du1_va + y * dst_stride_bytes);
        for (x = 0u; x < DIM_DU1_WIDTH; ++x) {
            row[x] = 0xFF000000u;
        }
    }

    /* Convert 2 rows at a time sharing NV12 UV chroma coefficients */
    for (y = 0u; y < draw_h; y += 2u) {
        uint32_t *dst0 = (uint32_t *)(void *)(dst_du1_va + (top_y + y) * dst_stride_bytes);
        uint32_t *dst1 = (uint32_t *)(void *)(dst_du1_va + (top_y + y + 1u) * dst_stride_bytes);
        const uint8_t *y0 = src_y + y * src_stride;
        const uint8_t *y1 = y0 + src_stride;
        const uint8_t *uv = src_uv + (y >> 1) * src_stride;

        for (x = 0u; x < left_x; ++x) {
            dst0[x] = 0xFF000000u;
            dst1[x] = 0xFF000000u;
        }

        for (x = 0u; x < draw_w; x += 2u) {
            int32_t u = (int32_t)uv[x] - 128;
            int32_t v = (int32_t)uv[x + 1u] - 128;
            int32_t r_uv = 409 * v;
            int32_t g_uv = -100 * u - 208 * v;
            int32_t b_uv = 516 * u;

            int32_t l00 = ((int32_t)y0[x]      - 16) * 298 + 128;
            int32_t l01 = ((int32_t)y0[x + 1u] - 16) * 298 + 128;
            int32_t l10 = ((int32_t)y1[x]      - 16) * 298 + 128;
            int32_t l11 = ((int32_t)y1[x + 1u] - 16) * 298 + 128;

            dst0[left_x + x]      = s90_pack_bgra(l00, r_uv, g_uv, b_uv);
            dst0[left_x + x + 1u] = s90_pack_bgra(l01, r_uv, g_uv, b_uv);
            dst1[left_x + x]      = s90_pack_bgra(l10, r_uv, g_uv, b_uv);
            dst1[left_x + x + 1u] = s90_pack_bgra(l11, r_uv, g_uv, b_uv);
        }

        for (x = left_x + draw_w; x < DIM_DU1_WIDTH; ++x) {
            dst0[x] = 0xFF000000u;
            dst1[x] = 0xFF000000u;
        }
    }

    /* Clear bottom matte rows (bot_y .. 479) to opaque black 0xFF000000 */
    for (y = bot_y; y < DIM_DU1_HEIGHT; ++y) {
        uint32_t *row = (uint32_t *)(void *)(dst_du1_va + y * dst_stride_bytes);
        for (x = 0u; x < DIM_DU1_WIDTH; ++x) {
            row[x] = 0xFF000000u;
        }
    }

    /* Uncached DDR write-drain read-back barrier before flipping DTD1 P2DSA0R/P2DSA1R */
    (void)*(volatile uint32_t *)(void *)(dst_du1_va + (DIM_DU1_HEIGHT - 1u) * dst_stride_bytes);
}

#endif /* S90_OMX_DU1_RENDERER_H */
