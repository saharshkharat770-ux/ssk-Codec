/*
 * SSK v1.0 Reference VLC Demuxer Module (libssk_demux_plugin.c)
 *
 * STATUS: Architectural reference source — NOT compiled on this host because no C
 *         compiler (gcc/clang/MSVC) or VLC Plugin SDK headers are installed here.
 *
 * Compile (Linux / MSYS2 with libvlc-dev & libzstd-dev):
 *   cc -shared -fPIC -O2 vlc_demux_ssk.c -o libssk_demux_plugin.so \
 *      $(pkg-config --cflags --libs vlc-plugin libzstd liblzma zlib)
 */

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <stdint.h>
#include <string.h>

#define SSK_MAGIC_BYTES "SSK\x01"
#define SSK_SUPERBLOCK_SIZE 64
#define SSK_CHUNK_HDR_SIZE 32
#define SSK_FOOTER_SIZE 48

#define SSK_FLAG_ARCHIVAL   0x0001
#define SSK_FLAG_RAW_FRAMES 0x0002

typedef struct {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t flags;
    uint32_t profile;
    uint32_t stream_count;
    uint64_t original_size;
    uint64_t chunk_count;
    uint64_t index_offset;
    uint64_t meta_offset;
    uint64_t dict_offset;
    uint32_t recipe_id;
    uint32_t header_crc32c;
} ssk_superblock_t;

/*
 * Demux lifecycle when linked against vlc_plugin.h / vlc_demux.h:
 *   1. Open(vlc_object_t *obj):
 *        - Peek first 64 bytes; verify magic == "SSK\x01" and CRC32C(0..59).
 *        - Parse SSST stream table (width, height, fps, pixel_format, frame_count).
 *        - Seek to index_offset; load SSIX (20B/entry) for O(log N) keyframe seeking.
 *        - Register ES video output (VLC_CODEC_RV24 / BGR24) and optional audio ES.
 *   2. Demux(demux_t *demux):
 *        - Read 32B SSCK header; verify payload_crc32c (Castagnoli).
 *        - Decompress payload via codec_id (Raw / Deflate / BZip2 / LZMA2 / Zstd / SSK-RC).
 *        - Invert transform_chain_id (RGB-G/YCoCg-R + adaptive row MED/Paeth, or temporal delta).
 *        - Emit reconstructed exact BGR24 frame block with i_pts = pts_ms * 1000.
 *   3. Control(demux_t *demux, int query, va_list args):
 *        - DEMUX_SET_TIME / DEMUX_SET_POSITION: binary-search SSIX for nearest preceding
 *          CHUNK_KEYFRAME entry, decode forward to exact target PTS.
 *        - DEMUX_GET_LENGTH: derive from final chunk pts_ms + frame duration.
 */

int ssk_probe_magic(const uint8_t *buf, size_t len) {
    if (len < SSK_SUPERBLOCK_SIZE) return 0;
    return memcmp(buf, SSK_MAGIC_BYTES, 4) == 0 ? 1 : 0;
}
