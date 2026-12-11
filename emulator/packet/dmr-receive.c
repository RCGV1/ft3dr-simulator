/* Receive-only adapter for a 48 kHz discriminator recording. */
#include <stdint.h>
#include <string.h>

#include "air/air_softmodem.h"
#include "air/air_syms.h"
#include "dmr/dmrData.h"
#include "dmr/fec/dmrFec.h"

enum {
    SAMPLE_RATE = 48000,
    MAX_SAMPLES = 180000,
    MAX_SYMBOLS = MAX_SAMPLES / 10 + 64,
    MAX_SYNCS = 128,
    SYNC_OFFSET = 54,
    BURST_SYMBOLS = 132,
    TEXT_LIMIT = 160,
};

struct symbols {
    size_t count;
    size_t sync_count;
    bool overflow;
    uint32_t sync[MAX_SYNCS];
    uint8_t hard[MAX_SYMBOLS];
};

static void save_symbols(const air_chunk_t *chunk, void *context)
{
    struct symbols *s = context;
    if (chunk->nsyms > MAX_SYMBOLS - s->count ||
            (chunk->sync_at >= 0 && s->sync_count == MAX_SYNCS)) {
        s->overflow = true;
        return;
    }
    if (chunk->sync_at >= 0)
        s->sync[s->sync_count++] = (uint32_t)(s->count + chunk->sync_at);
    for (uint16_t i = 0; i < chunk->nsyms; i++)
        s->hard[s->count++] = air_sym_get(chunk->hard, i);
}

static bool recover_burst(const struct symbols *s, uint32_t sync, dmrBurst_t *burst)
{
    if (sync < SYNC_OFFSET || sync - SYNC_OFFSET + BURST_SYMBOLS > s->count)
        return false;
    uint8_t frame[33] = {0};
    for (uint16_t i = 0; i < BURST_SYMBOLS; i++)
        air_sym_put(frame, i, s->hard[sync - SYNC_OFFSET + i]);
    uint8_t color;
    return dmrFecSlotTypeDecode(frame, &color, &burst->dataType) && color == 1 &&
           (burst->dataType == DMR_TYPE_DATA_HEADER || burst->dataType == DMR_TYPE_RATE_1_2) &&
           dmrFecBptcDecode(frame, burst->payload) >= 0;
}

/* Returns the first valid printable ETSI text in the recording, or zero. */
size_t ft3dr_dmr_decode(const int16_t *samples, size_t count, uint8_t *output, size_t capacity)
{
    static const air_profile_t profile = {
        .sym_rate = 4800, .levels = 4, .shape = AIR_SHAPE_RRC, .shape_param = 20,
        .dev_outer_hz = 1944, .sync_every_syms = 288, .nsyncs = 1,
        .sync = {{.id = 7, .nsyms = 24, .syms = {0xd5, 0xd7, 0xf7, 0x7f, 0xd7, 0x57}}},
    };
    struct symbols s = {0};
    air_softmodem_t modem;
    if (!samples || !output || count == 0 || count > MAX_SAMPLES ||
            !air_softmodem_rx_open(&modem, &profile, SAMPLE_RATE, 2000, save_symbols, &s))
        return 0;
    for (size_t offset = 0; offset < count;) {
        size_t left = count - offset;
        uint16_t step = (uint16_t)(left < 257 ? left : 257);
        air_softmodem_rx(&modem, samples + offset, step, (uint32_t)(offset * 1000000ULL / SAMPLE_RATE));
        offset += step;
    }
    if (s.overflow) return 0;
    dmrDataRxReset();
    for (size_t i = 0; i < s.sync_count; i++) {
        dmrBurst_t burst = {.length = 12, .flags = DMR_BURST_FLAG_MCU_CRC};
        if (!recover_burst(&s, s.sync[i], &burst) || dmrDataRxBurst(&burst) != DMR_DATA_RX_PACKET)
            continue;
        char text[TEXT_LIMIT + 1];
        if (!dmrDataDecodeEtsiText(&dmrDataRxPacket, text, sizeof(text))) continue;
        size_t length = strlen(text);
        if (length == 0 || length > capacity) continue;
        for (size_t index = 0; index < length; index++)
            if ((uint8_t)text[index] < 32 || (uint8_t)text[index] > 126) return 0;
        memcpy(output, text, length);
        return length;
    }
    return 0;
}
