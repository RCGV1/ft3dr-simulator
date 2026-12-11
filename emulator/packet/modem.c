#include "modem.h"

#include "aprs/afsk.h"
#include "aprs/aprs_fmt.h"
#include "aprs/kiss.h"
#include <stdlib.h>
#include <string.h>

size_t packet_from_tnc2(const char *text, uint8_t *frame, size_t capacity)
{
    ax25_frame_t parsed;
    if (!ax25_from_tnc2(text, strlen(text), &parsed)) return 0;
    return ax25_encode(&parsed, frame, capacity);
}

size_t packet_to_tnc2(const uint8_t *frame, size_t length, char *text, size_t capacity)
{
    ax25_frame_t parsed;
    if (!ax25_decode(frame, length, &parsed)) return 0;
    return ax25_to_tnc2(&parsed, text, capacity);
}

size_t packet_modulate(const uint8_t *frame, size_t length, int16_t *samples, size_t capacity)
{
    if (length < 15 || length > AX25_FRAME_MAX) return 0;
    uint8_t tones[AX25_FRAME_MAX * 2];
    hdlc_enc_t encoder;
    hdlc_enc_init(&encoder, tones, sizeof tones);
    if (!hdlc_enc_flags(&encoder, 48) || !hdlc_enc_frame(&encoder, frame, length)
        || !hdlc_enc_flags(&encoder, 6)) return 0;
    afsk_mod_t modulator;
    afsk_mod_init(&modulator, PACKET_SAMPLE_RATE);
    return afsk_mod(&modulator, tones, encoder.nbits, 12000, samples, capacity);
}

struct receive_buffer {
    uint8_t *frame;
    size_t capacity;
    size_t length;
};

static void received_frame(const uint8_t *frame, size_t length, void *context)
{
    struct receive_buffer *buffer = context;
    if (buffer->length == 0 && length <= buffer->capacity) {
        memcpy(buffer->frame, frame, length);
        buffer->length = length;
    }
}

size_t packet_demodulate(const int16_t *samples, size_t count, uint8_t *frame, size_t capacity)
{
    struct receive_buffer buffer = {frame, capacity, 0};
    afsk_demod_t demodulator;
    if (!afsk_demod_init(&demodulator, PACKET_SAMPLE_RATE, received_frame, &buffer)) return 0;
    afsk_demod(&demodulator, samples, count);
    return buffer.length;
}

size_t packet_kiss_loopback(const uint8_t *wire, size_t length, uint8_t *reply, size_t capacity)
{
    kiss_dec_t decoder;
    kiss_dec_init(&decoder);
    size_t frame_length = 0;
    for (size_t i = 0; i < length; i++) {
        size_t complete = kiss_dec_byte(&decoder, wire[i]);
        if (!complete) continue;
        if (frame_length || decoder.buf[0] != KISS_CMD_DATA || i + 1 != length) return 0;
        frame_length = complete - 1;
    }
    if (!frame_length) return 0;

    int16_t *samples = malloc(PACKET_MAX_SAMPLES * sizeof(*samples));
    if (!samples) return 0;
    uint8_t decoded[AX25_FRAME_MAX];
    size_t samples_written = packet_modulate(decoder.buf + 1, frame_length, samples, PACKET_MAX_SAMPLES);
    size_t received = packet_demodulate(samples, samples_written, decoded, sizeof decoded);
    free(samples);
    if (received != frame_length || memcmp(decoded, decoder.buf + 1, received) != 0) return 0;
    return kiss_encode(KISS_CMD_DATA, decoded, received, reply, capacity);
}
