#ifndef FT3DR_BENCH_MODEM_H
#define FT3DR_BENCH_MODEM_H

#include <stddef.h>
#include <stdint.h>

#define PACKET_SAMPLE_RATE 48000
#define PACKET_MAX_SAMPLES 180000

size_t packet_from_tnc2(const char *text, uint8_t *wire, size_t capacity);
size_t packet_to_tnc2(const uint8_t *frame, size_t length, char *text, size_t capacity);
size_t packet_modulate(const uint8_t *frame, size_t length, int16_t *samples, size_t capacity);
size_t packet_demodulate(const int16_t *samples, size_t count, uint8_t *frame, size_t capacity);
size_t packet_kiss_loopback(const uint8_t *wire, size_t length, uint8_t *reply, size_t capacity);

#endif
