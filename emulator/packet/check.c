#include "modem.h"

#include "aprs/aprs_fmt.h"
#include "aprs/kiss.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int passed, const char *description)
{
    if (!passed) {
        fprintf(stderr, "FAIL %s\n", description);
        exit(1);
    }
}

int main(void)
{
    const char message[] = "Q0TST-7>APRFND,WIDE1-1:!4903.50N/07201.75W>Bench";
    uint8_t frame[AX25_FRAME_MAX], received[AX25_FRAME_MAX];
    char line[AX25_TNC2_MAX];
    uint8_t kiss[AX25_FRAME_MAX * 2 + 4], reply[sizeof kiss];

    size_t length = packet_from_tnc2(message, frame, sizeof frame);
    require(length > 0, "TNC2 APRS frame");
    int16_t *audio = malloc(PACKET_MAX_SAMPLES * sizeof(*audio));
    require(audio != NULL, "allocate PCM");
    size_t count = packet_modulate(frame, length, audio, PACKET_MAX_SAMPLES);
    require(count > 1000, "modulate 1,200-baud Bell 202 PCM");
    size_t decoded = packet_demodulate(audio, count, received, sizeof received);
    require(decoded == length && memcmp(received, frame, length) == 0, "decode matching AX.25 with FCS");
    require(packet_to_tnc2(received, decoded, line, sizeof line) && strcmp(message, line) == 0, "monitor APRS");
    ax25_frame_t aprs;
    aprs_parsed_t parsed;
    require(ax25_decode(received, decoded, &aprs)
        && aprs_parse(&aprs.dst, aprs.info, aprs.info_len, &parsed), "decode APRS position");
    printf("PASS APRS position after Bell 202/HDLC round trip, %zu PCM samples\n", count);

    frame[length++] = KISS_FESC;
    frame[length++] = KISS_FEND;
    size_t wire_length = kiss_encode(KISS_CMD_DATA, frame, length, kiss, sizeof kiss);
    size_t returned = packet_kiss_loopback(kiss, wire_length, reply, sizeof reply);
    require(returned == wire_length && memcmp(kiss, reply, wire_length) == 0, "KISS over modem loopback");
    require(packet_kiss_loopback(kiss, wire_length - 1, reply, sizeof reply) == 0, "reject incomplete KISS frame");
    memset(audio, 0, count * sizeof(*audio));
    require(packet_demodulate(audio, count, received, sizeof received) == 0, "silence has no packet");
    printf("PASS KISS-AFSK loopback, escapes, incomplete framing, silence rejection\n");
    for (size_t i = 0; i < wire_length; i++) printf("%02x", kiss[i]);
    putchar('\n');
    free(audio);
}
