#include "radio/scan.h"
#include <stddef.h>

static scan_t scan;
static uint8_t tuned_memory;
enum { memory_count = 12, memory_mask = (1u << memory_count) - 1 };
static uint32_t next_slots = 7;
static uint32_t active_slots = 7;

static scan_cfg_t next_scan = {
    .dwell_ms = 85,
    .delay_ms = 130,
    .resume = SCAN_RESUME_CARRIER
};

static scan_cfg_t active_scan;

uint32_t ft3dr_scan_configure(uint32_t packed)
{
    unsigned dwell = packed >> 16;
    unsigned delay = packed & 0xffff;
    if (dwell < 50 || dwell > 1000 || delay > 10000) return 0;
    next_scan.dwell_ms = dwell;
    next_scan.delay_ms = delay;
    return 1;
}

uint32_t ft3dr_scan_config(uint32_t active)
{
    if (active && !scan_on(&scan)) return UINT32_C(0xfffffffe);
    const scan_cfg_t *config = active ? &active_scan : &next_scan;
    return (uint32_t)config->dwell_ms << 16 | config->delay_ms;
}

static bool has_memory(uint16_t position, void *context)
{
    (void)context;
    return position < memory_count && (active_slots & (1u << position)) != 0;
}

uint32_t ft3dr_scan_slots(uint32_t mask)
{
    if (mask <= memory_mask)
        next_slots = mask;
    return next_slots;
}

/* The high byte is the action, then the current memory, then ready and heard bits. */
uint32_t ft3dr_scan_event(uint32_t request, uint32_t now_ms)
{
    unsigned action = request >> 24;
    unsigned current = (request >> 16) & 0xff;
    if (current >= memory_count || action == 4) {
        scan_end(&scan);
    } else if (action == 1) {
        active_slots = next_slots;
        if (!active_slots) {
            scan_end(&scan);
            return 0;
        }
        tuned_memory = (uint8_t)__builtin_ctz(active_slots);
        scan.origin_pos = tuned_memory;
        active_scan = next_scan;
        scan_begin(&scan, SCAN_ZONE, &active_scan, now_ms);
        scan_tuned(&scan, now_ms);
    } else if (scan_on(&scan) && (action == 2 || action == 3)) {
        if (action == 3) {
            /* A nuisance channel stays skipped for this scan. Keep one eligible stop. */
            if (scan.skipped + 1 < __builtin_popcount(active_slots)) scan_nuisance_pos(&scan, tuned_memory);
            else {
                scan_end(&scan);
                return tuned_memory;
            }
        }
        bool heard = (request & 3) == 3;
        if (action == 3 || (current == tuned_memory &&
                scan_poll(&scan, now_ms, heard, heard, false) == SCAN_ACT_NEXT)) {
            int next = scan_next_pos(&scan, memory_count, has_memory, NULL);
            if (next < 0) scan_end(&scan);
            else {
                tuned_memory = (uint8_t)next;
                scan_tuned(&scan, now_ms);
            }
        }
    }
    unsigned phase = !scan_on(&scan) ? 0 : scan.phase == SCAN_PH_HOLD ? 3 : scan.phase == SCAN_PH_RESUME ? 4 : 1;
    return (phase << 4) | tuned_memory;
}
