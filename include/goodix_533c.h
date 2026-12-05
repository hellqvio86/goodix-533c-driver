#ifndef GOODIX_533C_H
#define GOODIX_533C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Goodix533cHandle Goodix533cHandle;

uint32_t goodix_533c_width(void);
uint32_t goodix_533c_height(void);

/* Open, calibrate, and establish a TLS-PSK session. Returns NULL on error. */
Goodix533cHandle *goodix_533c_open(void);

/* Wait for finger down (up to timeout_ms) and write width*height 8-bit grayscale bytes.
 * Returns 0 on success, negative on error. */
int32_t goodix_533c_capture(
    Goodix533cHandle *handle,
    uint32_t timeout_ms,
    uint8_t *out_buf,
    size_t out_len
);

/* Put sensor into sleep mode and free handle. */
void goodix_533c_close(Goodix533cHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* GOODIX_533C_H */
