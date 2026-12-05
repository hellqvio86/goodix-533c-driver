#ifndef GOODIX_533C_H
#define GOODIX_533C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Goodix533cHandle Goodix533cHandle;

/* Status codes returned by goodix_533c_* functions. */
typedef enum Goodix533cStatus {
    GOODIX_533C_OK = 0,
    GOODIX_533C_ERR_INVALID_ARG = -1,
    GOODIX_533C_ERR_NOT_FOUND = -2,
    GOODIX_533C_ERR_USB = -3,
    GOODIX_533C_ERR_PSK_MISMATCH = -4,
    GOODIX_533C_ERR_TLS = -5,
    GOODIX_533C_ERR_CAPTURE = -6,
    GOODIX_533C_ERR_TIMEOUT = -7,
    GOODIX_533C_ERR_PANIC = -99,
} Goodix533cStatus;

/* Return thread-local NUL-terminated last error message ("" if none). */
const char *goodix_533c_last_error(void);

uint32_t goodix_533c_width(void);
uint32_t goodix_533c_height(void);

/* Open, verify PSK, calibrate, and establish TLS-PSK with the first sensor.
 * Returns NULL on error; inspect goodix_533c_last_error(). */
Goodix533cHandle *goodix_533c_open(void);

/* Open a specific Goodix 53xc sensor by USB bus number and device address. */
Goodix533cHandle *goodix_533c_open_bus_addr(uint8_t bus, uint8_t addr);

/* Copy NUL-terminated firmware version string into out_buf. */
int32_t goodix_533c_firmware_version(
    const Goodix533cHandle *handle,
    char *out_buf,
    size_t out_len
);

/* Wait for finger down (up to timeout_ms) and write width*height 8-bit grayscale bytes.
 * Keeps FDT armed across GOODIX_533C_ERR_TIMEOUT polls without resending USB commands.
 * Returns GOODIX_533C_OK (0) on success, or a negative Goodix533cStatus code. */
int32_t goodix_533c_capture(
    Goodix533cHandle *handle,
    uint32_t timeout_ms,
    uint8_t *out_buf,
    size_t out_len
);

/* Wait for finger lift (up to timeout_ms) after a capture.
 * Keeps FDT-up armed across GOODIX_533C_ERR_TIMEOUT polls without resending USB commands.
 * Returns GOODIX_533C_OK (0) when the finger is lifted, or a negative Goodix533cStatus code. */
int32_t goodix_533c_wait_finger_up(
    Goodix533cHandle *handle,
    uint32_t timeout_ms
);

/* Put sensor into sleep mode and free handle. */
void goodix_533c_close(Goodix533cHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* GOODIX_533C_H */
