#ifndef GOODIX_533C_H
#define GOODIX_533C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Goodix 27c6:533c C-ABI contract (libgoodix_533c.so)
 *
 * Ownership & lifetime:
 *   - Goodix533cHandle is opaque, allocated exclusively by goodix_533c_open*(),
 *     and MUST be freed exactly once with goodix_533c_close().
 *   - Passing a freed, fabricated, or non-null invalid pointer is undefined behavior.
 *     Null-pointer checks and catch_unwind protect against Rust panics and NULL inputs,
 *     NOT arbitrary invalid pointers.
 *
 * Concurrency & aliasing:
 *   - A Goodix533cHandle is NOT thread-safe for concurrent calls. Callers must serialize
 *     all operations on a given handle (e.g. one dedicated worker thread at a time) and
 *     only open one handle per physical USB device at a time.
 *   - Output buffers passed to goodix_533c_firmware_version() and goodix_533c_capture()
 *     must point to valid writable memory of at least out_len bytes and must not alias
 *     the opaque handle.
 *
 * Diagnostics:
 *   - goodix_533c_last_error() returns a pointer to a thread-local NUL-terminated string
 *     valid only until the next goodix_533c_*() call on the same thread. Do not free it
 *     and do not parse it as an API error code; use Goodix533cStatus /
 *     goodix_533c_last_error_code() for programmatic handling.
 */

#define GOODIX_533C_ABI_VERSION 1U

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
    GOODIX_533C_ERR_SESSION = -8,
    GOODIX_533C_ERR_ACCESS = -9,
    GOODIX_533C_ERR_PANIC = -99,
} Goodix533cStatus;

/* Return compiled C-ABI version (GOODIX_533C_ABI_VERSION). */
uint32_t goodix_533c_abi_version(void);

/* Return thread-local NUL-terminated last error message ("" if none). */
const char *goodix_533c_last_error(void);

/* Return thread-local Goodix533cStatus code from the most recent call on this thread. */
int32_t goodix_533c_last_error_code(void);

uint32_t goodix_533c_width(void);
uint32_t goodix_533c_height(void);

/* Open, verify PSK, calibrate, and establish TLS-PSK with the first verified sensor.
 * Writes handle to *out_handle and returns GOODIX_533C_OK or a negative status code. */
int32_t goodix_533c_open_ex(Goodix533cHandle **out_handle);

/* Open a specific verified sensor by USB bus/address.
 * Writes handle to *out_handle and returns GOODIX_533C_OK or a negative status code. */
int32_t goodix_533c_open_bus_addr_ex(
    uint8_t bus,
    uint8_t addr,
    Goodix533cHandle **out_handle
);

/* Convenience wrapper returning NULL on failure; inspect goodix_533c_last_error_code(). */
Goodix533cHandle *goodix_533c_open(void);

/* Convenience wrapper returning NULL on failure; inspect goodix_533c_last_error_code(). */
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

/* Disarm FDT if active, put sensor into sleep mode, and free handle (NULL is a no-op). */
void goodix_533c_close(Goodix533cHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* GOODIX_533C_H */
