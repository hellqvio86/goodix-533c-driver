#include "goodix_533c.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    assert(goodix_533c_abi_version() == GOODIX_533C_ABI_VERSION);
    assert(goodix_533c_width() == 108);
    assert(goodix_533c_height() == 88);

    /* Null out_handle checks */
    assert(goodix_533c_open_ex(NULL) == GOODIX_533C_ERR_INVALID_ARG);
    assert(goodix_533c_last_error_code() == GOODIX_533C_ERR_INVALID_ARG);
    assert(strlen(goodix_533c_last_error()) > 0);

    assert(goodix_533c_open_bus_addr_ex(1, 3, NULL) == GOODIX_533C_ERR_INVALID_ARG);
    assert(goodix_533c_last_error_code() == GOODIX_533C_ERR_INVALID_ARG);

    /* Firmware version null / zero-length checks */
    char fw[64];
    assert(goodix_533c_firmware_version(NULL, fw, sizeof(fw)) == GOODIX_533C_ERR_INVALID_ARG);
    assert(goodix_533c_last_error_code() == GOODIX_533C_ERR_INVALID_ARG);

    /* Capture null / invalid argument checks */
    uint8_t buf[108 * 88];
    assert(goodix_533c_capture(NULL, 100, buf, sizeof(buf)) == GOODIX_533C_ERR_INVALID_ARG);
    assert(goodix_533c_last_error_code() == GOODIX_533C_ERR_INVALID_ARG);

    /* Wait finger up null check */
    assert(goodix_533c_wait_finger_up(NULL, 10) == GOODIX_533C_ERR_INVALID_ARG);
    assert(goodix_533c_last_error_code() == GOODIX_533C_ERR_INVALID_ARG);

    /* Nonexistent bus/addr open_ex must zero *out_handle and return NOT_FOUND or USB/ACCESS */
    Goodix533cHandle *handle = (Goodix533cHandle *)(uintptr_t)0xdeadbeefu;
    int32_t rc = goodix_533c_open_bus_addr_ex(255, 255, &handle);
    assert(rc < 0);
    assert(handle == NULL);
    assert(goodix_533c_last_error_code() == rc);
    assert(strlen(goodix_533c_last_error()) > 0);

    /* NULL close must be a safe no-op */
    goodix_533c_close(NULL);

    puts("c_integration: OK");
    return 0;
}
