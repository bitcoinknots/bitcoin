#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "zbtc/bytes.h"

static int test_round_trip(void)
{
    uint8_t buffer[13] = {0U};
    const uint8_t payload[3] = {0xAAU, 0x00U, 0x55U};
    uint8_t decoded_payload[3] = {0U};
    uint8_t decoded_u8 = 0U;
    uint32_t decoded_u32 = 0U;
    uint64_t decoded_u64 = 0U;
    zbtc_writer writer;
    zbtc_reader reader;

    zbtc_writer_init(&writer, buffer, sizeof(buffer));
    if (!zbtc_write_u8(&writer, 0x7FU) ||
        !zbtc_write_u32_le(&writer, UINT32_C(0x78563412)) ||
        !zbtc_write_u64_le(&writer, UINT64_C(0x0123456789ABCDEF))) {
        return 1;
    }

    if (writer.offset != sizeof(buffer)) {
        return 1;
    }

    zbtc_reader_init(&reader, buffer, sizeof(buffer));
    if (!zbtc_read_u8(&reader, &decoded_u8) ||
        !zbtc_read_u32_le(&reader, &decoded_u32) ||
        !zbtc_read_u64_le(&reader, &decoded_u64)) {
        return 1;
    }

    return decoded_u8 == 0x7FU &&
           decoded_u32 == UINT32_C(0x78563412) &&
           decoded_u64 == UINT64_C(0x0123456789ABCDEF) &&
           reader.offset == sizeof(buffer);
}

static int test_bounds(void)
{
    uint8_t buffer[2] = {0U, 0U};
    uint32_t value = 0U;
    zbtc_reader reader;
    zbtc_writer writer;

    zbtc_reader_init(&reader, buffer, sizeof(buffer));
    if (zbtc_read_u32_le(&reader, &value) || reader.offset != 0U) {
        return 1;
    }

    zbtc_writer_init(&writer, buffer, sizeof(buffer));
    if (zbtc_write_u32_le(&writer, UINT32_C(1)) || writer.offset != 0U) {
        return 1;
    }

    return 0;
}

static int test_byte_strings(void)
{
    uint8_t buffer[3] = {0U};
    const uint8_t source[3] = {1U, 2U, 3U};
    uint8_t destination[3] = {0U};
    zbtc_writer writer;
    zbtc_reader reader;

    zbtc_writer_init(&writer, buffer, sizeof(buffer));
    if (!zbtc_write_bytes(&writer, source, sizeof(source))) {
        return 1;
    }

    zbtc_reader_init(&reader, buffer, sizeof(buffer));
    if (!zbtc_read_bytes(&reader, destination, sizeof(destination))) {
        return 1;
    }

    return memcmp(source, destination, sizeof(source)) != 0;
}

int main(void)
{
    if (test_round_trip() != 0 ||
        test_bounds() != 0 ||
        test_byte_strings() != 0) {
        (void)fprintf(stderr, "ZBTC byte serialization tests failed.\n");
        return 1;
    }

    (void)printf("ZBTC byte serialization tests passed.\n");
    return 0;
}
