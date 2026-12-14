#include "zbtc/bytes.h"

void zbtc_reader_init(zbtc_reader *reader, const uint8_t *data, size_t length)
{
    if (reader == NULL) {
        return;
    }

    reader->data = data;
    reader->length = length;
    reader->offset = 0U;
}

static bool zbtc_reader_has(const zbtc_reader *reader, size_t length)
{
    return reader != NULL &&
           reader->offset <= reader->length &&
           length <= reader->length - reader->offset &&
           (length == 0U || reader->data != NULL);
}

bool zbtc_read_u8(zbtc_reader *reader, uint8_t *value)
{
    if (value == NULL || !zbtc_reader_has(reader, 1U)) {
        return false;
    }

    *value = reader->data[reader->offset];
    reader->offset += 1U;
    return true;
}

bool zbtc_read_u32_le(zbtc_reader *reader, uint32_t *value)
{
    const uint8_t *p;

    if (value == NULL || !zbtc_reader_has(reader, 4U)) {
        return false;
    }

    p = &reader->data[reader->offset];
    *value = (uint32_t)p[0] |
             ((uint32_t)p[1] << 8U) |
             ((uint32_t)p[2] << 16U) |
             ((uint32_t)p[3] << 24U);
    reader->offset += 4U;
    return true;
}

bool zbtc_read_u64_le(zbtc_reader *reader, uint64_t *value)
{
    const uint8_t *p;
    uint64_t result = 0U;
    size_t i;

    if (value == NULL || !zbtc_reader_has(reader, 8U)) {
        return false;
    }

    p = &reader->data[reader->offset];
    for (i = 0U; i < 8U; ++i) {
        result |= (uint64_t)p[i] << (8U * i);
    }

    *value = result;
    reader->offset += 8U;
    return true;
}

bool zbtc_read_bytes(zbtc_reader *reader, uint8_t *destination, size_t length)
{
    size_t i;

    if ((length != 0U && destination == NULL) ||
        !zbtc_reader_has(reader, length)) {
        return false;
    }

    for (i = 0U; i < length; ++i) {
        destination[i] = reader->data[reader->offset + i];
    }

    reader->offset += length;
    return true;
}

void zbtc_writer_init(zbtc_writer *writer, uint8_t *data, size_t capacity)
{
    if (writer == NULL) {
        return;
    }

    writer->data = data;
    writer->capacity = capacity;
    writer->offset = 0U;
}

static bool zbtc_writer_has(const zbtc_writer *writer, size_t length)
{
    return writer != NULL &&
           writer->offset <= writer->capacity &&
           length <= writer->capacity - writer->offset &&
           (length == 0U || writer->data != NULL);
}

bool zbtc_write_u8(zbtc_writer *writer, uint8_t value)
{
    if (!zbtc_writer_has(writer, 1U)) {
        return false;
    }

    writer->data[writer->offset] = value;
    writer->offset += 1U;
    return true;
}

bool zbtc_write_u32_le(zbtc_writer *writer, uint32_t value)
{
    size_t i;

    if (!zbtc_writer_has(writer, 4U)) {
        return false;
    }

    for (i = 0U; i < 4U; ++i) {
        writer->data[writer->offset + i] =
            (uint8_t)(value >> (8U * i));
    }

    writer->offset += 4U;
    return true;
}

bool zbtc_write_u64_le(zbtc_writer *writer, uint64_t value)
{
    size_t i;

    if (!zbtc_writer_has(writer, 8U)) {
        return false;
    }

    for (i = 0U; i < 8U; ++i) {
        writer->data[writer->offset + i] =
            (uint8_t)(value >> (8U * i));
    }

    writer->offset += 8U;
    return true;
}

bool zbtc_write_bytes(zbtc_writer *writer, const uint8_t *source, size_t length)
{
    size_t i;

    if ((length != 0U && source == NULL) ||
        !zbtc_writer_has(writer, length)) {
        return false;
    }

    for (i = 0U; i < length; ++i) {
        writer->data[writer->offset + i] = source[i];
    }

    writer->offset += length;
    return true;
}
