#include "tlv_parser.h"

#include <cstring>

#include "fuzz/target.h"

namespace tlv {
namespace {

using Handler = uint32_t (*)(const uint8_t*, uint16_t);

uint32_t HandleRaw(const uint8_t* payload, uint16_t length) {
  uint32_t sum = 0;
  for (uint16_t i = 0; i < length; ++i) {
    sum += payload[i];
  }
  return sum;
}

uint32_t HandleText(const uint8_t* payload, uint16_t length) {
  uint32_t sum = 0;
  for (uint16_t i = 0; i < length; ++i) {
    sum = sum * 31 + payload[i];
  }
  return sum;
}

uint32_t HandleInteger(const uint8_t* payload, uint16_t length) {
  uint32_t value = 0;
  const uint16_t width = length < 4 ? length : 4;
  std::memcpy(&value, payload, width);
  return value;
}

uint32_t HandleSkip(const uint8_t* payload, uint16_t length) {
  (void)payload;
  return length;
}

const Handler kHandlers[8] = {HandleRaw, HandleText, HandleInteger, HandleSkip,
                              HandleRaw, HandleText, HandleInteger, HandleSkip};

}

bool Decode(const uint8_t* data, size_t size, Summary* summary) {
  if (size < 6) {
    return false;
  }
  if (std::memcmp(data, "TLV1", 4) != 0) {
    return false;
  }
  FUZZ_COVER(41);
  summary->records = 0;
  summary->bytes = 0;
  summary->checksum = 0;
  uint16_t declared = 0;
  std::memcpy(&declared, data + 4, 2);
  size_t position = 6;
  while (position + 3 <= size && summary->records < declared) {
    const uint8_t type = data[position];
    uint16_t length = 0;
    std::memcpy(&length, data + position + 1, 2);
    position += 3;
    if (position + length > size) {
      FUZZ_COVER(42);
      return false;
    }
    FUZZ_COVER(43);
    summary->checksum ^= kHandlers[type](data + position, length);
    summary->bytes += length;
    ++summary->records;
    position += length;
  }
  return summary->records == declared;
}

}
