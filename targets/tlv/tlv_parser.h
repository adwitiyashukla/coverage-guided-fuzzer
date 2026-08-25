#ifndef FUZZ_TARGETS_TLV_PARSER_H_
#define FUZZ_TARGETS_TLV_PARSER_H_

#include <cstddef>
#include <cstdint>

namespace tlv {

struct Summary {
  uint32_t records;
  uint32_t bytes;
  uint32_t checksum;
};

bool Decode(const uint8_t* data, size_t size, Summary* summary);

}

#endif
