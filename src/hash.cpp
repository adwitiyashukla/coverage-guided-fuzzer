#include "hash.h"

#include <cstring>

namespace fuzz {

uint64_t MixHash(uint64_t value) {
  value ^= value >> 33;
  value *= 0xff51afd7ed558ccdULL;
  value ^= value >> 33;
  value *= 0xc4ceb9fe1a85ec53ULL;
  value ^= value >> 33;
  return value;
}

uint64_t HashBytes(const uint8_t* data, size_t size, uint64_t seed) {
  const uint64_t prime = 0x100000001b3ULL;
  uint64_t hash = seed ^ 0xcbf29ce484222325ULL;
  size_t index = 0;
  while (index + 8 <= size) {
    uint64_t block = 0;
    std::memcpy(&block, data + index, 8);
    hash = MixHash(hash ^ block) * prime;
    index += 8;
  }
  uint64_t tail = 0;
  size_t remaining = size - index;
  if (remaining > 0) {
    std::memcpy(&tail, data + index, remaining);
  }
  hash = MixHash(hash ^ (tail + remaining));
  return hash;
}

}
