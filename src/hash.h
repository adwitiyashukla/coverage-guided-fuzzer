#ifndef FUZZ_HASH_H_
#define FUZZ_HASH_H_

#include <cstddef>
#include <cstdint>

namespace fuzz {

uint64_t MixHash(uint64_t value);
uint64_t HashBytes(const uint8_t* data, size_t size, uint64_t seed);

}

#endif
