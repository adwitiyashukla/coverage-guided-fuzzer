#include <cstdlib>
#include <cstring>

#include "fuzz/target.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  if (size < 20) {
    return 0;
  }
  uint64_t first = 0;
  std::memcpy(&first, data, 8);
  if (first != 0x4c4c45575a5a5550ULL) {
    return 0;
  }
  FUZZ_COVER(51);
  uint32_t second = 0;
  std::memcpy(&second, data + 8, 4);
  if (second != 0xfeedfaceu) {
    return 0;
  }
  FUZZ_COVER(52);
  uint16_t third = 0;
  std::memcpy(&third, data + 12, 2);
  if (third != 0x3412u) {
    return 0;
  }
  FUZZ_COVER(53);
  if (data[14] != 'Z' || data[15] != 'z') {
    return 0;
  }
  FUZZ_COVER(54);
  std::abort();
}
