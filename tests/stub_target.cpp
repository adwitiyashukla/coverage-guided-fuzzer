#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "fuzz/target.h"

namespace {

bool g_deep_reached = false;
uint64_t g_calls = 0;

}

extern "C" int StubDeepReached() {
  return g_deep_reached ? 1 : 0;
}

extern "C" uint64_t StubCallCount() {
  return g_calls;
}

extern "C" void StubReset() {
  g_deep_reached = false;
  g_calls = 0;
}

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  ++g_calls;
  if (size == 0) {
    return 0;
  }
  FUZZ_COVER(1);
  if (size >= 6 && std::memcmp(data, "CRASH!", 6) == 0) {
    std::abort();
  }
  if (size >= 6 && std::memcmp(data, "hang!!", 6) == 0) {
    volatile uint64_t spin = 0;
    while (true) {
      spin = spin + 1;
    }
  }
  if (size >= 5 && std::memcmp(data, "slow.", 5) == 0) {
    volatile uint64_t spin = 0;
    for (uint64_t i = 0; i < 2000000; ++i) {
      spin = spin + i;
    }
    return 0;
  }
  if (data[0] == 'b') {
    FUZZ_COVER(2);
    if (size > 1 && data[1] == 'o') {
      FUZZ_COVER(3);
      if (size > 2 && data[2] == 'o') {
        FUZZ_COVER(4);
        if (size > 3 && data[3] == 'm') {
          FUZZ_COVER(5);
          g_deep_reached = true;
        }
      }
    }
  }
  if (data[0] == 'q') {
    FUZZ_COVER(6);
  } else if (data[0] == 'w') {
    FUZZ_COVER(7);
  } else if (data[0] == 'e') {
    FUZZ_COVER(8);
  }
  if (size > 8) {
    FUZZ_COVER(9);
  }
  if (size > 64) {
    FUZZ_COVER(10);
  }
  return 0;
}
