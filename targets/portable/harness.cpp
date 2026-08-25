#include <cstddef>
#include <cstdint>

#include "fuzz/target.h"
#include "machine.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  machine::Result result;
  if (machine::Execute(data, size, &result) && result.halted && result.accumulator > 1000) {
    FUZZ_COVER(68);
  }
  return 0;
}
