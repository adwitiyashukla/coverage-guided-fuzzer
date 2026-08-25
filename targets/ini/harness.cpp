#include <cstddef>
#include <cstdint>

#include "fuzz/target.h"
#include "ini_parser.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }
  inilite::Config config;
  if (config.Parse(data, size) && config.settings().size() > 3) {
    FUZZ_COVER(35);
  }
  return 0;
}
