#include <cstddef>
#include <cstdint>

#include "fuzz/target.h"
#include "tlv_parser.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  tlv::Summary summary;
  if (tlv::Decode(data, size, &summary) && summary.records > 2) {
    FUZZ_COVER(44);
  }
  return 0;
}
