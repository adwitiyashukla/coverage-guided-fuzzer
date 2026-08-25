#include <cstddef>
#include <cstdint>

#include "fuzz/target.h"
#include "json_parser.h"

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }
  jsonlite::Document document;
  if (document.Parse(data, size)) {
    const jsonlite::Value* root = document.root();
    if (root != nullptr && root->kind == jsonlite::ValueKind::kObject) {
      FUZZ_COVER(21);
    }
  }
  return 0;
}
