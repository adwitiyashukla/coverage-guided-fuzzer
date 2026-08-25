#ifndef FUZZ_COVERAGE_H_
#define FUZZ_COVERAGE_H_

#include <cstddef>
#include <cstdint>
#include <string>

#include "bitmap.h"

namespace fuzz {

enum class CoverageBackend { kNone, kTracePcGuard, kInlineCounters, kTracePc, kManual };

class Coverage {
 public:
  static Coverage& Get();

  uint8_t* trace() const { return trace_; }
  size_t size() const { return kMapSize; }
  void PointAt(uint8_t* external_map);
  void UseOwnMap();
  void Reset();
  void Collect();
  CoverageBackend backend() const;
  std::string BackendName() const;
  uint32_t instrumented_units() const;

 private:
  Coverage();
  uint8_t* trace_;
  uint8_t owned_[kMapSize];
};

void DetectInstrumentation();
void RegisterLinkerCounterRegion();

}

#endif
