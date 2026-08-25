#ifndef FUZZ_COVERAGE_RUNTIME_H_
#define FUZZ_COVERAGE_RUNTIME_H_

#include <cstddef>
#include <cstdint>

namespace fuzz {
namespace runtime {

constexpr size_t kMaxCounterRegions = 64;

struct CounterRegion {
  uint8_t* start;
  uint8_t* stop;
  uint32_t base;
};

extern uint8_t* g_trace;
extern uint32_t g_prev_loc;
extern uint32_t g_guard_count;
extern uint32_t g_manual_count;
extern CounterRegion g_regions[kMaxCounterRegions];
extern uint32_t g_region_count;
extern uint32_t g_backend;

void CollectRegions();
void ResetRegions();
uint64_t ModuleAnchor();

}
}

#endif
