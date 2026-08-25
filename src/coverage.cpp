#include "coverage.h"

#include <cstring>

#include "coverage_runtime.h"
#include "fuzz/target.h"
#include "hash.h"

extern "C" void __sanitizer_cov_8bit_counters_init(uint8_t* start, uint8_t* stop);

#if defined(_MSC_VER)
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)

extern "C" __declspec(selectany) int _Sancov8bitUsed = 1;

#pragma warning(push)
#pragma warning(disable : 4767)
#pragma bss_seg(".sancov$C")
static uint8_t g_sancov_region_begin;
#pragma bss_seg(".sancov$G")
static uint8_t g_sancov_region_end;
#pragma bss_seg()
#pragma warning(pop)
#endif

namespace fuzz {
namespace runtime {

uint8_t* g_trace = nullptr;
uint32_t g_prev_loc = 0;
uint32_t g_guard_count = 0;
uint32_t g_manual_count = 0;
CounterRegion g_regions[kMaxCounterRegions];
uint32_t g_region_count = 0;
uint32_t g_backend = 0;

void CollectRegions() {
  if (g_trace == nullptr) {
    return;
  }
  for (uint32_t r = 0; r < g_region_count; ++r) {
    const CounterRegion& region = g_regions[r];
    const size_t length = static_cast<size_t>(region.stop - region.start);
    for (size_t i = 0; i < length; ++i) {
      const uint8_t hits = region.start[i];
      if (hits == 0) {
        continue;
      }
      const size_t slot = (region.base + i) & (kMapSize - 1);
      const uint32_t sum = static_cast<uint32_t>(g_trace[slot]) + hits;
      g_trace[slot] = sum > 255 ? 255 : static_cast<uint8_t>(sum);
    }
  }
}

uint64_t ModuleAnchor() {
  static const uint64_t anchor = reinterpret_cast<uint64_t>(&ResetRegions);
  return anchor;
}

void ResetRegions() {
  for (uint32_t r = 0; r < g_region_count; ++r) {
    const CounterRegion& region = g_regions[r];
    std::memset(region.start, 0, static_cast<size_t>(region.stop - region.start));
  }
}

}

Coverage& Coverage::Get() {
  static Coverage instance;
  return instance;
}

Coverage::Coverage() : trace_(owned_) {
  std::memset(owned_, 0, sizeof(owned_));
  runtime::g_trace = owned_;
}

void Coverage::PointAt(uint8_t* external_map) {
  trace_ = external_map;
  runtime::g_trace = external_map;
}

void Coverage::UseOwnMap() {
  trace_ = owned_;
  runtime::g_trace = owned_;
}

void Coverage::Reset() {
  std::memset(trace_, 0, kMapSize);
  runtime::g_prev_loc = 0;
  runtime::ResetRegions();
}

void Coverage::Collect() {
  runtime::CollectRegions();
}

CoverageBackend Coverage::backend() const {
  switch (runtime::g_backend) {
    case 1:
      return CoverageBackend::kTracePcGuard;
    case 2:
      return CoverageBackend::kInlineCounters;
    case 3:
      return CoverageBackend::kTracePc;
    case 4:
      return CoverageBackend::kManual;
    default:
      return CoverageBackend::kNone;
  }
}

std::string Coverage::BackendName() const {
  switch (backend()) {
    case CoverageBackend::kTracePcGuard:
      return "trace-pc-guard";
    case CoverageBackend::kInlineCounters:
      return "inline-8bit-counters";
    case CoverageBackend::kTracePc:
      return "trace-pc";
    case CoverageBackend::kManual:
      return "manual";
    default:
      return "none";
  }
}

void RegisterLinkerCounterRegion() {
#if defined(_MSC_VER)
  uint8_t* start = &g_sancov_region_begin + 1;
  uint8_t* stop = &g_sancov_region_end;
  if (stop > start + 32) {
    __sanitizer_cov_8bit_counters_init(start, stop);
  }
#endif
}

void DetectInstrumentation() {
  RegisterLinkerCounterRegion();
  Coverage& coverage = Coverage::Get();
  coverage.UseOwnMap();
  coverage.Reset();
  const uint8_t probe[8] = {'0', '1', '2', '3', '4', '5', '6', '7'};
  FuzzTestOneInput(probe, 0);
  FuzzTestOneInput(probe, sizeof(probe));
  coverage.Collect();
  coverage.Reset();
}

uint32_t Coverage::instrumented_units() const {
  switch (backend()) {
    case CoverageBackend::kTracePcGuard:
      return runtime::g_guard_count;
    case CoverageBackend::kManual:
      return runtime::g_manual_count;
    case CoverageBackend::kInlineCounters: {
      uint32_t total = 0;
      for (uint32_t r = 0; r < runtime::g_region_count; ++r) {
        total += static_cast<uint32_t>(runtime::g_regions[r].stop - runtime::g_regions[r].start);
      }
      return total;
    }
    default:
      return 0;
  }
}

}

extern "C" void __sanitizer_cov_trace_pc_guard_init(uint32_t* start, uint32_t* stop) {
  if (start == stop || *start != 0) {
    return;
  }
  fuzz::runtime::g_backend = 1;
  for (uint32_t* guard = start; guard < stop; ++guard) {
    *guard = ++fuzz::runtime::g_guard_count;
  }
}

extern "C" void __sanitizer_cov_trace_pc_guard(uint32_t* guard) {
  const uint32_t id = *guard;
  if (id == 0 || fuzz::runtime::g_trace == nullptr) {
    return;
  }
  const uint32_t slot = (fuzz::runtime::g_prev_loc ^ id) & (fuzz::kMapSize - 1);
  ++fuzz::runtime::g_trace[slot];
  fuzz::runtime::g_prev_loc = id >> 1;
}

extern "C" void __sanitizer_cov_8bit_counters_init(uint8_t* start, uint8_t* stop) {
  if (start == stop) {
    return;
  }
  if (fuzz::runtime::g_backend == 0) {
    fuzz::runtime::g_backend = 2;
  }
  if (fuzz::runtime::g_region_count >= fuzz::runtime::kMaxCounterRegions) {
    return;
  }
  fuzz::runtime::CounterRegion& region = fuzz::runtime::g_regions[fuzz::runtime::g_region_count++];
  region.start = start;
  region.stop = stop;
  region.base = static_cast<uint32_t>(
      fuzz::MixHash(reinterpret_cast<uint64_t>(start) - fuzz::runtime::ModuleAnchor()));
}

extern "C" void __sanitizer_cov_pcs_init(const uintptr_t* start, const uintptr_t* stop) {
  (void)start;
  (void)stop;
}

extern "C" void __sanitizer_cov_trace_pc() {
  if (fuzz::runtime::g_trace == nullptr) {
    return;
  }
  if (fuzz::runtime::g_backend == 0) {
    fuzz::runtime::g_backend = 3;
  }
#if defined(_MSC_VER)
  const uint64_t pc = reinterpret_cast<uint64_t>(_ReturnAddress());
#else
  const uint64_t pc = reinterpret_cast<uint64_t>(__builtin_return_address(0));
#endif
  const uint64_t offset = pc - fuzz::runtime::ModuleAnchor();
  const uint32_t id = static_cast<uint32_t>(fuzz::MixHash(offset)) & (fuzz::kMapSize - 1);
  const uint32_t slot = (fuzz::runtime::g_prev_loc ^ id) & (fuzz::kMapSize - 1);
  ++fuzz::runtime::g_trace[slot];
  fuzz::runtime::g_prev_loc = id >> 1;
}

extern "C" void FuzzManualCover(uint32_t id) {
  if (fuzz::runtime::g_trace == nullptr) {
    return;
  }
  if (fuzz::runtime::g_backend == 0) {
    fuzz::runtime::g_backend = 4;
  }
  if (id > fuzz::runtime::g_manual_count) {
    fuzz::runtime::g_manual_count = id;
  }
  const uint32_t mixed = static_cast<uint32_t>(fuzz::MixHash(id)) & (fuzz::kMapSize - 1);
  const uint32_t slot = (fuzz::runtime::g_prev_loc ^ mixed) & (fuzz::kMapSize - 1);
  ++fuzz::runtime::g_trace[slot];
  fuzz::runtime::g_prev_loc = mixed >> 1;
}
