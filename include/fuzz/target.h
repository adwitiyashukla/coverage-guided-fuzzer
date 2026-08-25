#ifndef FUZZ_TARGET_H_
#define FUZZ_TARGET_H_

#include <cstddef>
#include <cstdint>

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size);

#if defined(FUZZ_MANUAL_COVERAGE)
extern "C" void FuzzManualCover(uint32_t id);
#define FUZZ_COVER(id) FuzzManualCover(static_cast<uint32_t>(id))
#else
#define FUZZ_COVER(id) ((void)0)
#endif

#endif
