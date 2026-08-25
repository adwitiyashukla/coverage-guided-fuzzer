#ifndef FUZZ_BITMAP_H_
#define FUZZ_BITMAP_H_

#include <cstddef>
#include <cstdint>
#include <vector>

namespace fuzz {

constexpr size_t kMapSizePow2 = 16;
constexpr size_t kMapSize = static_cast<size_t>(1) << kMapSizePow2;

enum class NewBits { kNone = 0, kHitCount = 1, kEdge = 2 };

void ClassifyCounts(uint8_t* trace, size_t size);
NewBits ScanNewBits(const uint8_t* trace, uint8_t* virgin, size_t size);
NewBits PeekNewBits(const uint8_t* trace, const uint8_t* virgin, size_t size);
uint32_t CountNonZero(const uint8_t* map, size_t size);
uint32_t CountCoveredEdges(const uint8_t* virgin, size_t size);
std::vector<uint32_t> TouchedIndices(const uint8_t* trace, size_t size);
uint64_t TraceHash(const uint8_t* trace, size_t size);
void ResetVirgin(uint8_t* virgin, size_t size);

}

#endif
