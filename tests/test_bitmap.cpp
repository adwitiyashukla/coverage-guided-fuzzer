#include "bitmap.h"

#include <cstring>
#include <vector>

#include "check.h"

using namespace fuzz;

TEST(ClassifyMapsCountsToBuckets) {
  std::vector<uint8_t> trace(16, 0);
  trace[0] = 0;
  trace[1] = 1;
  trace[2] = 2;
  trace[3] = 3;
  trace[4] = 7;
  trace[5] = 8;
  trace[6] = 20;
  trace[7] = 100;
  trace[8] = 200;
  ClassifyCounts(trace.data(), trace.size());
  CHECK_EQ(trace[0], 0);
  CHECK_EQ(trace[1], 1);
  CHECK_EQ(trace[2], 2);
  CHECK_EQ(trace[3], 4);
  CHECK_EQ(trace[4], 8);
  CHECK_EQ(trace[5], 16);
  CHECK_EQ(trace[6], 32);
  CHECK_EQ(trace[7], 64);
  CHECK_EQ(trace[8], 128);
}

TEST(NewEdgeIsReportedOnce) {
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  std::vector<uint8_t> trace(kMapSize, 0);
  trace[42] = 1;
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kEdge);
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kNone);
}

TEST(HigherHitCountIsNewBitNotNewEdge) {
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  std::vector<uint8_t> trace(kMapSize, 0);
  trace[7] = 1;
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kEdge);
  trace[7] = 4;
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kHitCount);
  trace[7] = 4;
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kNone);
}

TEST(PeekDoesNotConsumeVirginBits) {
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  std::vector<uint8_t> trace(kMapSize, 0);
  trace[9] = 2;
  CHECK(PeekNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kEdge);
  CHECK(PeekNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kEdge);
  CHECK(ScanNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kEdge);
  CHECK(PeekNewBits(trace.data(), virgin.data(), kMapSize) == NewBits::kNone);
}

TEST(CoveredEdgeCountTracksVirginMap) {
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  CHECK_EQ(CountCoveredEdges(virgin.data(), kMapSize), 0u);
  std::vector<uint8_t> trace(kMapSize, 0);
  trace[1] = 1;
  trace[2] = 1;
  trace[3] = 1;
  ScanNewBits(trace.data(), virgin.data(), kMapSize);
  CHECK_EQ(CountCoveredEdges(virgin.data(), kMapSize), 3u);
}

TEST(TouchedIndicesListsNonZeroSlots) {
  std::vector<uint8_t> trace(kMapSize, 0);
  trace[5] = 1;
  trace[500] = 8;
  const std::vector<uint32_t> indices = TouchedIndices(trace.data(), kMapSize);
  CHECK_EQ(indices.size(), 2u);
  CHECK_EQ(indices[0], 5u);
  CHECK_EQ(indices[1], 500u);
}

TEST(TraceHashSeparatesDifferentTraces) {
  std::vector<uint8_t> first(kMapSize, 0);
  std::vector<uint8_t> second(kMapSize, 0);
  first[10] = 1;
  second[11] = 1;
  CHECK(TraceHash(first.data(), kMapSize) != TraceHash(second.data(), kMapSize));
  CHECK_EQ(TraceHash(first.data(), kMapSize), TraceHash(first.data(), kMapSize));
}

TEST(ResetVirginRestoresAllBits) {
  std::vector<uint8_t> virgin(kMapSize, 0);
  ResetVirgin(virgin.data(), kMapSize);
  CHECK_EQ(CountCoveredEdges(virgin.data(), kMapSize), 0u);
}

TEST_MAIN("bitmap")
