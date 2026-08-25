#include "corpus.h"

#include <vector>

#include "check.h"
#include "rng.h"

using namespace fuzz;

namespace {

std::vector<uint8_t> TraceWith(const std::vector<uint32_t>& edges) {
  std::vector<uint8_t> trace(kMapSize, 0);
  for (uint32_t edge : edges) {
    trace[edge] = 1;
  }
  return trace;
}

}

TEST(AddStoresEntryAndEdges) {
  Corpus corpus;
  const std::vector<uint8_t> trace = TraceWith({1, 2, 3});
  const size_t index = corpus.Add(Bytes{'a'}, trace.data(), 100, 0, "queue/id_000000.bin");
  CHECK_EQ(index, 0u);
  CHECK_EQ(corpus.size(), 1u);
  CHECK_EQ(corpus.at(0).edges.size(), 3u);
  CHECK_EQ(corpus.at(0).exec_us, 100u);
  CHECK_EQ(corpus.total_bytes(), 1u);
}

TEST(ZeroExecutionTimeBecomesOne) {
  Corpus corpus;
  const std::vector<uint8_t> trace = TraceWith({4});
  corpus.Add(Bytes{'a'}, trace.data(), 0, 0, "p");
  CHECK_EQ(corpus.at(0).exec_us, 1u);
}

TEST(CullPrefersCheaperEntryForSharedEdge) {
  Corpus corpus;
  const std::vector<uint8_t> slow = TraceWith({10, 11});
  const std::vector<uint8_t> fast = TraceWith({10, 11});
  corpus.Add(Bytes(200, 'a'), slow.data(), 900, 0, "slow");
  corpus.Add(Bytes(4, 'b'), fast.data(), 10, 0, "fast");
  corpus.Cull();
  CHECK(!corpus.at(0).favored);
  CHECK(corpus.at(1).favored);
  CHECK_EQ(corpus.favored_count(), 1u);
}

TEST(CullKeepsEntryHoldingUniqueEdge) {
  Corpus corpus;
  const std::vector<uint8_t> shared = TraceWith({20});
  const std::vector<uint8_t> unique = TraceWith({20, 21});
  corpus.Add(Bytes(2, 'a'), shared.data(), 5, 0, "a");
  corpus.Add(Bytes(80, 'b'), unique.data(), 500, 0, "b");
  corpus.Cull();
  CHECK(corpus.at(0).favored);
  CHECK(corpus.at(1).favored);
}

TEST(PickNextReturnsValidIndexAndCounts) {
  Corpus corpus;
  const std::vector<uint8_t> trace = TraceWith({30});
  corpus.Add(Bytes{'a'}, trace.data(), 10, 0, "a");
  const std::vector<uint8_t> other = TraceWith({31});
  corpus.Add(Bytes{'b'}, other.data(), 10, 0, "b");
  corpus.Cull();
  Rng rng(3);
  for (int i = 0; i < 200; ++i) {
    const size_t index = corpus.PickNext(&rng);
    CHECK(index < corpus.size());
  }
  CHECK(corpus.cycles() > 0);
}

TEST(EnergyStaysWithinBounds) {
  Corpus corpus;
  for (uint32_t i = 0; i < 12; ++i) {
    const std::vector<uint8_t> trace = TraceWith({40 + i, 60 + i});
    corpus.Add(Bytes(i + 1, 'x'), trace.data(), 10 * (i + 1), i, "p");
  }
  corpus.Cull();
  for (size_t i = 0; i < corpus.size(); ++i) {
    const uint32_t energy = corpus.Energy(i);
    CHECK(energy >= 10);
    CHECK(energy <= 1600);
  }
}

TEST(DeeperEntriesGetMoreEnergy) {
  Corpus corpus;
  const std::vector<uint8_t> first = TraceWith({70, 71});
  const std::vector<uint8_t> second = TraceWith({72, 73});
  corpus.Add(Bytes(10, 'a'), first.data(), 100, 1, "a");
  corpus.Add(Bytes(10, 'b'), second.data(), 100, 30, "b");
  CHECK(corpus.Energy(1) > corpus.Energy(0));
}

TEST(AveragesTrackAddedEntries) {
  Corpus corpus;
  const std::vector<uint8_t> trace = TraceWith({80, 81, 82, 83});
  corpus.Add(Bytes(5, 'a'), trace.data(), 200, 0, "a");
  corpus.Add(Bytes(5, 'b'), trace.data(), 400, 0, "b");
  CHECK_EQ(corpus.average_exec_us(), 300u);
  CHECK_EQ(corpus.average_bitmap_size(), 4u);
  CHECK_EQ(corpus.max_depth(), 0u);
}

TEST_MAIN("corpus")
