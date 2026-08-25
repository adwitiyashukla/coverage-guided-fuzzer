#include "rng.h"

#include <vector>

#include "check.h"

using namespace fuzz;

TEST(SameSeedGivesSameSequence) {
  Rng first(1234);
  Rng second(1234);
  for (int i = 0; i < 64; ++i) {
    CHECK_EQ(first.Next(), second.Next());
  }
}

TEST(DifferentSeedsDiverge) {
  Rng first(1);
  Rng second(2);
  bool differs = false;
  for (int i = 0; i < 32; ++i) {
    if (first.Next() != second.Next()) {
      differs = true;
    }
  }
  CHECK(differs);
}

TEST(BelowStaysInRange) {
  Rng rng(99);
  for (int i = 0; i < 5000; ++i) {
    const uint32_t value = rng.Below(17);
    CHECK(value < 17);
  }
  CHECK_EQ(rng.Below(0), 0u);
  CHECK_EQ(rng.Below(1), 0u);
}

TEST(BetweenIsInclusive) {
  Rng rng(7);
  bool saw_low = false;
  bool saw_high = false;
  for (int i = 0; i < 5000; ++i) {
    const uint32_t value = rng.Between(3, 6);
    CHECK(value >= 3 && value <= 6);
    saw_low = saw_low || value == 3;
    saw_high = saw_high || value == 6;
  }
  CHECK(saw_low);
  CHECK(saw_high);
}

TEST(OneInIsAlwaysTrueForOne) {
  Rng rng(5);
  for (int i = 0; i < 100; ++i) {
    CHECK(rng.OneIn(1));
  }
}

TEST(BelowCoversEveryBucket) {
  Rng rng(31337);
  std::vector<int> counts(8, 0);
  for (int i = 0; i < 20000; ++i) {
    ++counts[rng.Below(8)];
  }
  for (int count : counts) {
    CHECK(count > 1000);
  }
}

TEST(ReseedRestartsSequence) {
  Rng rng(42);
  const uint64_t first = rng.Next();
  rng.Reseed(42);
  CHECK_EQ(rng.Next(), first);
  CHECK_EQ(rng.Seed(), 42u);
}

TEST_MAIN("rng")
