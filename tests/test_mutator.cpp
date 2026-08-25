#include "mutator.h"

#include <set>
#include <string>
#include <vector>

#include "check.h"
#include "cmplog.h"
#include "dictionary.h"
#include "rng.h"

using namespace fuzz;

namespace {

Bytes Make(const std::string& text) {
  return Bytes(text.begin(), text.end());
}

int CountDifferentBits(const Bytes& left, const Bytes& right) {
  int total = 0;
  for (size_t i = 0; i < left.size() && i < right.size(); ++i) {
    uint8_t difference = left[i] ^ right[i];
    while (difference != 0) {
      total += difference & 1;
      difference >>= 1;
    }
  }
  return total;
}

}

TEST(HavocRespectsMaximumSize) {
  Rng rng(1);
  Dictionary dictionary;
  Mutator mutator(&rng, &dictionary, 32);
  Bytes input = Make("seed input");
  for (int i = 0; i < 2000; ++i) {
    mutator.Havoc(&input, nullptr);
    CHECK(input.size() <= 32);
    CHECK(!input.empty());
  }
}

TEST(HavocIsReproducibleForOneSeed) {
  Dictionary dictionary;
  Bytes first = Make("abcdefgh");
  Bytes second = first;
  Rng left(4242);
  Rng right(4242);
  Mutator one(&left, &dictionary, 64);
  Mutator two(&right, &dictionary, 64);
  for (int i = 0; i < 200; ++i) {
    one.Havoc(&first, nullptr);
    two.Havoc(&second, nullptr);
  }
  CHECK(first == second);
}

TEST(HavocActuallyChangesInput) {
  Rng rng(9);
  Dictionary dictionary;
  Mutator mutator(&rng, &dictionary, 64);
  const Bytes original = Make("stable content here");
  int changed = 0;
  for (int i = 0; i < 200; ++i) {
    Bytes candidate = original;
    mutator.Havoc(&candidate, nullptr);
    if (candidate != original) {
      ++changed;
    }
  }
  CHECK(changed > 190);
}

TEST(DictionaryTokensReachTheOutput) {
  Rng rng(5);
  Dictionary dictionary;
  dictionary.Add(Make("MAGICWORD"));
  Mutator mutator(&rng, &dictionary, 128);
  bool found = false;
  for (int i = 0; i < 4000 && !found; ++i) {
    Bytes candidate = Make("0123456789abcdef");
    mutator.Havoc(&candidate, nullptr);
    const std::string text(candidate.begin(), candidate.end());
    found = text.find("MAGICWORD") != std::string::npos;
  }
  CHECK(found);
}

TEST(SpliceJoinsTwoInputs) {
  Rng rng(11);
  Dictionary dictionary;
  Mutator mutator(&rng, &dictionary, 128);
  Bytes left = Make("aaaaaaaaaaaaaaaa");
  const Bytes right = Make("bbbbbbbbbbbbbbbb");
  CHECK(mutator.Splice(&left, right));
  bool has_a = false;
  bool has_b = false;
  for (uint8_t byte : left) {
    has_a = has_a || byte == 'a';
    has_b = has_b || byte == 'b';
  }
  CHECK(has_a);
  CHECK(has_b);
}

TEST(SpliceRejectsIdenticalInputs) {
  Rng rng(12);
  Dictionary dictionary;
  Mutator mutator(&rng, &dictionary, 128);
  Bytes left = Make("same content");
  const Bytes right = Make("same content");
  CHECK(!mutator.Splice(&left, right));
}

TEST(InputToStateReplacesObservedOperand) {
  Rng rng(13);
  Dictionary dictionary;
  Mutator mutator(&rng, &dictionary, 128);
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  log.Record(0x41414141u, 0xdeadbeefu, 4, true);
  log.Enable(false);
  const Bytes input = Make("xxAAAAyy");
  std::vector<Bytes> candidates;
  const size_t produced = mutator.InputToState(input, log, &candidates, 16);
  CHECK(produced > 0);
  bool patched = false;
  for (const Bytes& candidate : candidates) {
    if (candidate.size() != input.size()) {
      continue;
    }
    if (candidate[2] == 0xef && candidate[3] == 0xbe && candidate[4] == 0xad &&
        candidate[5] == 0xde) {
      patched = true;
    }
  }
  CHECK(patched);
}

TEST(HarvestTokensCollectsConstantOperands) {
  Dictionary dictionary;
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  log.Record(1, 0xcafebabeu, 4, true);
  log.Record(2, 3, 4, false);
  log.Enable(false);
  Rng rng(1);
  Mutator mutator(&rng, &dictionary, 64);
  const size_t added = mutator.HarvestTokens(log, &dictionary);
  CHECK(added >= 1);
  bool found = false;
  for (size_t i = 0; i < dictionary.size(); ++i) {
    const Bytes& token = dictionary.at(i);
    if (token.size() == 4 && token[0] == 0xbe && token[1] == 0xba && token[2] == 0xfe &&
        token[3] == 0xca) {
      found = true;
    }
  }
  CHECK(found);
}

TEST(DeterministicBitflipFlipsOneBit) {
  Dictionary dictionary;
  const Bytes base = Make("abcd");
  DeterministicStage stage(base, &dictionary);
  CHECK(stage.total() > 0);
  Bytes candidate;
  CHECK(stage.Next(&candidate));
  CHECK_EQ(candidate.size(), base.size());
  CHECK_EQ(CountDifferentBits(base, candidate), 1);
}

TEST(DeterministicStageProducesDistinctVariants) {
  Dictionary dictionary;
  const Bytes base = Make("abcd");
  DeterministicStage stage(base, &dictionary);
  std::set<std::string> seen;
  Bytes candidate;
  int produced = 0;
  while (stage.Next(&candidate) && produced < 500) {
    seen.insert(std::string(candidate.begin(), candidate.end()));
    ++produced;
  }
  CHECK(produced > 0);
  CHECK(seen.size() > 40);
}

TEST(DeterministicStageTerminates) {
  Dictionary dictionary;
  dictionary.Add(Make("tok"));
  const Bytes base = Make("ab");
  DeterministicStage stage(base, &dictionary);
  Bytes candidate;
  uint64_t produced = 0;
  while (stage.Next(&candidate)) {
    ++produced;
    CHECK(produced <= stage.total());
  }
  CHECK(produced > 0);
}

TEST_MAIN("mutator")
