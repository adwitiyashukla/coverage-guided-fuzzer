#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "bitmap.h"
#include "cmplog.h"
#include "common.h"
#include "dictionary.h"
#include "mutator.h"
#include "rng.h"

using namespace fuzz;

namespace {

uint64_t ParseCount(int argc, char** argv, uint64_t fallback) {
  if (argc < 2) {
    return fallback;
  }
  const long long value = std::atoll(argv[1]);
  return value > 0 ? static_cast<uint64_t>(value) : fallback;
}

void Report(const char* label, uint64_t operations, uint64_t micros) {
  const double seconds = static_cast<double>(micros) / 1e6;
  const double rate = seconds > 0 ? static_cast<double>(operations) / seconds : 0;
  std::printf("%-22s %10llu ops %8.3f s %12.0f ops/s\n", label,
              static_cast<unsigned long long>(operations), seconds, rate);
}

}

int main(int argc, char** argv) {
  const uint64_t rounds = ParseCount(argc, argv, 2000000);
  Rng rng(20260825);
  Dictionary dictionary;
  dictionary.Add(Bytes{'S', 'E', 'L', 'E', 'C', 'T'});
  dictionary.Add(Bytes{'{', '}'});
  Mutator mutator(&rng, &dictionary, 4096);

  Bytes input(256, 'a');
  Bytes splice(256, 'b');
  uint64_t start = NowMicros();
  for (uint64_t i = 0; i < rounds; ++i) {
    Bytes candidate = input;
    mutator.Havoc(&candidate, &splice);
  }
  Report("havoc", rounds, NowMicros() - start);

  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  for (uint64_t i = 0; i < 256; ++i) {
    log.Record(0x61616161u + i, 0xdeadbe00u + i, 4, true);
  }
  log.Enable(false);
  const uint64_t i2s_rounds = rounds / 100 + 1;
  start = NowMicros();
  uint64_t produced = 0;
  for (uint64_t i = 0; i < i2s_rounds; ++i) {
    std::vector<Bytes> candidates;
    produced += mutator.InputToState(input, log, &candidates, 64);
  }
  Report("input-to-state", i2s_rounds, NowMicros() - start);

  std::vector<uint8_t> trace(kMapSize, 0);
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  for (size_t i = 0; i < kMapSize; i += 37) {
    trace[i] = static_cast<uint8_t>(i % 200);
  }
  const uint64_t map_rounds = rounds / 20 + 1;
  start = NowMicros();
  for (uint64_t i = 0; i < map_rounds; ++i) {
    std::vector<uint8_t> copy = trace;
    ClassifyCounts(copy.data(), kMapSize);
    ScanNewBits(copy.data(), virgin.data(), kMapSize);
  }
  Report("classify and scan", map_rounds, NowMicros() - start);
  std::printf("input to state candidates %llu\n", static_cast<unsigned long long>(produced));
  return 0;
}
