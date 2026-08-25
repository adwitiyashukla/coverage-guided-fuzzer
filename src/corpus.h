#ifndef FUZZ_CORPUS_H_
#define FUZZ_CORPUS_H_

#include <cstdint>
#include <string>
#include <vector>

#include "bitmap.h"
#include "common.h"
#include "rng.h"

namespace fuzz {

struct CorpusEntry {
  Bytes data;
  std::string path;
  std::vector<uint32_t> edges;
  uint64_t exec_us = 0;
  uint64_t trace_hash = 0;
  uint32_t depth = 0;
  uint32_t times_fuzzed = 0;
  uint32_t handicap = 0;
  bool favored = false;
  bool deterministic_done = false;
};

class Corpus {
 public:
  size_t size() const { return entries_.size(); }
  bool empty() const { return entries_.empty(); }
  CorpusEntry& at(size_t index) { return entries_[index]; }
  const CorpusEntry& at(size_t index) const { return entries_[index]; }

  size_t Add(Bytes data, const uint8_t* classified_trace, uint64_t exec_us, uint32_t depth,
             std::string path);
  void Cull();
  size_t PickNext(Rng* rng);
  uint32_t Energy(size_t index) const;
  size_t favored_count() const { return favored_count_; }
  uint64_t average_exec_us() const;
  uint64_t average_bitmap_size() const;
  uint64_t total_bytes() const { return total_bytes_; }
  uint32_t max_depth() const { return max_depth_; }
  uint64_t cycles() const { return cycles_; }

 private:
  void UpdateTopRated(size_t index);
  uint64_t FavorFactor(const CorpusEntry& entry) const;

  std::vector<CorpusEntry> entries_;
  std::vector<int64_t> top_rated_ = std::vector<int64_t>(kMapSize, -1);
  size_t cursor_ = 0;
  size_t favored_count_ = 0;
  uint64_t total_exec_us_ = 0;
  uint64_t total_edges_ = 0;
  uint64_t total_bytes_ = 0;
  uint32_t max_depth_ = 0;
  uint64_t cycles_ = 0;
};

}

#endif
