#include "corpus.h"

#include <algorithm>

namespace fuzz {

size_t Corpus::Add(Bytes data, const uint8_t* classified_trace, uint64_t exec_us, uint32_t depth,
                   std::string path) {
  CorpusEntry entry;
  entry.edges = TouchedIndices(classified_trace, kMapSize);
  entry.trace_hash = TraceHash(classified_trace, kMapSize);
  entry.exec_us = exec_us == 0 ? 1 : exec_us;
  entry.depth = depth;
  entry.path = std::move(path);
  total_bytes_ += data.size();
  entry.data = std::move(data);
  total_exec_us_ += entry.exec_us;
  total_edges_ += entry.edges.size();
  max_depth_ = std::max(max_depth_, depth);
  entries_.push_back(std::move(entry));
  const size_t index = entries_.size() - 1;
  UpdateTopRated(index);
  return index;
}

uint64_t Corpus::FavorFactor(const CorpusEntry& entry) const {
  return entry.exec_us * (entry.data.empty() ? 1 : entry.data.size());
}

void Corpus::UpdateTopRated(size_t index) {
  const CorpusEntry& entry = entries_[index];
  const uint64_t factor = FavorFactor(entry);
  for (uint32_t edge : entry.edges) {
    const int64_t current = top_rated_[edge];
    if (current >= 0 && FavorFactor(entries_[static_cast<size_t>(current)]) <= factor) {
      continue;
    }
    top_rated_[edge] = static_cast<int64_t>(index);
  }
}

void Corpus::Cull() {
  for (CorpusEntry& entry : entries_) {
    entry.favored = false;
  }
  favored_count_ = 0;
  std::vector<uint8_t> covered(kMapSize, 0);
  for (size_t edge = 0; edge < kMapSize; ++edge) {
    const int64_t candidate = top_rated_[edge];
    if (candidate < 0 || covered[edge] != 0) {
      continue;
    }
    CorpusEntry& entry = entries_[static_cast<size_t>(candidate)];
    if (!entry.favored) {
      entry.favored = true;
      ++favored_count_;
    }
    for (uint32_t touched : entry.edges) {
      covered[touched] = 1;
    }
  }
}

size_t Corpus::PickNext(Rng* rng) {
  const size_t count = entries_.size();
  for (size_t attempt = 0; attempt < count * 4 + 8; ++attempt) {
    const size_t index = cursor_ % count;
    cursor_ = cursor_ + 1;
    if (cursor_ >= count) {
      cursor_ = 0;
      ++cycles_;
    }
    const CorpusEntry& entry = entries_[index];
    if (favored_count_ > 0 && !entry.favored) {
      if (entry.times_fuzzed > 0) {
        if (!rng->OneIn(100)) {
          continue;
        }
      } else if (!rng->OneIn(4)) {
        continue;
      }
    }
    return index;
  }
  return rng->Below(static_cast<uint32_t>(count));
}

uint64_t Corpus::average_exec_us() const {
  if (entries_.empty()) {
    return 1;
  }
  const uint64_t average = total_exec_us_ / entries_.size();
  return average == 0 ? 1 : average;
}

uint64_t Corpus::average_bitmap_size() const {
  if (entries_.empty()) {
    return 1;
  }
  const uint64_t average = total_edges_ / entries_.size();
  return average == 0 ? 1 : average;
}

uint32_t Corpus::Energy(size_t index) const {
  const CorpusEntry& entry = entries_[index];
  const uint64_t average_time = average_exec_us();
  const uint64_t average_bits = average_bitmap_size();
  uint32_t score = 100;

  if (entry.exec_us * 10 > average_time * 10 * 4) {
    score = 10;
  } else if (entry.exec_us * 4 > average_time * 10) {
    score = 25;
  } else if (entry.exec_us * 2 > average_time * 10) {
    score = 50;
  } else if (entry.exec_us * 4 > average_time * 30) {
    score = 75;
  } else if (entry.exec_us * 4 < average_time) {
    score = 300;
  } else if (entry.exec_us * 3 < average_time) {
    score = 200;
  } else if (entry.exec_us * 2 < average_time) {
    score = 150;
  }

  const uint64_t bits = entry.edges.size();
  if (bits * 10 > average_bits * 30) {
    score = score * 3;
  } else if (bits * 10 > average_bits * 20) {
    score = score * 2;
  } else if (bits * 10 > average_bits * 15) {
    score = score * 3 / 2;
  } else if (bits * 10 < average_bits * 3) {
    score = score / 3;
  } else if (bits * 10 < average_bits * 5) {
    score = score / 2;
  } else if (bits * 10 < average_bits * 7) {
    score = score * 3 / 4;
  }

  if (entry.depth <= 3) {
    score = score * 1;
  } else if (entry.depth <= 7) {
    score = score * 2;
  } else if (entry.depth <= 13) {
    score = score * 3;
  } else if (entry.depth <= 25) {
    score = score * 4;
  } else {
    score = score * 5;
  }

  if (entry.favored) {
    score = score * 2;
  }
  if (entry.handicap > 0) {
    score = score / (entry.handicap + 1);
  }
  if (score < 10) {
    score = 10;
  }
  if (score > 1600) {
    score = 1600;
  }
  return score;
}

}
