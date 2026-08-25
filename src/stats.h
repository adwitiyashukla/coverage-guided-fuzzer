#ifndef FUZZ_STATS_H_
#define FUZZ_STATS_H_

#include <cstdint>
#include <string>

namespace fuzz {

struct Stats {
  uint64_t execs = 0;
  uint64_t start_us = 0;
  uint64_t crashes = 0;
  uint64_t unique_crashes = 0;
  uint64_t hangs = 0;
  uint64_t unique_hangs = 0;
  uint64_t corpus_count = 0;
  uint64_t favored = 0;
  uint64_t edges = 0;
  uint64_t last_new_us = 0;
  uint64_t cycles = 0;
  uint64_t tokens = 0;
  uint64_t i2s_hits = 0;
  uint64_t trimmed_bytes = 0;
  std::string stage = "init";

  double ExecutionsPerSecond() const;
  uint64_t ElapsedMicros() const;
};

class StatusView {
 public:
  StatusView(bool enabled, uint32_t interval_ms, const std::string& csv_path);

  void MaybeRender(const Stats& stats, bool force);
  void Finish(const Stats& stats, const std::string& backend, const std::string& executor);

 private:
  void WriteCsvHeader();

  bool enabled_;
  uint32_t interval_ms_;
  std::string csv_path_;
  uint64_t last_render_us_ = 0;
  bool header_written_ = false;
  size_t last_width_ = 0;
};

}

#endif
