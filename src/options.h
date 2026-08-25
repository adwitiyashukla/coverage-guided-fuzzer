#ifndef FUZZ_OPTIONS_H_
#define FUZZ_OPTIONS_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fuzz {

struct Options {
  std::string command = "fuzz";
  std::vector<std::string> positional;
  std::string output_dir = "findings";
  std::string dictionary_path;
  std::string stats_csv;
  size_t max_len = 4096;
  uint64_t timeout_ms = 1000;
  uint64_t rss_limit_mb = 2048;
  uint64_t seed = 0;
  uint64_t max_runs = 0;
  uint64_t max_time_s = 0;
  uint32_t workers = 1;
  uint32_t persist = 1;
  uint32_t status_interval_ms = 1000;
  uint32_t trim_limit = 16;
  bool use_fork = true;
  bool deterministic = true;
  bool use_cmplog = true;
  bool quiet = false;
  bool print_final_stats = true;
  bool exit_on_crash = false;
  bool require_crash = false;
  bool help = false;
};

bool ParseOptions(int argc, char** argv, Options* options, std::string* error);
std::string UsageText(const std::string& program);

}

#endif
