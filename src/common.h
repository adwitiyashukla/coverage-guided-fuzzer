#ifndef FUZZ_COMMON_H_
#define FUZZ_COMMON_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fuzz {

using Bytes = std::vector<uint8_t>;

enum class RunResult { kOk, kCrash, kTimeout, kOom, kError };

struct RunStatus {
  RunResult result = RunResult::kOk;
  int signal = 0;
  int exit_code = 0;
  uint64_t exec_us = 0;
};

[[noreturn]] void Fatal(const std::string& message);

std::string HumanCount(uint64_t value);
std::string HumanDuration(uint64_t micros);
uint64_t NowMicros();

}

#endif
