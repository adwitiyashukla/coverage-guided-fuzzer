#include "common.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>

namespace fuzz {

void Fatal(const std::string& message) {
  std::fprintf(stderr, "fatal: %s\n", message.c_str());
  std::fflush(stderr);
  std::exit(2);
}

std::string HumanCount(uint64_t value) {
  char buffer[64];
  if (value < 1000) {
    std::snprintf(buffer, sizeof(buffer), "%llu", static_cast<unsigned long long>(value));
  } else if (value < 1000ULL * 1000) {
    std::snprintf(buffer, sizeof(buffer), "%.1fk", static_cast<double>(value) / 1000.0);
  } else if (value < 1000ULL * 1000 * 1000) {
    std::snprintf(buffer, sizeof(buffer), "%.2fM", static_cast<double>(value) / 1e6);
  } else {
    std::snprintf(buffer, sizeof(buffer), "%.2fG", static_cast<double>(value) / 1e9);
  }
  return std::string(buffer);
}

std::string HumanDuration(uint64_t micros) {
  char buffer[64];
  uint64_t seconds = micros / 1000000ULL;
  if (seconds < 60) {
    std::snprintf(buffer, sizeof(buffer), "%llus", static_cast<unsigned long long>(seconds));
  } else if (seconds < 3600) {
    std::snprintf(buffer, sizeof(buffer), "%llum %llus",
                  static_cast<unsigned long long>(seconds / 60),
                  static_cast<unsigned long long>(seconds % 60));
  } else {
    std::snprintf(buffer, sizeof(buffer), "%lluh %llum",
                  static_cast<unsigned long long>(seconds / 3600),
                  static_cast<unsigned long long>((seconds % 3600) / 60));
  }
  return std::string(buffer);
}

uint64_t NowMicros() {
  auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

}
