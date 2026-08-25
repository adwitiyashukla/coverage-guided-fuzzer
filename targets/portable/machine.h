#ifndef FUZZ_TARGETS_PORTABLE_MACHINE_H_
#define FUZZ_TARGETS_PORTABLE_MACHINE_H_

#include <cstddef>
#include <cstdint>

namespace machine {

struct Result {
  int32_t accumulator;
  uint32_t steps;
  bool halted;
};

bool Execute(const uint8_t* program, size_t size, Result* result);

}

#endif
