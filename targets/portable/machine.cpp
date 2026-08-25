#include "machine.h"

#include "fuzz/target.h"

namespace machine {
namespace {

constexpr size_t kStackCapacity = 16;

}

bool Execute(const uint8_t* program, size_t size, Result* result) {
  int32_t stack[kStackCapacity];
  size_t depth = 0;
  result->accumulator = 0;
  result->steps = 0;
  result->halted = false;
  if (size < 4) {
    return false;
  }
  if (program[0] != 'V' || program[1] != 'M') {
    return false;
  }
  FUZZ_COVER(61);
  size_t position = 2;
  while (position < size) {
    const uint8_t opcode = program[position++];
    ++result->steps;
    switch (opcode) {
      case 'p': {
        FUZZ_COVER(62);
        if (position >= size) {
          return false;
        }
        stack[depth] = static_cast<int32_t>(program[position++]);
        ++depth;
        break;
      }
      case 'a': {
        FUZZ_COVER(63);
        if (depth < 2) {
          return false;
        }
        const int32_t right = stack[--depth];
        const int32_t left = stack[--depth];
        stack[depth++] = left + right;
        break;
      }
      case 'm': {
        FUZZ_COVER(64);
        if (depth < 2) {
          return false;
        }
        const int32_t right = stack[--depth];
        const int32_t left = stack[--depth];
        stack[depth++] = left * right;
        break;
      }
      case 'd': {
        FUZZ_COVER(65);
        if (depth < 1) {
          return false;
        }
        --depth;
        break;
      }
      case 'h': {
        FUZZ_COVER(66);
        result->halted = true;
        if (depth > 0) {
          result->accumulator = stack[depth - 1];
        }
        return true;
      }
      default:
        FUZZ_COVER(67);
        return false;
    }
  }
  return false;
}

}
