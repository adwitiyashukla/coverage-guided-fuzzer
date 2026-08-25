#ifndef FUZZ_MINIMIZE_H_
#define FUZZ_MINIMIZE_H_

#include <string>
#include <vector>

#include "common.h"
#include "executor.h"

namespace fuzz {

struct InputMinimizeResult {
  Bytes data;
  size_t original_size = 0;
  uint64_t executions = 0;
  bool reproduced = false;
};

struct CorpusMinimizeResult {
  std::vector<std::string> kept;
  size_t considered = 0;
  uint32_t edges = 0;
  uint64_t executions = 0;
};

InputMinimizeResult MinimizeInput(Executor* executor, const Bytes& input, uint32_t max_rounds);
CorpusMinimizeResult MinimizeCorpus(Executor* executor, const std::vector<std::string>& files,
                                    size_t max_len);

}

#endif
