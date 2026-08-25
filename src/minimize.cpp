#include "minimize.h"

#include <algorithm>

#include "bitmap.h"
#include "fs.h"

namespace fuzz {
namespace {

bool Reproduces(Executor* executor, const Bytes& data, uint64_t* executions) {
  const RunStatus status = executor->Run(data.data(), data.size());
  ++(*executions);
  return status.result == RunResult::kCrash || status.result == RunResult::kTimeout;
}

}

InputMinimizeResult MinimizeInput(Executor* executor, const Bytes& input, uint32_t max_rounds) {
  InputMinimizeResult result;
  result.original_size = input.size();
  result.data = input;
  if (!Reproduces(executor, input, &result.executions)) {
    return result;
  }
  result.reproduced = true;

  size_t step = std::max<size_t>(1, result.data.size() / 4);
  uint32_t rounds = 0;
  while (step >= 1 && rounds < max_rounds) {
    bool changed = false;
    size_t position = 0;
    while (position + step <= result.data.size() && rounds < max_rounds) {
      Bytes trial;
      trial.reserve(result.data.size() - step);
      trial.insert(trial.end(), result.data.begin(),
                   result.data.begin() + static_cast<long>(position));
      trial.insert(trial.end(), result.data.begin() + static_cast<long>(position + step),
                   result.data.end());
      ++rounds;
      if (!trial.empty() && Reproduces(executor, trial, &result.executions)) {
        result.data = std::move(trial);
        changed = true;
      } else {
        position += step;
      }
    }
    if (!changed && step == 1) {
      break;
    }
    if (step == 1) {
      continue;
    }
    step /= 2;
  }

  for (size_t i = 0; i < result.data.size() && rounds < max_rounds; ++i) {
    if (result.data[i] == '0') {
      continue;
    }
    Bytes trial = result.data;
    trial[i] = '0';
    ++rounds;
    if (Reproduces(executor, trial, &result.executions)) {
      result.data = std::move(trial);
    }
  }
  return result;
}

CorpusMinimizeResult MinimizeCorpus(Executor* executor, const std::vector<std::string>& files,
                                    size_t max_len) {
  CorpusMinimizeResult result;
  struct Candidate {
    std::string path;
    std::vector<uint32_t> edges;
    uint64_t weight;
  };
  std::vector<Candidate> candidates;
  for (const std::string& file : files) {
    Bytes data;
    if (!ReadFileBytes(file, &data)) {
      continue;
    }
    if (data.size() > max_len) {
      data.resize(max_len);
    }
    const RunStatus status = executor->Run(data.data(), data.size());
    ++result.executions;
    ++result.considered;
    if (status.result != RunResult::kOk) {
      continue;
    }
    uint8_t* trace = executor->trace();
    ClassifyCounts(trace, kMapSize);
    Candidate candidate;
    candidate.path = file;
    candidate.edges = TouchedIndices(trace, kMapSize);
    candidate.weight = (status.exec_us == 0 ? 1 : status.exec_us) *
                       (data.empty() ? 1 : static_cast<uint64_t>(data.size()));
    if (candidate.edges.empty()) {
      continue;
    }
    candidates.push_back(std::move(candidate));
  }

  std::vector<int64_t> top_rated(kMapSize, -1);
  for (size_t i = 0; i < candidates.size(); ++i) {
    for (uint32_t edge : candidates[i].edges) {
      const int64_t current = top_rated[edge];
      if (current >= 0 && candidates[static_cast<size_t>(current)].weight <= candidates[i].weight) {
        continue;
      }
      top_rated[edge] = static_cast<int64_t>(i);
    }
  }

  std::vector<uint8_t> covered(kMapSize, 0);
  std::vector<uint8_t> chosen(candidates.size(), 0);
  for (size_t edge = 0; edge < kMapSize; ++edge) {
    const int64_t candidate = top_rated[edge];
    if (candidate < 0 || covered[edge] != 0) {
      continue;
    }
    const size_t index = static_cast<size_t>(candidate);
    if (chosen[index] == 0) {
      chosen[index] = 1;
      result.kept.push_back(candidates[index].path);
    }
    for (uint32_t touched : candidates[index].edges) {
      covered[touched] = 1;
    }
  }
  result.edges = CountNonZero(covered.data(), kMapSize);
  std::sort(result.kept.begin(), result.kept.end());
  return result;
}

}
