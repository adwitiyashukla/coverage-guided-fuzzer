#ifndef FUZZ_MUTATOR_H_
#define FUZZ_MUTATOR_H_

#include <cstddef>
#include <string>
#include <vector>

#include "cmplog.h"
#include "common.h"
#include "dictionary.h"
#include "rng.h"

namespace fuzz {

constexpr int kArithMax = 35;

const std::vector<int8_t>& Interesting8();
const std::vector<int16_t>& Interesting16();
const std::vector<int32_t>& Interesting32();

class Mutator {
 public:
  Mutator(Rng* rng, const Dictionary* dictionary, size_t max_size);

  void Havoc(Bytes* input, const Bytes* splice_source);
  bool Splice(Bytes* input, const Bytes& other);
  size_t InputToState(const Bytes& input, const CmpLog& log, std::vector<Bytes>* out, size_t limit);
  size_t HarvestTokens(const CmpLog& log, Dictionary* dictionary);

  const std::string& last_op() const { return last_op_; }
  void set_max_size(size_t max_size) { max_size_ = max_size; }

 private:
  void ApplyOne(Bytes* input, const Bytes* splice_source);

  Rng* rng_;
  const Dictionary* dictionary_;
  size_t max_size_;
  std::string last_op_;
};

class DeterministicStage {
 public:
  DeterministicStage(const Bytes& base, const Dictionary* dictionary);

  bool Next(Bytes* out);
  uint64_t total() const { return total_; }
  uint64_t produced() const { return produced_; }
  const std::string& stage_name() const { return stage_name_; }

 private:
  bool Advance();
  uint64_t StageLength(int stage) const;
  bool Build(int stage, uint64_t index, Bytes* out);

  const Bytes base_;
  const Dictionary* dictionary_;
  int stage_ = 0;
  uint64_t index_ = 0;
  uint64_t total_ = 0;
  uint64_t produced_ = 0;
  std::string stage_name_;
};

}

#endif
