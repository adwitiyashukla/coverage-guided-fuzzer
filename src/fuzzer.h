#ifndef FUZZ_FUZZER_H_
#define FUZZ_FUZZER_H_

#include <cstdint>
#include <string>
#include <vector>

#include "bitmap.h"
#include "common.h"
#include "corpus.h"
#include "dictionary.h"
#include "executor.h"
#include "journal.h"
#include "mutator.h"
#include "options.h"
#include "rng.h"
#include "stats.h"

namespace fuzz {

void RequestStop();
bool StopRequested();
void InstallInterruptHandler();

class Fuzzer {
 public:
  Fuzzer(const Options& options, Executor* executor, uint32_t worker_id);

  bool Prepare(std::string* error);
  bool LoadSeeds(const std::vector<std::string>& paths, std::string* error);
  void Run();

  bool Evaluate(const Bytes& candidate, uint32_t depth);
  const Stats& stats() const { return stats_; }
  Stats& stats() { return stats_; }
  Corpus& corpus() { return corpus_; }
  const Dictionary& dictionary() const { return dictionary_; }
  uint32_t CoveredEdges() const;
  std::string queue_directory() const { return queue_dir_; }

 private:
  void FuzzOne(size_t index);
  void CmpPass(const Bytes& base, uint32_t depth);
  void Trim(size_t index);
  size_t AddToCorpus(const Bytes& data, const uint8_t* trace, uint64_t exec_us, uint32_t depth);
  void HandleCrash(const Bytes& input, const RunStatus& status, const uint8_t* trace);
  void HandleHang(const Bytes& input, const RunStatus& status, const uint8_t* trace);
  bool ShouldStop() const;
  void SyncFromPeers();
  std::string NextQueuePath(size_t index) const;

  Options options_;
  Executor* executor_;
  uint32_t worker_id_;
  Rng rng_;
  Corpus corpus_;
  Dictionary dictionary_;
  Mutator mutator_;
  Stats stats_;
  StatusView status_;
  std::string output_dir_;
  std::string queue_dir_;
  std::string crash_dir_;
  std::string hang_dir_;
  std::vector<std::string> sync_dirs_;
  std::vector<std::string> imported_;
  uint64_t last_sync_us_ = 0;
  uint64_t crash_id_ = 0;
  uint64_t hang_id_ = 0;
  InputJournal journal_;
  uint64_t recovered_crashes_ = 0;
  std::vector<uint8_t> virgin_;
  std::vector<uint8_t> virgin_crash_;
  std::vector<uint8_t> virgin_hang_;
};

}

#endif
