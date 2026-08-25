#include "fuzzer.h"

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>

#include "cmplog.h"
#include "coverage.h"
#include "crash.h"
#include "fs.h"

namespace fuzz {
namespace {

constexpr size_t kDeterministicMaxLength = 512;
constexpr size_t kInputToStateLimit = 64;
constexpr uint64_t kSyncIntervalUs = 20ULL * 1000000ULL;

std::atomic<bool> g_stop{false};

void InterruptHandler(int signal_number) {
  (void)signal_number;
  g_stop.store(true, std::memory_order_relaxed);
}

std::string PadNumber(uint64_t value, int width) {
  std::string text = std::to_string(value);
  while (static_cast<int>(text.size()) < width) {
    text.insert(text.begin(), '0');
  }
  return text;
}

}

void RequestStop() {
  g_stop.store(true, std::memory_order_relaxed);
}

bool StopRequested() {
  return g_stop.load(std::memory_order_relaxed);
}

void InstallInterruptHandler() {
  signal(SIGINT, InterruptHandler);
}

Fuzzer::Fuzzer(const Options& options, Executor* executor, uint32_t worker_id)
    : options_(options),
      executor_(executor),
      worker_id_(worker_id),
      rng_(options.seed + worker_id * 0x9e3779b9ULL),
      mutator_(&rng_, &dictionary_, options.max_len),
      status_(!options.quiet && worker_id == 0, options.status_interval_ms,
              worker_id == 0 ? options.stats_csv : std::string()),
      virgin_(kMapSize, 0xff),
      virgin_crash_(kMapSize, 0xff),
      virgin_hang_(kMapSize, 0xff) {}

bool Fuzzer::Prepare(std::string* error) {
  output_dir_ = options_.output_dir;
  if (worker_id_ > 0) {
    output_dir_ = JoinPath(output_dir_, "w" + std::to_string(worker_id_));
  }
  queue_dir_ = JoinPath(output_dir_, "queue");
  crash_dir_ = JoinPath(output_dir_, "crashes");
  hang_dir_ = JoinPath(output_dir_, "hangs");
  if (!EnsureDirectory(queue_dir_) || !EnsureDirectory(crash_dir_) || !EnsureDirectory(hang_dir_)) {
    *error = "cannot create output directories under " + output_dir_;
    return false;
  }
  SetArtifactDirectory(crash_dir_);
  const std::string journal_path = JoinPath(output_dir_, "current_input.bin");
  Bytes recovered;
  if (InputJournal::Recover(journal_path, options_.max_len, &recovered) &&
      !PathExists(JoinPath(crash_dir_, "crash-" + HexDigest(recovered) + ".bin"))) {
    const std::string name = "id_" + PadNumber(crash_id_++, 6) + "_recovered.bin";
    if (WriteFileBytes(JoinPath(crash_dir_, name), recovered)) {
      ++recovered_crashes_;
      std::fprintf(stderr,
                   "recovered the input from a previous run that ended abruptly, saved %zu bytes "
                   "to %s\n",
                   recovered.size(), name.c_str());
    }
  }
  journal_.Open(journal_path, options_.max_len);
  executor_->SetJournal(&journal_);
  if (!options_.dictionary_path.empty()) {
    if (!dictionary_.LoadFile(options_.dictionary_path, error)) {
      return false;
    }
  }
  if (options_.workers > 1) {
    for (uint32_t id = 0; id < options_.workers; ++id) {
      if (id == worker_id_) {
        continue;
      }
      const std::string peer =
          id == 0 ? JoinPath(options_.output_dir, "queue")
                  : JoinPath(JoinPath(options_.output_dir, "w" + std::to_string(id)), "queue");
      sync_dirs_.push_back(peer);
    }
  }
  return true;
}

bool Fuzzer::LoadSeeds(const std::vector<std::string>& paths, std::string* error) {
  std::vector<std::string> files;
  for (const std::string& path : paths) {
    if (IsDirectory(path)) {
      const std::vector<std::string> listed = ListFilesSorted(path);
      files.insert(files.end(), listed.begin(), listed.end());
    } else if (PathExists(path)) {
      files.push_back(path);
    } else {
      *error = "input path does not exist: " + path;
      return false;
    }
  }
  for (const std::string& file : files) {
    Bytes data;
    if (!ReadFileBytes(file, &data)) {
      continue;
    }
    if (data.size() > options_.max_len) {
      data.resize(options_.max_len);
    }
    Evaluate(data, 0);
  }
  if (corpus_.empty()) {
    Bytes fallback = {'0'};
    Evaluate(fallback, 0);
  }
  if (corpus_.empty()) {
    *error = "no seed produced coverage, the target may not be instrumented";
    return false;
  }
  return true;
}

uint32_t Fuzzer::CoveredEdges() const {
  return CountCoveredEdges(virgin_.data(), kMapSize);
}

std::string Fuzzer::NextQueuePath(size_t index) const {
  return JoinPath(queue_dir_, "id_" + PadNumber(index, 6) + ".bin");
}

size_t Fuzzer::AddToCorpus(const Bytes& data, const uint8_t* trace, uint64_t exec_us,
                           uint32_t depth) {
  const size_t index = corpus_.size();
  const std::string path = NextQueuePath(index);
  WriteFileBytes(path, data);
  corpus_.Add(data, trace, exec_us, depth, path);
  stats_.corpus_count = corpus_.size();
  stats_.edges = CoveredEdges();
  stats_.last_new_us = NowMicros();
  return index;
}

bool Fuzzer::Evaluate(const Bytes& candidate, uint32_t depth) {
  if (candidate.size() > options_.max_len) {
    return false;
  }
  const RunStatus status = executor_->Run(candidate.data(), candidate.size());
  ++stats_.execs;
  uint8_t* trace = executor_->trace();
  ClassifyCounts(trace, kMapSize);
  if (status.result == RunResult::kCrash) {
    HandleCrash(candidate, status, trace);
    return false;
  }
  if (status.result == RunResult::kTimeout) {
    HandleHang(candidate, status, trace);
    return false;
  }
  if (status.result != RunResult::kOk) {
    return false;
  }
  const NewBits bits = ScanNewBits(trace, virgin_.data(), kMapSize);
  if (bits == NewBits::kNone) {
    return false;
  }
  AddToCorpus(candidate, trace, status.exec_us, depth);
  return true;
}

void Fuzzer::HandleCrash(const Bytes& input, const RunStatus& status, const uint8_t* trace) {
  ++stats_.crashes;
  std::vector<uint8_t> copy(trace, trace + kMapSize);
  if (ScanNewBits(copy.data(), virgin_crash_.data(), kMapSize) == NewBits::kNone) {
    return;
  }
  ++stats_.unique_crashes;
  const std::string name = "id_" + PadNumber(crash_id_++, 6) + "_sig_" +
                           std::to_string(status.signal) + "_exit_" +
                           std::to_string(status.exit_code) + ".bin";
  WriteFileBytes(JoinPath(crash_dir_, name), input);
  if (options_.exit_on_crash) {
    RequestStop();
  }
}

void Fuzzer::HandleHang(const Bytes& input, const RunStatus& status, const uint8_t* trace) {
  (void)status;
  ++stats_.hangs;
  std::vector<uint8_t> copy(trace, trace + kMapSize);
  if (ScanNewBits(copy.data(), virgin_hang_.data(), kMapSize) == NewBits::kNone) {
    return;
  }
  ++stats_.unique_hangs;
  const std::string name = "id_" + PadNumber(hang_id_++, 6) + ".bin";
  WriteFileBytes(JoinPath(hang_dir_, name), input);
}

void Fuzzer::Trim(size_t index) {
  Bytes data = corpus_.at(index).data;
  const uint64_t reference = corpus_.at(index).trace_hash;
  const size_t original_size = data.size();
  if (original_size < 16) {
    return;
  }
  size_t step = original_size / 16;
  if (step < 4) {
    step = 4;
  }
  uint32_t rounds = 0;
  while (step >= 4 && rounds < options_.trim_limit && !ShouldStop()) {
    size_t position = 0;
    while (position + step <= data.size() && data.size() > step) {
      Bytes trial;
      trial.reserve(data.size() - step);
      trial.insert(trial.end(), data.begin(), data.begin() + static_cast<long>(position));
      trial.insert(trial.end(), data.begin() + static_cast<long>(position + step), data.end());
      const RunStatus status = executor_->Run(trial.data(), trial.size());
      ++stats_.execs;
      ++rounds;
      uint8_t* trace = executor_->trace();
      ClassifyCounts(trace, kMapSize);
      if (status.result == RunResult::kOk && TraceHash(trace, kMapSize) == reference) {
        data = std::move(trial);
      } else {
        position += step;
      }
      if (rounds >= options_.trim_limit) {
        break;
      }
    }
    step /= 2;
  }
  if (data.size() < original_size) {
    stats_.trimmed_bytes += original_size - data.size();
    CorpusEntry& entry = corpus_.at(index);
    entry.data = data;
    WriteFileBytes(entry.path, data);
  }
}

void Fuzzer::CmpPass(const Bytes& base, uint32_t depth) {
  CmpLog& log = CmpLog::Get();
  log.Clear();
  log.Enable(true);
  executor_->Run(base.data(), base.size());
  ++stats_.execs;
  log.Enable(false);
  if (log.size() == 0) {
    return;
  }
  const size_t added = mutator_.HarvestTokens(log, &dictionary_);
  stats_.tokens = dictionary_.size();
  (void)added;
  std::vector<Bytes> candidates;
  mutator_.InputToState(base, log, &candidates, kInputToStateLimit);
  stats_.stage = "input-to-state";
  for (const Bytes& candidate : candidates) {
    if (ShouldStop()) {
      return;
    }
    if (Evaluate(candidate, depth)) {
      ++stats_.i2s_hits;
    }
  }
}

bool Fuzzer::ShouldStop() const {
  if (StopRequested()) {
    return true;
  }
  if (options_.max_runs > 0 && stats_.execs >= options_.max_runs) {
    return true;
  }
  if (options_.max_time_s > 0 && stats_.ElapsedMicros() >= options_.max_time_s * 1000000ULL) {
    return true;
  }
  return false;
}

void Fuzzer::SyncFromPeers() {
  if (sync_dirs_.empty()) {
    return;
  }
  const uint64_t now = NowMicros();
  if (now - last_sync_us_ < kSyncIntervalUs) {
    return;
  }
  last_sync_us_ = now;
  stats_.stage = "sync";
  for (const std::string& directory : sync_dirs_) {
    for (const std::string& file : ListFilesSorted(directory)) {
      if (std::find(imported_.begin(), imported_.end(), file) != imported_.end()) {
        continue;
      }
      imported_.push_back(file);
      Bytes data;
      if (!ReadFileBytes(file, &data) || data.empty()) {
        continue;
      }
      if (data.size() > options_.max_len) {
        data.resize(options_.max_len);
      }
      Evaluate(data, 0);
    }
  }
}

void Fuzzer::FuzzOne(size_t index) {
  const Bytes base = corpus_.at(index).data;
  const uint32_t depth = corpus_.at(index).depth + 1;
  const bool deterministic_pending = !corpus_.at(index).deterministic_done;

  if (corpus_.at(index).times_fuzzed == 0 && options_.trim_limit > 0) {
    stats_.stage = "trim";
    Trim(index);
  }

  if (options_.use_cmplog) {
    CmpPass(corpus_.at(index).data, depth);
  }

  if (options_.deterministic && deterministic_pending && base.size() <= kDeterministicMaxLength) {
    DeterministicStage stage(corpus_.at(index).data, &dictionary_);
    Bytes candidate;
    while (stage.Next(&candidate)) {
      stats_.stage = stage.stage_name();
      Evaluate(candidate, depth);
      if (ShouldStop()) {
        break;
      }
      status_.MaybeRender(stats_, false);
    }
  }
  corpus_.at(index).deterministic_done = true;

  const uint32_t energy = corpus_.Energy(index);
  const uint32_t rounds = std::max<uint32_t>(16, 64 * energy / 100);
  stats_.stage = "havoc";
  const Bytes current = corpus_.at(index).data;
  for (uint32_t round = 0; round < rounds; ++round) {
    if (ShouldStop()) {
      break;
    }
    Bytes candidate = current;
    const Bytes* splice_source = nullptr;
    Bytes other;
    if (corpus_.size() > 1 && rng_.OneIn(4)) {
      size_t pick = rng_.Below(static_cast<uint32_t>(corpus_.size()));
      if (pick == index) {
        pick = (pick + 1) % corpus_.size();
      }
      other = corpus_.at(pick).data;
      splice_source = &other;
    }
    mutator_.Havoc(&candidate, splice_source);
    Evaluate(candidate, depth);
    status_.MaybeRender(stats_, false);
  }

  if (corpus_.size() > 1 && !ShouldStop()) {
    stats_.stage = "splice";
    for (uint32_t round = 0; round < 16; ++round) {
      size_t pick = rng_.Below(static_cast<uint32_t>(corpus_.size()));
      if (pick == index) {
        continue;
      }
      Bytes candidate = current;
      if (!mutator_.Splice(&candidate, corpus_.at(pick).data)) {
        continue;
      }
      mutator_.Havoc(&candidate, nullptr);
      Evaluate(candidate, depth);
    }
  }

  ++corpus_.at(index).times_fuzzed;
}

void Fuzzer::Run() {
  stats_.start_us = NowMicros();
  stats_.corpus_count = corpus_.size();
  stats_.edges = CoveredEdges();
  stats_.tokens = dictionary_.size();
  last_sync_us_ = stats_.start_us;
  while (!ShouldStop()) {
    corpus_.Cull();
    stats_.favored = corpus_.favored_count();
    const size_t index = corpus_.PickNext(&rng_);
    FuzzOne(index);
    stats_.cycles = corpus_.cycles();
    stats_.corpus_count = corpus_.size();
    status_.MaybeRender(stats_, false);
    SyncFromPeers();
  }
  journal_.Clear();
  status_.MaybeRender(stats_, true);
  if (options_.print_final_stats && worker_id_ == 0) {
    status_.Finish(stats_, Coverage::Get().BackendName(), executor_->name());
  }
}

}
