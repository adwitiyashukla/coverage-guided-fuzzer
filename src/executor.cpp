#include "executor.h"

#include <algorithm>

#include "coverage.h"
#include "crash.h"
#include "fork_executor.h"
#include "fuzz/target.h"

namespace fuzz {

InProcessExecutor::InProcessExecutor(size_t max_len, uint64_t timeout_ms, bool watchdog)
    : max_len_(max_len), timeout_ms_(timeout_ms), watchdog_(watchdog) {}

InProcessExecutor::~InProcessExecutor() {
  Shutdown();
}

bool InProcessExecutor::Start(std::string* error) {
  (void)error;
  InstallCrashHandlers();
  if (watchdog_ && timeout_ms_ > 0) {
    StartWatchdog(timeout_ms_);
  }
  started_ = true;
  return true;
}

RunStatus InProcessExecutor::Run(const uint8_t* data, size_t size) {
  RunStatus status;
  const size_t length = std::min(size, max_len_);
  Coverage& coverage = Coverage::Get();
  coverage.Reset();
  if (journal_ != nullptr) {
    journal_->Record(data, length);
  }
  SetCurrentInput(data, length);
  BeginTimedExecution();
  const uint64_t start = NowMicros();
  FuzzTestOneInput(data, length);
  status.exec_us = NowMicros() - start;
  EndTimedExecution();
  coverage.Collect();
  ClearCurrentInput();
  ++executions_;
  return status;
}

uint8_t* InProcessExecutor::trace() {
  return Coverage::Get().trace();
}

void InProcessExecutor::Shutdown() {
  if (!started_) {
    return;
  }
  StopWatchdog();
  started_ = false;
}

std::unique_ptr<Executor> CreateExecutor(const Options& options, bool silence_target,
                                         std::string* error) {
  if (options.use_fork && ForkExecutorAvailable()) {
    auto executor = MakeForkExecutor(options, silence_target);
    if (executor->Start(error)) {
      return executor;
    }
    return nullptr;
  }
  auto executor = std::make_unique<InProcessExecutor>(options.max_len, options.timeout_ms, true);
  if (!executor->Start(error)) {
    return nullptr;
  }
  return executor;
}

}
