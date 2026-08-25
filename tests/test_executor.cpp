#include "executor.h"

#include <cstring>
#include <string>
#include <vector>

#include "bitmap.h"
#include "check.h"
#include "coverage.h"
#include "options.h"

using namespace fuzz;

extern "C" uint64_t StubCallCount();
extern "C" void StubReset();

namespace {

Bytes Make(const std::string& text) {
  return Bytes(text.begin(), text.end());
}

Options BaseOptions() {
  Options options;
  options.max_len = 4096;
  options.timeout_ms = 500;
  options.use_fork = false;
  options.persist = 1;
  return options;
}

}

TEST(InProcessRunProducesCoverage) {
  Options options = BaseOptions();
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  const Bytes input = Make("boom");
  const RunStatus status = executor.Run(input.data(), input.size());
  CHECK(status.result == RunResult::kOk);
  uint8_t* trace = executor.trace();
  ClassifyCounts(trace, kMapSize);
  CHECK(CountNonZero(trace, kMapSize) > 0);
  CHECK_EQ(executor.executions(), 1u);
  executor.Shutdown();
}

TEST(InProcessTraceIsClearedBetweenRuns) {
  Options options = BaseOptions();
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  const Bytes deep = Make("boom");
  executor.Run(deep.data(), deep.size());
  std::vector<uint8_t> first(executor.trace(), executor.trace() + kMapSize);
  const Bytes shallow = Make("z");
  executor.Run(shallow.data(), shallow.size());
  std::vector<uint8_t> second(executor.trace(), executor.trace() + kMapSize);
  CHECK(first != second);
  CHECK(CountNonZero(second.data(), kMapSize) < CountNonZero(first.data(), kMapSize));
  executor.Shutdown();
}

TEST(DifferentInputsGiveDifferentCoverage) {
  std::string error;
  InProcessExecutor executor(4096, 0, false);
  CHECK(executor.Start(&error));
  const Bytes shallow = Make("b");
  executor.Run(shallow.data(), shallow.size());
  const uint32_t shallow_edges = CountNonZero(executor.trace(), kMapSize);
  const Bytes deep = Make("boom");
  executor.Run(deep.data(), deep.size());
  const uint32_t deep_edges = CountNonZero(executor.trace(), kMapSize);
  CHECK(deep_edges > shallow_edges);
  executor.Shutdown();
}

TEST(ExecutionCounterAdvances) {
  std::string error;
  InProcessExecutor executor(4096, 0, false);
  CHECK(executor.Start(&error));
  StubReset();
  const Bytes input = Make("count me");
  for (int i = 0; i < 25; ++i) {
    executor.Run(input.data(), input.size());
  }
  CHECK_EQ(executor.executions(), 25u);
  CHECK_EQ(StubCallCount(), 25u);
  executor.Shutdown();
}

#if !defined(_WIN32)

TEST(ForkExecutorReportsCleanRun) {
  Options options = BaseOptions();
  options.use_fork = true;
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  CHECK(executor != nullptr);
  const Bytes input = Make("ordinary input");
  const RunStatus status = executor->Run(input.data(), input.size());
  CHECK(status.result == RunResult::kOk);
  uint8_t* trace = executor->trace();
  ClassifyCounts(trace, kMapSize);
  CHECK(CountNonZero(trace, kMapSize) > 0);
  executor->Shutdown();
}

TEST(ForkExecutorDetectsCrash) {
  Options options = BaseOptions();
  options.use_fork = true;
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  CHECK(executor != nullptr);
  const Bytes input = Make("CRASH!now");
  const RunStatus status = executor->Run(input.data(), input.size());
  CHECK(status.result == RunResult::kCrash);
  const Bytes clean = Make("still alive");
  CHECK(executor->Run(clean.data(), clean.size()).result == RunResult::kOk);
  executor->Shutdown();
}

TEST(ForkExecutorDetectsTimeout) {
  Options options = BaseOptions();
  options.use_fork = true;
  options.timeout_ms = 200;
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  CHECK(executor != nullptr);
  const Bytes input = Make("hang!!");
  const RunStatus status = executor->Run(input.data(), input.size());
  CHECK(status.result == RunResult::kTimeout);
  const Bytes clean = Make("still alive");
  CHECK(executor->Run(clean.data(), clean.size()).result == RunResult::kOk);
  executor->Shutdown();
}

TEST(PersistentModeRunsManyInputs) {
  Options options = BaseOptions();
  options.use_fork = true;
  options.persist = 16;
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  CHECK(executor != nullptr);
  CHECK(executor->name().find("persistent") != std::string::npos);
  for (int i = 0; i < 100; ++i) {
    const Bytes input = Make("payload " + std::to_string(i));
    const RunStatus status = executor->Run(input.data(), input.size());
    CHECK(status.result == RunResult::kOk);
  }
  CHECK_EQ(executor->executions(), 100u);
  executor->Shutdown();
}

TEST(PersistentModeRecoversFromCrash) {
  Options options = BaseOptions();
  options.use_fork = true;
  options.persist = 32;
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  CHECK(executor != nullptr);
  const Bytes crash = Make("CRASH!");
  CHECK(executor->Run(crash.data(), crash.size()).result == RunResult::kCrash);
  const Bytes clean = Make("fine again");
  for (int i = 0; i < 10; ++i) {
    CHECK(executor->Run(clean.data(), clean.size()).result == RunResult::kOk);
  }
  executor->Shutdown();
}

TEST(ForkCoverageMatchesInProcessCoverage) {
  Options options = BaseOptions();
  options.use_fork = true;
  std::string error;
  auto forked = CreateExecutor(options, true, &error);
  CHECK(forked != nullptr);
  const Bytes input = Make("boom and more");
  forked->Run(input.data(), input.size());
  std::vector<uint8_t> fork_trace(forked->trace(), forked->trace() + kMapSize);
  ClassifyCounts(fork_trace.data(), kMapSize);
  forked->Shutdown();

  InProcessExecutor direct(options.max_len, 0, false);
  CHECK(direct.Start(&error));
  direct.Run(input.data(), input.size());
  std::vector<uint8_t> direct_trace(direct.trace(), direct.trace() + kMapSize);
  ClassifyCounts(direct_trace.data(), kMapSize);
  direct.Shutdown();

  CHECK(fork_trace == direct_trace);
}

#endif

TEST_MAIN("executor")
