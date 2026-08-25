#include "minimize.h"

#include <string>
#include <vector>

#include "check.h"
#include "executor.h"
#include "fs.h"
#include "options.h"
#include "subprocess_executor.h"

using namespace fuzz;

namespace {

Bytes CrashingProgram(size_t pushes) {
  Bytes program;
  program.push_back('V');
  program.push_back('M');
  for (size_t i = 0; i < pushes; ++i) {
    program.push_back('p');
    program.push_back(static_cast<uint8_t>('0' + (i % 9)));
  }
  program.push_back('h');
  return program;
}

}

TEST(SubprocessExecutorSeesCleanRun) {
  EnsureDirectory("test_min_tmp");
  auto executor =
      MakeSubprocessExecutor(FUZZ_PORTABLE_BINARY, 2000, "test_min_tmp/clean_input.bin");
  std::string error;
  CHECK(executor->Start(&error));
  const Bytes program = CrashingProgram(3);
  const RunStatus status = executor->Run(program.data(), program.size());
  CHECK(status.result == RunResult::kOk);
}

TEST(SubprocessExecutorSeesCrash) {
  EnsureDirectory("test_min_tmp");
  auto executor =
      MakeSubprocessExecutor(FUZZ_PORTABLE_BINARY, 2000, "test_min_tmp/crash_input.bin");
  std::string error;
  CHECK(executor->Start(&error));
  const Bytes program = CrashingProgram(200);
  const RunStatus status = executor->Run(program.data(), program.size());
  CHECK(status.result == RunResult::kCrash);
}

TEST(MinimizeShrinksCrashingInput) {
  EnsureDirectory("test_min_tmp");
  auto executor = MakeSubprocessExecutor(FUZZ_PORTABLE_BINARY, 2000, "test_min_tmp/tmin_input.bin");
  std::string error;
  CHECK(executor->Start(&error));
  const Bytes program = CrashingProgram(200);
  const InputMinimizeResult result = MinimizeInput(executor.get(), program, 2000);
  CHECK(result.reproduced);
  CHECK(result.data.size() < result.original_size);
  CHECK(result.executions > 0);
  const RunStatus status = executor->Run(result.data.data(), result.data.size());
  CHECK(status.result == RunResult::kCrash);
}

TEST(MinimizeReportsNonCrashingInput) {
  EnsureDirectory("test_min_tmp");
  auto executor =
      MakeSubprocessExecutor(FUZZ_PORTABLE_BINARY, 2000, "test_min_tmp/nocrash_input.bin");
  std::string error;
  CHECK(executor->Start(&error));
  const Bytes program = CrashingProgram(2);
  const InputMinimizeResult result = MinimizeInput(executor.get(), program, 200);
  CHECK(!result.reproduced);
  CHECK_EQ(result.data.size(), result.original_size);
}

TEST(CorpusMinimizerKeepsCoveringSubset) {
  EnsureDirectory("test_cmin_tmp");
  const std::vector<std::string> texts = {"boom", "boom", "boom", "bo", "b", "q", "w", "e"};
  std::vector<std::string> files;
  for (size_t i = 0; i < texts.size(); ++i) {
    const std::string path = "test_cmin_tmp/input_" + std::to_string(i) + ".bin";
    WriteFileBytes(path, Bytes(texts[i].begin(), texts[i].end()));
    files.push_back(path);
  }
  Options options;
  options.use_fork = false;
  options.timeout_ms = 0;
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  const CorpusMinimizeResult result = MinimizeCorpus(&executor, files, options.max_len);
  CHECK_EQ(result.considered, files.size());
  CHECK(!result.kept.empty());
  CHECK(result.kept.size() < files.size());
  CHECK(result.edges > 0);
  executor.Shutdown();
}

TEST_MAIN("minimize")
