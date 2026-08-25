#include "fuzzer.h"

#include <string>
#include <vector>

#include "check.h"
#include "executor.h"
#include "fs.h"
#include "options.h"

using namespace fuzz;

extern "C" int StubDeepReached();
extern "C" void StubReset();

namespace {

Options FuzzOptions(const std::string& output) {
  Options options;
  options.output_dir = output;
  options.use_fork = false;
  options.timeout_ms = 0;
  options.max_len = 64;
  options.max_runs = 300000;
  options.quiet = true;
  options.print_final_stats = false;
  options.seed = 20260825;
  options.deterministic = true;
  options.use_cmplog = false;
  return options;
}

}

TEST(FuzzerReachesGuardedBranchesFromOneSeed) {
  StubReset();
  const Options options = FuzzOptions("test_fuzz_out");
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  Fuzzer fuzzer(options, &executor, 0);
  CHECK(fuzzer.Prepare(&error));
  std::vector<std::string> seeds;
  CHECK(fuzzer.LoadSeeds(seeds, &error));
  fuzzer.Run();
  CHECK(StubDeepReached() == 1);
  CHECK(fuzzer.corpus().size() > 1);
  CHECK(fuzzer.CoveredEdges() > 1);
  CHECK(fuzzer.stats().execs <= options.max_runs + 100000);
  executor.Shutdown();
}

TEST(QueueDirectoryHoldsSavedInputs) {
  const std::string output = "test_fuzz_queue";
  Options options = FuzzOptions(output);
  options.max_runs = 20000;
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  Fuzzer fuzzer(options, &executor, 0);
  CHECK(fuzzer.Prepare(&error));
  CHECK(fuzzer.LoadSeeds({}, &error));
  fuzzer.Run();
  const std::vector<std::string> saved = ListFilesSorted(fuzzer.queue_directory());
  CHECK(saved.size() == fuzzer.corpus().size());
  CHECK(!saved.empty());
  Bytes content;
  CHECK(ReadFileBytes(saved[0], &content));
  executor.Shutdown();
}

TEST(SeedFilesAreLoadedFromDirectory) {
  const std::string seed_dir = "test_fuzz_seeds";
  EnsureDirectory(seed_dir);
  WriteFileBytes(JoinPath(seed_dir, "one.bin"), Bytes{'b', 'o'});
  WriteFileBytes(JoinPath(seed_dir, "two.bin"), Bytes{'q'});
  Options options = FuzzOptions("test_fuzz_seed_out");
  options.max_runs = 5000;
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  Fuzzer fuzzer(options, &executor, 0);
  CHECK(fuzzer.Prepare(&error));
  CHECK(fuzzer.LoadSeeds({seed_dir}, &error));
  CHECK(fuzzer.corpus().size() >= 2);
  executor.Shutdown();
}

TEST(MissingSeedPathIsReported) {
  Options options = FuzzOptions("test_fuzz_missing");
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  Fuzzer fuzzer(options, &executor, 0);
  CHECK(fuzzer.Prepare(&error));
  CHECK(!fuzzer.LoadSeeds({"no_such_directory_here"}, &error));
  CHECK(!error.empty());
  executor.Shutdown();
}

TEST(RunStopsAtExecutionLimit) {
  Options options = FuzzOptions("test_fuzz_limit");
  options.max_runs = 2000;
  std::string error;
  InProcessExecutor executor(options.max_len, 0, false);
  CHECK(executor.Start(&error));
  Fuzzer fuzzer(options, &executor, 0);
  CHECK(fuzzer.Prepare(&error));
  CHECK(fuzzer.LoadSeeds({}, &error));
  fuzzer.Run();
  CHECK(fuzzer.stats().execs >= options.max_runs);
  CHECK(fuzzer.stats().execs < options.max_runs * 3);
  executor.Shutdown();
}

TEST_MAIN("fuzzer")
