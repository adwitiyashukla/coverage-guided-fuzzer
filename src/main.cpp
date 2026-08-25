#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "bitmap.h"
#include "common.h"
#include "corpus.h"
#include "coverage.h"
#include "crash.h"
#include "executor.h"
#include "fs.h"
#include "fuzzer.h"
#include "minimize.h"
#include "options.h"
#include "subprocess_executor.h"

#if defined(_WIN32)
#include <process.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#include <csignal>
#endif

namespace fuzz {
namespace {

uint64_t DeriveSeed() {
  uint64_t seed = NowMicros();
#if defined(_WIN32)
  seed ^= static_cast<uint64_t>(_getpid()) << 32;
#else
  seed ^= static_cast<uint64_t>(getpid()) << 32;
#endif
  return seed == 0 ? 1 : seed;
}

const char* ResultName(RunResult result) {
  switch (result) {
    case RunResult::kOk:
      return "ok";
    case RunResult::kCrash:
      return "crash";
    case RunResult::kTimeout:
      return "timeout";
    case RunResult::kOom:
      return "out-of-memory";
    default:
      return "error";
  }
}

int CommandRun(const Options& options) {
  Options local = options;
  local.use_fork = false;
  SetArtifactDirectory("");
  std::string error;
  auto executor = CreateExecutor(local, false, &error);
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  int failures = 0;
  for (const std::string& path : options.positional) {
    Bytes data;
    if (!ReadFileBytes(path, &data)) {
      std::fprintf(stderr, "error: cannot read %s\n", path.c_str());
      ++failures;
      continue;
    }
    if (data.size() > local.max_len) {
      data.resize(local.max_len);
    }
    const RunStatus status = executor->Run(data.data(), data.size());
    uint8_t* trace = executor->trace();
    ClassifyCounts(trace, kMapSize);
    if (!options.quiet) {
      std::printf("%s size %zu result %s exec_us %llu edges %u\n", BaseName(path).c_str(),
                  data.size(), ResultName(status.result),
                  static_cast<unsigned long long>(status.exec_us), CountNonZero(trace, kMapSize));
    }
    if (status.result != RunResult::kOk) {
      ++failures;
    }
  }
  std::fflush(stdout);
  return failures == 0 ? 0 : 1;
}

int CommandCoverage(const Options& options) {
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  std::vector<std::string> files;
  for (const std::string& path : options.positional) {
    if (IsDirectory(path)) {
      const std::vector<std::string> listed = ListFilesSorted(path);
      files.insert(files.end(), listed.begin(), listed.end());
    } else {
      files.push_back(path);
    }
  }
  std::vector<uint8_t> virgin(kMapSize, 0xff);
  uint32_t contributing = 0;
  for (const std::string& file : files) {
    Bytes data;
    if (!ReadFileBytes(file, &data)) {
      continue;
    }
    if (data.size() > options.max_len) {
      data.resize(options.max_len);
    }
    executor->Run(data.data(), data.size());
    uint8_t* trace = executor->trace();
    ClassifyCounts(trace, kMapSize);
    if (ScanNewBits(trace, virgin.data(), kMapSize) != NewBits::kNone) {
      ++contributing;
    }
  }
  std::printf("files             %zu\n", files.size());
  std::printf("contributing      %u\n", contributing);
  std::printf("edges covered     %u\n", CountCoveredEdges(virgin.data(), kMapSize));
  std::printf("instrumented      %u\n", Coverage::Get().instrumented_units());
  std::printf("coverage backend  %s\n", Coverage::Get().BackendName().c_str());
  std::fflush(stdout);
  return 0;
}

int CommandMinimizeInput(const Options& options, const std::string& program) {
  if (options.positional.empty()) {
    std::fprintf(stderr, "error: tmin needs an input file\n");
    return 2;
  }
  Bytes data;
  if (!ReadFileBytes(options.positional[0], &data)) {
    std::fprintf(stderr, "error: cannot read %s\n", options.positional[0].c_str());
    return 2;
  }
  std::string error;
  std::unique_ptr<Executor> executor;
  if (options.use_fork && ForkExecutorAvailable()) {
    executor = CreateExecutor(options, true, &error);
  } else {
    const std::string scratch = JoinPath(options.output_dir, "tmin_input.bin");
    EnsureDirectory(options.output_dir);
    executor = MakeSubprocessExecutor(program, options.timeout_ms, scratch);
    if (!executor->Start(&error)) {
      executor = nullptr;
    }
  }
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  const InputMinimizeResult result = MinimizeInput(executor.get(), data, 100000);
  if (!result.reproduced) {
    std::printf("input does not crash or hang, nothing to minimize\n");
    std::fflush(stdout);
    return 1;
  }
  const std::string output =
      options.positional.size() > 1 ? options.positional[1] : options.positional[0] + ".min";
  WriteFileBytes(output, result.data);
  std::printf("original bytes    %zu\n", result.original_size);
  std::printf("minimized bytes   %zu\n", result.data.size());
  std::printf("executions        %llu\n", static_cast<unsigned long long>(result.executions));
  std::printf("written           %s\n", output.c_str());
  std::fflush(stdout);
  return 0;
}

int CommandMinimizeCorpus(const Options& options) {
  if (options.positional.size() < 2) {
    std::fprintf(stderr, "error: cmin needs an input directory and an output directory\n");
    return 2;
  }
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  const std::vector<std::string> files = ListFilesSorted(options.positional[0]);
  const CorpusMinimizeResult result = MinimizeCorpus(executor.get(), files, options.max_len);
  if (!EnsureDirectory(options.positional[1])) {
    std::fprintf(stderr, "error: cannot create %s\n", options.positional[1].c_str());
    return 2;
  }
  size_t written = 0;
  for (const std::string& path : result.kept) {
    Bytes data;
    if (!ReadFileBytes(path, &data)) {
      continue;
    }
    if (WriteFileBytes(JoinPath(options.positional[1], BaseName(path)), data)) {
      ++written;
    }
  }
  std::printf("considered        %zu\n", result.considered);
  std::printf("kept              %zu\n", written);
  std::printf("edges covered     %u\n", result.edges);
  std::printf("executions        %llu\n", static_cast<unsigned long long>(result.executions));
  std::fflush(stdout);
  return 0;
}

int CommandBench(const Options& options) {
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  Bytes input;
  if (!options.positional.empty()) {
    if (!ReadFileBytes(options.positional[0], &input)) {
      std::fprintf(stderr, "error: cannot read %s\n", options.positional[0].c_str());
      return 2;
    }
  } else {
    input.assign(64, 'a');
  }
  if (input.size() > options.max_len) {
    input.resize(options.max_len);
  }
  const uint64_t rounds = options.max_runs == 0 ? 20000 : options.max_runs;
  const uint64_t start = NowMicros();
  uint64_t completed = 0;
  for (uint64_t i = 0; i < rounds; ++i) {
    const RunStatus status = executor->Run(input.data(), input.size());
    if (status.result == RunResult::kOk) {
      ++completed;
    }
  }
  const uint64_t elapsed = NowMicros() - start;
  const double seconds = static_cast<double>(elapsed) / 1e6;
  std::printf("executor          %s\n", executor->name().c_str());
  std::printf("coverage backend  %s\n", Coverage::Get().BackendName().c_str());
  std::printf("input bytes       %zu\n", input.size());
  std::printf("executions        %llu\n", static_cast<unsigned long long>(rounds));
  std::printf("clean executions  %llu\n", static_cast<unsigned long long>(completed));
  std::printf("elapsed seconds   %.3f\n", seconds);
  std::printf("executions/sec    %.0f\n",
              seconds > 0 ? static_cast<double>(rounds) / seconds : 0.0);
  std::fflush(stdout);
  executor->Shutdown();
  return 0;
}

int RunFuzzWorker(const Options& options, uint32_t worker_id) {
  std::string error;
  auto executor = CreateExecutor(options, true, &error);
  if (executor == nullptr) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  Fuzzer fuzzer(options, executor.get(), worker_id);
  if (!fuzzer.Prepare(&error)) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  if (!fuzzer.LoadSeeds(options.positional, &error)) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  fuzzer.Run();
  executor->Shutdown();
  if (options.require_crash && fuzzer.stats().unique_crashes == 0) {
    std::fprintf(stderr, "error: no crash was found in %llu executions\n",
                 static_cast<unsigned long long>(fuzzer.stats().execs));
    return 1;
  }
  return 0;
}

int CommandFuzz(const Options& options) {
  InstallInterruptHandler();
#if !defined(_WIN32)
  std::vector<pid_t> children;
  for (uint32_t worker = 1; worker < options.workers; ++worker) {
    const pid_t pid = fork();
    if (pid == 0) {
      return RunFuzzWorker(options, worker);
    }
    if (pid > 0) {
      children.push_back(pid);
    }
  }
  const int code = RunFuzzWorker(options, 0);
  for (pid_t child : children) {
    kill(child, SIGINT);
  }
  for (pid_t child : children) {
    int status = 0;
    waitpid(child, &status, 0);
  }
  return code;
#else
  return RunFuzzWorker(options, 0);
#endif
}

}
}

int main(int argc, char** argv) {
  fuzz::Options options;
  std::string error;
  if (!fuzz::ParseOptions(argc, argv, &options, &error)) {
    std::fprintf(stderr, "error: %s\n", error.c_str());
    return 2;
  }
  if (options.help) {
    std::printf("%s", fuzz::UsageText(fuzz::BaseName(argv[0])).c_str());
    return 0;
  }
  if (options.seed == 0) {
    options.seed = fuzz::DeriveSeed();
  }
  fuzz::DetectInstrumentation();
  const std::string program = argv[0];
  if (options.command == "fuzz") {
    return fuzz::CommandFuzz(options);
  }
  if (options.command == "run") {
    return fuzz::CommandRun(options);
  }
  if (options.command == "bench") {
    return fuzz::CommandBench(options);
  }
  if (options.command == "cov") {
    return fuzz::CommandCoverage(options);
  }
  if (options.command == "tmin") {
    return fuzz::CommandMinimizeInput(options, program);
  }
  if (options.command == "cmin") {
    return fuzz::CommandMinimizeCorpus(options);
  }
  std::fprintf(stderr, "error: unknown command %s\n", options.command.c_str());
  std::fprintf(stderr, "%s", fuzz::UsageText(fuzz::BaseName(argv[0])).c_str());
  return 2;
}
