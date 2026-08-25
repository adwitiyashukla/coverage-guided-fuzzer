#include "subprocess_executor.h"

#include <cstring>
#include <vector>

#include "bitmap.h"
#include "fs.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>
#endif

namespace fuzz {
namespace {

class SubprocessExecutor : public Executor {
 public:
  SubprocessExecutor(std::string program, uint64_t timeout_ms, std::string scratch_path)
      : program_(std::move(program)),
        timeout_ms_(timeout_ms),
        scratch_path_(std::move(scratch_path)),
        trace_(kMapSize, 0) {}

  bool Start(std::string* error) override {
    if (program_.empty()) {
      *error = "subprocess executor needs a program path";
      return false;
    }
    return true;
  }

  RunStatus Run(const uint8_t* data, size_t size) override {
    RunStatus status;
    ++executions_;
    Bytes payload(data, data + size);
    if (!WriteFileBytes(scratch_path_, payload)) {
      status.result = RunResult::kError;
      return status;
    }
    const uint64_t start = NowMicros();
    uint32_t code = 0;
    const bool launched = Launch(&code);
    status.exec_us = NowMicros() - start;
    if (!launched) {
      status.result = RunResult::kError;
      return status;
    }
    status.exit_code = static_cast<int>(code);
    if (code == kTimeoutExit) {
      status.result = RunResult::kTimeout;
    } else if (code != 0) {
      status.result = RunResult::kCrash;
    }
    return status;
  }

  uint8_t* trace() override { return trace_.data(); }

  std::string name() const override { return "subprocess"; }

 private:
  static constexpr uint32_t kTimeoutExit = 78;

  bool Launch(uint32_t* exit_code) {
    const std::string timeout_argument = "-timeout_ms=" + std::to_string(timeout_ms_);
#if defined(_WIN32)
    std::string command = "\"" + program_ + "\" run \"" + scratch_path_ + "\" " + timeout_argument +
                          " -fork=0 -final_stats=0 -quiet=1";
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    std::memset(&startup, 0, sizeof(startup));
    std::memset(&process, 0, sizeof(process));
    startup.cb = sizeof(startup);
    std::vector<char> buffer(command.begin(), command.end());
    buffer.push_back('\0');
    if (!CreateProcessA(nullptr, buffer.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        nullptr, &startup, &process)) {
      return false;
    }
    const DWORD wait_limit = static_cast<DWORD>(timeout_ms_ == 0 ? INFINITE : timeout_ms_ + 2000);
    const DWORD waited = WaitForSingleObject(process.hProcess, wait_limit);
    DWORD code = 0;
    if (waited == WAIT_TIMEOUT) {
      TerminateProcess(process.hProcess, kTimeoutExit);
      WaitForSingleObject(process.hProcess, 1000);
      code = kTimeoutExit;
    } else {
      GetExitCodeProcess(process.hProcess, &code);
    }
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    *exit_code = static_cast<uint32_t>(code);
    return true;
#else
    const pid_t pid = fork();
    if (pid < 0) {
      return false;
    }
    if (pid == 0) {
      const std::string flag_fork = "-fork=0";
      const std::string flag_stats = "-final_stats=0";
      const std::string flag_quiet = "-quiet=1";
      char* arguments[8];
      arguments[0] = const_cast<char*>(program_.c_str());
      arguments[1] = const_cast<char*>("run");
      arguments[2] = const_cast<char*>(scratch_path_.c_str());
      arguments[3] = const_cast<char*>(timeout_argument.c_str());
      arguments[4] = const_cast<char*>(flag_fork.c_str());
      arguments[5] = const_cast<char*>(flag_stats.c_str());
      arguments[6] = const_cast<char*>(flag_quiet.c_str());
      arguments[7] = nullptr;
      execv(program_.c_str(), arguments);
      _exit(126);
    }
    int wait_status = 0;
    while (waitpid(pid, &wait_status, 0) < 0) {
      if (errno != EINTR) {
        return false;
      }
    }
    if (WIFSIGNALED(wait_status)) {
      *exit_code = static_cast<uint32_t>(128 + WTERMSIG(wait_status));
      return true;
    }
    *exit_code = static_cast<uint32_t>(WEXITSTATUS(wait_status));
    return true;
#endif
  }

  std::string program_;
  uint64_t timeout_ms_;
  std::string scratch_path_;
  std::vector<uint8_t> trace_;
};

}

std::unique_ptr<Executor> MakeSubprocessExecutor(const std::string& program, uint64_t timeout_ms,
                                                 const std::string& scratch_path) {
  return std::make_unique<SubprocessExecutor>(program, timeout_ms, scratch_path);
}

}
