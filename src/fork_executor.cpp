#include "fork_executor.h"

#include <algorithm>
#include <cstring>

#include "bitmap.h"
#include "cmplog.h"
#include "coverage.h"
#include "coverage_runtime.h"
#include "fuzz/target.h"

#if defined(_WIN32)

namespace fuzz {

bool ForkExecutorAvailable() {
  return false;
}

std::unique_ptr<Executor> MakeForkExecutor(const Options& options, bool silence_target) {
  (void)options;
  (void)silence_target;
  return nullptr;
}

}

#else

#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <csignal>

namespace fuzz {
namespace {

#if defined(__SANITIZE_ADDRESS__)
constexpr bool kAddressSanitizerBuild = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
constexpr bool kAddressSanitizerBuild = true;
#else
constexpr bool kAddressSanitizerBuild = false;
#endif
#else
constexpr bool kAddressSanitizerBuild = false;
#endif

void ApplyChildLimits(uint64_t rss_limit_mb) {
  if (rss_limit_mb == 0 || kAddressSanitizerBuild) {
    return;
  }
  struct rlimit limit;
  limit.rlim_cur = static_cast<rlim_t>(rss_limit_mb) * 1024 * 1024;
  limit.rlim_max = limit.rlim_cur;
  setrlimit(RLIMIT_AS, &limit);
  struct rlimit core;
  core.rlim_cur = 0;
  core.rlim_max = 0;
  setrlimit(RLIMIT_CORE, &core);
}

void SilenceStandardStreams() {
  const int null_fd = open("/dev/null", O_WRONLY);
  if (null_fd < 0) {
    return;
  }
  dup2(null_fd, STDOUT_FILENO);
  dup2(null_fd, STDERR_FILENO);
  if (null_fd > STDERR_FILENO) {
    close(null_fd);
  }
}

void ArmTimeout(uint64_t timeout_ms) {
  if (timeout_ms == 0) {
    return;
  }
  struct itimerval timer;
  timer.it_interval.tv_sec = 0;
  timer.it_interval.tv_usec = 0;
  timer.it_value.tv_sec = static_cast<time_t>(timeout_ms / 1000);
  timer.it_value.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000) * 1000);
  setitimer(ITIMER_REAL, &timer, nullptr);
}

class ForkExecutor : public Executor {
 public:
  ForkExecutor(const Options& options, bool silence_target)
      : max_len_(options.max_len),
        timeout_ms_(options.timeout_ms),
        rss_limit_mb_(options.rss_limit_mb),
        persist_(options.persist),
        silence_target_(silence_target) {}

  ~ForkExecutor() override { Shutdown(); }

  bool Start(std::string* error) override {
    map_ = static_cast<uint8_t*>(
        mmap(nullptr, kMapSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (map_ == MAP_FAILED) {
      *error = "cannot map shared coverage memory";
      map_ = nullptr;
      return false;
    }
    input_capacity_ = max_len_ + 8;
    input_ = static_cast<uint8_t*>(
        mmap(nullptr, input_capacity_, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (input_ == MAP_FAILED) {
      *error = "cannot map shared input memory";
      input_ = nullptr;
      return false;
    }
    cmp_storage_ = static_cast<CmpLogStorage*>(mmap(
        nullptr, sizeof(CmpLogStorage), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (cmp_storage_ == MAP_FAILED) {
      *error = "cannot map shared comparison memory";
      cmp_storage_ = nullptr;
      return false;
    }
    std::memset(map_, 0, kMapSize);
    Coverage::Get().PointAt(map_);
    CmpLog::Get().PointAt(cmp_storage_);
    signal(SIGPIPE, SIG_IGN);
    return true;
  }

  RunStatus Run(const uint8_t* data, size_t size) override {
    const size_t length = std::min(size, max_len_);
    std::memcpy(input_, data, length);
    std::memset(map_, 0, kMapSize);
    ++executions_;
    if (persist_ > 1) {
      return RunPersistent(length);
    }
    return RunOnce(length);
  }

  uint8_t* trace() override { return map_; }

  void Shutdown() override {
    StopChild();
    if (map_ != nullptr) {
      Coverage::Get().UseOwnMap();
      munmap(map_, kMapSize);
      map_ = nullptr;
    }
    if (input_ != nullptr) {
      munmap(input_, input_capacity_);
      input_ = nullptr;
    }
    if (cmp_storage_ != nullptr) {
      CmpLog::Get().UseOwnStorage();
      munmap(cmp_storage_, sizeof(CmpLogStorage));
      cmp_storage_ = nullptr;
    }
  }

  std::string name() const override {
    if (persist_ > 1) {
      return "fork-persistent-" + std::to_string(persist_);
    }
    return "fork";
  }

 private:
  RunStatus ClassifyWaitStatus(int wait_status, uint64_t elapsed_us) {
    RunStatus status;
    status.exec_us = elapsed_us;
    if (WIFSIGNALED(wait_status)) {
      const int signal_number = WTERMSIG(wait_status);
      status.signal = signal_number;
      status.result = signal_number == SIGALRM || signal_number == SIGKILL ? RunResult::kTimeout
                                                                           : RunResult::kCrash;
      return status;
    }
    if (WIFEXITED(wait_status)) {
      const int code = WEXITSTATUS(wait_status);
      status.exit_code = code;
      if (code == kTimeoutExitCodeValue) {
        status.result = RunResult::kTimeout;
      } else if (code != 0) {
        status.result = RunResult::kCrash;
      }
      return status;
    }
    status.result = RunResult::kError;
    return status;
  }

  RunStatus RunOnce(size_t length) {
    const uint64_t start = NowMicros();
    const pid_t pid = fork();
    if (pid < 0) {
      RunStatus status;
      status.result = RunResult::kError;
      return status;
    }
    if (pid == 0) {
      signal(SIGINT, SIG_IGN);
      if (silence_target_) {
        SilenceStandardStreams();
      }
      ApplyChildLimits(rss_limit_mb_);
      ArmTimeout(timeout_ms_);
      runtime::g_prev_loc = 0;
      runtime::ResetRegions();
      FuzzTestOneInput(input_, length);
      runtime::CollectRegions();
      _exit(0);
    }
    int wait_status = 0;
    while (waitpid(pid, &wait_status, 0) < 0) {
      if (errno != EINTR) {
        RunStatus status;
        status.result = RunResult::kError;
        return status;
      }
    }
    return ClassifyWaitStatus(wait_status, NowMicros() - start);
  }

  bool SpawnChild() {
    int control[2];
    int status_pipe[2];
    if (pipe(control) != 0) {
      return false;
    }
    if (pipe(status_pipe) != 0) {
      close(control[0]);
      close(control[1]);
      return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
      close(control[0]);
      close(control[1]);
      close(status_pipe[0]);
      close(status_pipe[1]);
      return false;
    }
    if (pid == 0) {
      signal(SIGINT, SIG_IGN);
      close(control[1]);
      close(status_pipe[0]);
      if (silence_target_) {
        SilenceStandardStreams();
      }
      ApplyChildLimits(rss_limit_mb_);
      ChildLoop(control[0], status_pipe[1]);
      _exit(0);
    }
    close(control[0]);
    close(status_pipe[1]);
    control_fd_ = control[1];
    status_fd_ = status_pipe[0];
    child_pid_ = pid;
    child_runs_ = 0;
    return true;
  }

  void ChildLoop(int control_fd, int status_fd) {
    uint32_t iterations = 0;
    while (iterations < persist_) {
      uint32_t length = 0;
      ssize_t received = read(control_fd, &length, sizeof(length));
      if (received != static_cast<ssize_t>(sizeof(length))) {
        _exit(0);
      }
      ArmTimeout(timeout_ms_);
      runtime::g_prev_loc = 0;
      runtime::ResetRegions();
      FuzzTestOneInput(input_, length);
      runtime::CollectRegions();
      ArmTimeout(0);
      const uint32_t reply = 0;
      if (write(status_fd, &reply, sizeof(reply)) != static_cast<ssize_t>(sizeof(reply))) {
        _exit(0);
      }
      ++iterations;
    }
    _exit(0);
  }

  RunStatus RunPersistent(size_t length) {
    RunStatus status;
    if (child_pid_ < 0 && !SpawnChild()) {
      status.result = RunResult::kError;
      return status;
    }
    const uint64_t start = NowMicros();
    const uint32_t request = static_cast<uint32_t>(length);
    if (write(control_fd_, &request, sizeof(request)) != static_cast<ssize_t>(sizeof(request))) {
      return ReapChild(start);
    }
    struct pollfd descriptor;
    descriptor.fd = status_fd_;
    descriptor.events = POLLIN;
    const int timeout = timeout_ms_ == 0 ? -1 : static_cast<int>(timeout_ms_ + 200);
    int ready = poll(&descriptor, 1, timeout);
    while (ready < 0 && errno == EINTR) {
      ready = poll(&descriptor, 1, timeout);
    }
    if (ready == 0) {
      kill(child_pid_, SIGKILL);
      RunStatus timeout_status = ReapChild(start);
      timeout_status.result = RunResult::kTimeout;
      return timeout_status;
    }
    if (ready < 0) {
      status.result = RunResult::kError;
      return status;
    }
    uint32_t reply = 0;
    const ssize_t received = read(status_fd_, &reply, sizeof(reply));
    if (received != static_cast<ssize_t>(sizeof(reply))) {
      return ReapChild(start);
    }
    status.exec_us = NowMicros() - start;
    ++child_runs_;
    if (child_runs_ >= persist_) {
      StopChild();
    }
    return status;
  }

  RunStatus ReapChild(uint64_t start) {
    RunStatus status;
    status.exec_us = NowMicros() - start;
    if (child_pid_ < 0) {
      status.result = RunResult::kError;
      return status;
    }
    int wait_status = 0;
    while (waitpid(child_pid_, &wait_status, 0) < 0) {
      if (errno != EINTR) {
        break;
      }
    }
    CloseChildPipes();
    child_pid_ = -1;
    return ClassifyWaitStatus(wait_status, status.exec_us);
  }

  void CloseChildPipes() {
    if (control_fd_ >= 0) {
      close(control_fd_);
      control_fd_ = -1;
    }
    if (status_fd_ >= 0) {
      close(status_fd_);
      status_fd_ = -1;
    }
  }

  void StopChild() {
    if (child_pid_ < 0) {
      CloseChildPipes();
      return;
    }
    CloseChildPipes();
    int wait_status = 0;
    while (waitpid(child_pid_, &wait_status, 0) < 0) {
      if (errno != EINTR) {
        break;
      }
    }
    child_pid_ = -1;
  }

  static constexpr int kTimeoutExitCodeValue = 78;

  size_t max_len_;
  uint64_t timeout_ms_;
  uint64_t rss_limit_mb_;
  uint32_t persist_;
  bool silence_target_;
  uint8_t* map_ = nullptr;
  uint8_t* input_ = nullptr;
  size_t input_capacity_ = 0;
  CmpLogStorage* cmp_storage_ = nullptr;
  pid_t child_pid_ = -1;
  int control_fd_ = -1;
  int status_fd_ = -1;
  uint32_t child_runs_ = 0;
};

}

bool ForkExecutorAvailable() {
  return true;
}

std::unique_ptr<Executor> MakeForkExecutor(const Options& options, bool silence_target) {
  return std::make_unique<ForkExecutor>(options, silence_target);
}

}

#endif
