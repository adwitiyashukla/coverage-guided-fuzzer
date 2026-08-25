#include "crash.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <thread>

#include "common.h"
#include "hash.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fuzz {
namespace {

constexpr size_t kPathCapacity = 1024;

char g_directory[kPathCapacity] = {0};
char g_path[kPathCapacity] = {0};
const uint8_t* g_input = nullptr;
size_t g_input_size = 0;
std::atomic<uint64_t> g_exec_start{0};
std::atomic<bool> g_exec_active{false};
std::atomic<bool> g_watchdog_running{false};
std::atomic<uint64_t> g_watchdog_timeout_ms{0};
std::thread g_watchdog;

void AppendHex(char* buffer, size_t* offset, uint64_t value) {
  static const char kDigits[] = "0123456789abcdef";
  for (int i = 15; i >= 0; --i) {
    buffer[(*offset)++] = kDigits[(value >> (4 * i)) & 0xf];
  }
}

void BuildPath(const char* kind) {
  size_t offset = 0;
  const size_t directory_length = std::strlen(g_directory);
  if (directory_length + 64 >= kPathCapacity) {
    g_path[0] = '\0';
    return;
  }
  std::memcpy(g_path, g_directory, directory_length);
  offset = directory_length;
  if (offset > 0 && g_path[offset - 1] != '/' && g_path[offset - 1] != '\\') {
    g_path[offset++] = '/';
  }
  const size_t kind_length = std::strlen(kind);
  std::memcpy(g_path + offset, kind, kind_length);
  offset += kind_length;
  g_path[offset++] = '-';
  const uint64_t digest = g_input == nullptr ? 0 : HashBytes(g_input, g_input_size, 0x1f2e3d4cULL);
  AppendHex(g_path, &offset, digest);
  const char* suffix = ".bin";
  std::memcpy(g_path + offset, suffix, 4);
  offset += 4;
  g_path[offset] = '\0';
}

void WriteArtifact(const char* kind) {
  if (g_input == nullptr || g_directory[0] == '\0') {
    return;
  }
  BuildPath(kind);
  if (g_path[0] == '\0') {
    return;
  }
#if defined(_WIN32)
  HANDLE handle =
      CreateFileA(g_path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return;
  }
  DWORD written = 0;
  WriteFile(handle, g_input, static_cast<DWORD>(g_input_size), &written, nullptr);
  CloseHandle(handle);
#else
  const int fd = open(g_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    return;
  }
  size_t written = 0;
  while (written < g_input_size) {
    const ssize_t count = write(fd, g_input + written, g_input_size - written);
    if (count <= 0) {
      break;
    }
    written += static_cast<size_t>(count);
  }
  close(fd);
#endif
}

#if defined(_WIN32)

LONG WINAPI ExceptionHandler(EXCEPTION_POINTERS* info) {
  const DWORD code = info->ExceptionRecord->ExceptionCode;
  if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
      code == EXCEPTION_INT_DIVIDE_BY_ZERO || code == EXCEPTION_STACK_OVERFLOW ||
      code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED) {
    WriteArtifact("crash");
    TerminateProcess(GetCurrentProcess(), kCrashExitCode);
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

void AbortHandler(int signal_number) {
  (void)signal_number;
  WriteArtifact("crash");
  TerminateProcess(GetCurrentProcess(), kCrashExitCode);
}

#else

void SignalHandler(int signal_number) {
  (void)signal_number;
  WriteArtifact("crash");
  _exit(kCrashExitCode);
}

#endif

void DeathCallback() {
  WriteArtifact("crash");
}

void WatchdogLoop() {
  while (g_watchdog_running.load(std::memory_order_relaxed)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    if (!g_exec_active.load(std::memory_order_acquire)) {
      continue;
    }
    const uint64_t start = g_exec_start.load(std::memory_order_relaxed);
    const uint64_t limit = g_watchdog_timeout_ms.load(std::memory_order_relaxed) * 1000ULL;
    if (limit == 0 || start == 0) {
      continue;
    }
    if (NowMicros() - start > limit) {
      WriteArtifact("hang");
      std::fprintf(stderr, "timeout: execution exceeded %llu ms\n",
                   static_cast<unsigned long long>(limit / 1000));
      std::fflush(stderr);
#if defined(_WIN32)
      TerminateProcess(GetCurrentProcess(), kTimeoutExitCode);
#else
      _exit(kTimeoutExitCode);
#endif
    }
  }
}

}

#if defined(__GNUC__) || defined(__clang__)
extern "C" void __sanitizer_set_death_callback(void (*callback)(void)) __attribute__((weak));
#endif

void SetArtifactDirectory(const std::string& directory) {
  const size_t length = directory.size() < kPathCapacity - 1 ? directory.size() : kPathCapacity - 1;
  std::memcpy(g_directory, directory.data(), length);
  g_directory[length] = '\0';
}

void SetCurrentInput(const uint8_t* data, size_t size) {
  g_input = data;
  g_input_size = size;
}

void ClearCurrentInput() {
  g_input = nullptr;
  g_input_size = 0;
}

void InstallCrashHandlers() {
#if defined(_WIN32)
  SetUnhandledExceptionFilter(ExceptionHandler);
  AddVectoredExceptionHandler(1, ExceptionHandler);
  signal(SIGABRT, AbortHandler);
#else
  struct sigaction action;
  std::memset(&action, 0, sizeof(action));
  action.sa_handler = SignalHandler;
  sigemptyset(&action.sa_mask);
  action.sa_flags = SA_NODEFER;
  sigaction(SIGSEGV, &action, nullptr);
  sigaction(SIGBUS, &action, nullptr);
  sigaction(SIGILL, &action, nullptr);
  sigaction(SIGFPE, &action, nullptr);
  sigaction(SIGABRT, &action, nullptr);
#endif
#if defined(__GNUC__) || defined(__clang__)
  if (__sanitizer_set_death_callback != nullptr) {
    __sanitizer_set_death_callback(DeathCallback);
  }
#endif
}

void StartWatchdog(uint64_t timeout_ms) {
  if (g_watchdog_running.load(std::memory_order_relaxed)) {
    g_watchdog_timeout_ms.store(timeout_ms, std::memory_order_relaxed);
    return;
  }
  g_watchdog_timeout_ms.store(timeout_ms, std::memory_order_relaxed);
  g_watchdog_running.store(true, std::memory_order_relaxed);
  g_watchdog = std::thread(WatchdogLoop);
}

void StopWatchdog() {
  if (!g_watchdog_running.load(std::memory_order_relaxed)) {
    return;
  }
  g_watchdog_running.store(false, std::memory_order_relaxed);
  if (g_watchdog.joinable()) {
    g_watchdog.join();
  }
}

void BeginTimedExecution() {
  g_exec_start.store(NowMicros(), std::memory_order_relaxed);
  g_exec_active.store(true, std::memory_order_release);
}

void EndTimedExecution() {
  g_exec_active.store(false, std::memory_order_release);
}

void WriteArtifactNow(const char* kind) {
  WriteArtifact(kind);
}

}
