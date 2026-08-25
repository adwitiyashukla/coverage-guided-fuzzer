#ifndef FUZZ_CRASH_H_
#define FUZZ_CRASH_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace fuzz {

constexpr int kCrashExitCode = 77;
constexpr int kTimeoutExitCode = 78;

void SetArtifactDirectory(const std::string& directory);
void SetCurrentInput(const uint8_t* data, size_t size);
void ClearCurrentInput();
void InstallCrashHandlers();
void StartWatchdog(uint64_t timeout_ms);
void StopWatchdog();
void BeginTimedExecution();
void EndTimedExecution();
void WriteArtifactNow(const char* kind);

}

#endif
