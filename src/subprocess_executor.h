#ifndef FUZZ_SUBPROCESS_EXECUTOR_H_
#define FUZZ_SUBPROCESS_EXECUTOR_H_

#include <memory>
#include <string>

#include "executor.h"

namespace fuzz {

std::unique_ptr<Executor> MakeSubprocessExecutor(const std::string& program, uint64_t timeout_ms,
                                                 const std::string& scratch_path);

}

#endif
