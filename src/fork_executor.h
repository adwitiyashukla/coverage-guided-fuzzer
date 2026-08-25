#ifndef FUZZ_FORK_EXECUTOR_H_
#define FUZZ_FORK_EXECUTOR_H_

#include <memory>

#include "executor.h"
#include "options.h"

namespace fuzz {

std::unique_ptr<Executor> MakeForkExecutor(const Options& options, bool silence_target);

}

#endif
