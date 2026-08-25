#ifndef FUZZ_EXECUTOR_H_
#define FUZZ_EXECUTOR_H_

#include <cstdint>
#include <memory>
#include <string>

#include "common.h"
#include "journal.h"
#include "options.h"

namespace fuzz {

class Executor {
 public:
  virtual ~Executor() = default;
  virtual bool Start(std::string* error) = 0;
  virtual RunStatus Run(const uint8_t* data, size_t size) = 0;
  virtual uint8_t* trace() = 0;
  virtual void Shutdown() {}
  virtual std::string name() const = 0;
  virtual void SetJournal(InputJournal* journal) { (void)journal; }

  uint64_t executions() const { return executions_; }

 protected:
  uint64_t executions_ = 0;
};

class InProcessExecutor : public Executor {
 public:
  InProcessExecutor(size_t max_len, uint64_t timeout_ms, bool watchdog);
  ~InProcessExecutor() override;

  bool Start(std::string* error) override;
  RunStatus Run(const uint8_t* data, size_t size) override;
  uint8_t* trace() override;
  void Shutdown() override;
  std::string name() const override { return "in-process"; }
  void SetJournal(InputJournal* journal) override { journal_ = journal; }

 private:
  InputJournal* journal_ = nullptr;
  size_t max_len_;
  uint64_t timeout_ms_;
  bool watchdog_;
  bool started_ = false;
};

std::unique_ptr<Executor> CreateExecutor(const Options& options, bool silence_target,
                                         std::string* error);
bool ForkExecutorAvailable();

}

#endif
