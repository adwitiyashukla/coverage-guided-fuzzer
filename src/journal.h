#ifndef FUZZ_JOURNAL_H_
#define FUZZ_JOURNAL_H_

#include <cstddef>
#include <cstdint>
#include <string>

#include "common.h"

namespace fuzz {

class InputJournal {
 public:
  InputJournal() = default;
  ~InputJournal();

  InputJournal(const InputJournal&) = delete;
  InputJournal& operator=(const InputJournal&) = delete;

  bool Open(const std::string& path, size_t capacity);
  void Record(const uint8_t* data, size_t size);
  void Clear();
  void Close();
  bool active() const { return view_ != nullptr; }
  const std::string& path() const { return path_; }

  static bool Recover(const std::string& path, size_t capacity, Bytes* out);

 private:
  std::string path_;
  uint8_t* view_ = nullptr;
  size_t capacity_ = 0;
  void* mapping_ = nullptr;
  void* file_ = nullptr;
  int descriptor_ = -1;
};

}

#endif
