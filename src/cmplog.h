#ifndef FUZZ_CMPLOG_H_
#define FUZZ_CMPLOG_H_

#include <cstddef>
#include <cstdint>
#include <vector>

#include "common.h"

namespace fuzz {

struct CmpEntry {
  uint64_t a;
  uint64_t b;
  uint8_t width;
  uint8_t is_const;
};

constexpr size_t kCmpCapacity = 2048;
constexpr size_t kCmpSeenSlots = 4096;

struct CmpLogStorage {
  uint32_t enabled;
  uint32_t count;
  uint32_t dropped;
  uint32_t seen[kCmpSeenSlots];
  CmpEntry entries[kCmpCapacity];
};

class CmpLog {
 public:
  static CmpLog& Get();

  void PointAt(CmpLogStorage* storage);
  void UseOwnStorage();
  void Enable(bool on);
  bool enabled() const;
  void Clear();
  void Record(uint64_t a, uint64_t b, uint8_t width, bool is_const);

  size_t size() const;
  const CmpEntry& at(size_t index) const;
  uint64_t dropped() const;
  size_t storage_bytes() const { return sizeof(CmpLogStorage); }

 private:
  CmpLog();
  CmpLogStorage owned_;
};

Bytes EncodeValue(uint64_t value, uint8_t width, bool big_endian);
bool ValueIsInteresting(uint64_t value, uint8_t width);

}

#endif
