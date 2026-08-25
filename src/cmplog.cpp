#include "cmplog.h"

#include <cstring>

#include "hash.h"

namespace fuzz {
namespace {
CmpLogStorage* g_storage = nullptr;
}

CmpLog::CmpLog() {
  std::memset(&owned_, 0, sizeof(owned_));
  g_storage = &owned_;
}

CmpLog& CmpLog::Get() {
  static CmpLog instance;
  return instance;
}

void CmpLog::PointAt(CmpLogStorage* storage) {
  std::memset(storage, 0, sizeof(CmpLogStorage));
  g_storage = storage;
}

void CmpLog::UseOwnStorage() {
  g_storage = &owned_;
}

void CmpLog::Enable(bool on) {
  g_storage->enabled = on ? 1u : 0u;
}

bool CmpLog::enabled() const {
  return g_storage->enabled != 0;
}

void CmpLog::Clear() {
  g_storage->count = 0;
  g_storage->dropped = 0;
  std::memset(g_storage->seen, 0, sizeof(g_storage->seen));
}

size_t CmpLog::size() const {
  return g_storage->count;
}

const CmpEntry& CmpLog::at(size_t index) const {
  return g_storage->entries[index];
}

uint64_t CmpLog::dropped() const {
  return g_storage->dropped;
}

void CmpLog::Record(uint64_t a, uint64_t b, uint8_t width, bool is_const) {
  CmpLogStorage* storage = g_storage;
  if (a == b) {
    return;
  }
  const uint64_t key =
      MixHash(a ^ (b * 0x9e3779b97f4a7c15ULL) ^ (static_cast<uint64_t>(width) << 56));
  const size_t slot = static_cast<size_t>(key) & (kCmpSeenSlots - 1);
  const uint32_t tag = static_cast<uint32_t>(key >> 32) | 1u;
  if (storage->seen[slot] == tag) {
    return;
  }
  storage->seen[slot] = tag;
  if (storage->count >= kCmpCapacity) {
    ++storage->dropped;
    return;
  }
  CmpEntry& entry = storage->entries[storage->count++];
  entry.a = a;
  entry.b = b;
  entry.width = width;
  entry.is_const = is_const ? 1 : 0;
}

Bytes EncodeValue(uint64_t value, uint8_t width, bool big_endian) {
  Bytes out(width);
  for (uint8_t i = 0; i < width; ++i) {
    const uint8_t byte = static_cast<uint8_t>((value >> (8 * i)) & 0xff);
    if (big_endian) {
      out[width - 1 - i] = byte;
    } else {
      out[i] = byte;
    }
  }
  return out;
}

bool ValueIsInteresting(uint64_t value, uint8_t width) {
  if (width < 2) {
    return false;
  }
  if (value <= 4) {
    return false;
  }
  const uint64_t mask = width >= 8 ? ~0ULL : ((1ULL << (8 * width)) - 1);
  const uint64_t trimmed = value & mask;
  if (trimmed == mask) {
    return false;
  }
  return true;
}

}

namespace {
inline void RecordCmp(uint64_t a, uint64_t b, uint8_t width, bool is_const) {
  fuzz::CmpLog& log = fuzz::CmpLog::Get();
  if (!log.enabled()) {
    return;
  }
  log.Record(a, b, width, is_const);
}
}

extern "C" void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) {
  RecordCmp(a, b, 1, false);
}
extern "C" void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) {
  RecordCmp(a, b, 2, false);
}
extern "C" void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) {
  RecordCmp(a, b, 4, false);
}
extern "C" void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) {
  RecordCmp(a, b, 8, false);
}

extern "C" void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) {
  RecordCmp(a, b, 1, true);
}
extern "C" void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) {
  RecordCmp(a, b, 2, true);
}
extern "C" void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) {
  RecordCmp(a, b, 4, true);
}
extern "C" void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) {
  RecordCmp(a, b, 8, true);
}

extern "C" void __sanitizer_cov_trace_switch(uint64_t value, uint64_t* cases) {
  if (cases == nullptr) {
    return;
  }
  const uint64_t count = cases[0];
  const uint64_t bits = cases[1];
  const uint8_t width = static_cast<uint8_t>(bits / 8);
  const uint64_t limit = count < 32 ? count : 32;
  for (uint64_t i = 0; i < limit; ++i) {
    RecordCmp(value, cases[2 + i], width == 0 ? 8 : width, true);
  }
}

namespace {

void RecordMemoryCompare(const void* left, const void* right, size_t length, int result) {
  fuzz::CmpLog& log = fuzz::CmpLog::Get();
  if (!log.enabled() || result == 0 || length < 2) {
    return;
  }
  const size_t width = length < 8 ? length : 8;
  uint64_t first = 0;
  uint64_t second = 0;
  std::memcpy(&first, left, width);
  std::memcpy(&second, right, width);
  log.Record(first, second, static_cast<uint8_t>(width), true);
}

size_t BoundedLength(const char* text, size_t limit) {
  size_t length = 0;
  while (length < limit && text[length] != '\0') {
    ++length;
  }
  return length;
}

}

extern "C" void __sanitizer_weak_hook_memcmp(void* caller, const void* left, const void* right,
                                             size_t length, int result) {
  (void)caller;
  RecordMemoryCompare(left, right, length, result);
}

extern "C" void __sanitizer_weak_hook_strncmp(void* caller, const char* left, const char* right,
                                              size_t length, int result) {
  (void)caller;
  const size_t bounded = BoundedLength(left, length) < BoundedLength(right, length)
                             ? BoundedLength(right, length)
                             : BoundedLength(left, length);
  RecordMemoryCompare(left, right, bounded, result);
}

extern "C" void __sanitizer_weak_hook_strcmp(void* caller, const char* left, const char* right,
                                             int result) {
  (void)caller;
  const size_t bounded = BoundedLength(left, 8) < BoundedLength(right, 8) ? BoundedLength(right, 8)
                                                                          : BoundedLength(left, 8);
  RecordMemoryCompare(left, right, bounded, result);
}

extern "C" void __sanitizer_weak_hook_strncasecmp(void* caller, const char* left, const char* right,
                                                  size_t length, int result) {
  __sanitizer_weak_hook_strncmp(caller, left, right, length, result);
}

extern "C" void __sanitizer_weak_hook_strcasecmp(void* caller, const char* left, const char* right,
                                                 int result) {
  __sanitizer_weak_hook_strcmp(caller, left, right, result);
}

extern "C" void __sanitizer_cov_trace_cmpf(float a, float b) {
  uint32_t left = 0;
  uint32_t right = 0;
  std::memcpy(&left, &a, sizeof(left));
  std::memcpy(&right, &b, sizeof(right));
  RecordCmp(left, right, 4, false);
}

extern "C" void __sanitizer_cov_trace_cmpd(double a, double b) {
  uint64_t left = 0;
  uint64_t right = 0;
  std::memcpy(&left, &a, sizeof(left));
  std::memcpy(&right, &b, sizeof(right));
  RecordCmp(left, right, 8, false);
}

extern "C" void __sanitizer_cov_trace_div4(uint32_t value) {
  (void)value;
}
extern "C" void __sanitizer_cov_trace_div8(uint64_t value) {
  (void)value;
}
extern "C" void __sanitizer_cov_trace_gep(uintptr_t index) {
  (void)index;
}
