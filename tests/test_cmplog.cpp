#include "cmplog.h"

#include "check.h"

using namespace fuzz;

extern "C" void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b);
extern "C" void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b);
extern "C" void __sanitizer_cov_trace_switch(uint64_t value, uint64_t* cases);
extern "C" void __sanitizer_cov_trace_cmpd(double a, double b);
extern "C" void __sanitizer_weak_hook_memcmp(void* caller, const void* left, const void* right,
                                             size_t length, int result);
extern "C" void __sanitizer_weak_hook_strcmp(void* caller, const char* left, const char* right,
                                             int result);
extern "C" void __sanitizer_cov_trace_cmpf(float a, float b);

TEST(EqualOperandsAreIgnored) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  log.Record(5, 5, 4, true);
  CHECK_EQ(log.size(), 0u);
  log.Enable(false);
}

TEST(DistinctOperandsAreRecorded) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  log.Record(1, 2, 4, true);
  log.Record(3, 4, 8, false);
  CHECK_EQ(log.size(), 2u);
  CHECK_EQ(log.at(0).a, 1u);
  CHECK_EQ(log.at(0).b, 2u);
  CHECK_EQ(log.at(0).width, 4);
  CHECK_EQ(log.at(0).is_const, 1);
  CHECK_EQ(log.at(1).is_const, 0);
  log.Enable(false);
}

TEST(RepeatedComparisonsAreDeduplicated) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  for (int i = 0; i < 100; ++i) {
    log.Record(7, 9, 2, true);
  }
  CHECK_EQ(log.size(), 1u);
  log.Enable(false);
}

TEST(DisabledLogRecordsNothingThroughHooks) {
  CmpLog& log = CmpLog::Get();
  log.Enable(false);
  log.Clear();
  __sanitizer_cov_trace_const_cmp4(11, 12);
  __sanitizer_cov_trace_cmp8(13, 14);
  CHECK_EQ(log.size(), 0u);
}

TEST(HooksFeedTheLogWhenEnabled) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_cov_trace_const_cmp4(0x11223344u, 0xaabbccddu);
  __sanitizer_cov_trace_cmp8(1ULL, 2ULL);
  CHECK_EQ(log.size(), 2u);
  CHECK_EQ(log.at(0).b, 0xaabbccddu);
  log.Enable(false);
}

TEST(SwitchHookRecordsCases) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  uint64_t cases[5] = {3, 32, 100, 200, 300};
  __sanitizer_cov_trace_switch(7, cases);
  CHECK_EQ(log.size(), 3u);
  CHECK_EQ(log.at(0).width, 4);
  log.Enable(false);
}

TEST(CapacityOverflowIsCounted) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  for (uint64_t i = 0; i < kCmpCapacity + 500; ++i) {
    log.Record(i, i + 1, 8, true);
  }
  CHECK_EQ(log.size(), kCmpCapacity);
  CHECK(log.dropped() > 0);
  log.Enable(false);
}

TEST(FloatingPointHooksRecordBitPatterns) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_cov_trace_cmpd(1.5, 2.5);
  __sanitizer_cov_trace_cmpf(1.5f, 2.5f);
  CHECK_EQ(log.size(), 2u);
  CHECK_EQ(log.at(0).width, 8);
  CHECK_EQ(log.at(1).width, 4);
  CHECK_EQ(log.at(0).is_const, 0);
  log.Enable(false);
}

TEST(EqualFloatingPointOperandsAreIgnored) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_cov_trace_cmpd(3.25, 3.25);
  CHECK_EQ(log.size(), 0u);
  log.Enable(false);
}

TEST(MemoryCompareHookRecordsBothSides) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_weak_hook_memcmp(nullptr, "TLV1", "ABCD", 4, 1);
  CHECK_EQ(log.size(), 1u);
  CHECK_EQ(log.at(0).width, 4);
  CHECK_EQ(log.at(0).is_const, 1);
  const Bytes encoded = EncodeValue(log.at(0).a, 4, false);
  CHECK_EQ(encoded[0], 'T');
  CHECK_EQ(encoded[3], '1');
  log.Enable(false);
}

TEST(MemoryCompareHookIgnoresEqualBuffers) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_weak_hook_memcmp(nullptr, "SAME", "SAME", 4, 0);
  __sanitizer_weak_hook_memcmp(nullptr, "a", "b", 1, 1);
  CHECK_EQ(log.size(), 0u);
  log.Enable(false);
}

TEST(StringCompareHookClampsToEightBytes) {
  CmpLog& log = CmpLog::Get();
  log.Enable(true);
  log.Clear();
  __sanitizer_weak_hook_strcmp(nullptr, "averylongstring", "anotherlongstring", 1);
  CHECK_EQ(log.size(), 1u);
  CHECK_EQ(log.at(0).width, 8);
  log.Enable(false);
}

TEST(EncodeValueHandlesBothByteOrders) {
  const Bytes little = EncodeValue(0x11223344u, 4, false);
  CHECK_EQ(little[0], 0x44);
  CHECK_EQ(little[3], 0x11);
  const Bytes big = EncodeValue(0x11223344u, 4, true);
  CHECK_EQ(big[0], 0x11);
  CHECK_EQ(big[3], 0x44);
}

TEST(InterestingValuesExcludeTrivialOnes) {
  CHECK(!ValueIsInteresting(0, 4));
  CHECK(!ValueIsInteresting(3, 4));
  CHECK(!ValueIsInteresting(0xffffu, 2));
  CHECK(!ValueIsInteresting(200, 1));
  CHECK(ValueIsInteresting(0xdeadbeefu, 4));
}

TEST_MAIN("cmplog")
