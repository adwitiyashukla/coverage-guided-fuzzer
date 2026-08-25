#ifndef FUZZ_TESTS_CHECK_H_
#define FUZZ_TESTS_CHECK_H_

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace testing {

struct TestCase {
  const char* name;
  void (*body)();
};

inline std::vector<TestCase>& Registry() {
  static std::vector<TestCase> registry;
  return registry;
}

inline int& Failures() {
  static int failures = 0;
  return failures;
}

inline std::string& ProgramPath() {
  static std::string path;
  return path;
}

struct Registrar {
  Registrar(const char* name, void (*body)()) { Registry().push_back(TestCase{name, body}); }
};

inline int RunAll(const char* suite, int argc, char** argv) {
  if (argc > 0) {
    ProgramPath() = argv[0];
  }
  int failed = 0;
  for (const TestCase& test : Registry()) {
    const int before = Failures();
    test.body();
    const bool ok = Failures() == before;
    if (!ok) {
      ++failed;
    }
    std::printf("%s %s.%s\n", ok ? "pass" : "FAIL", suite, test.name);
  }
  std::printf("%s: %zu tests, %d failed\n", suite, Registry().size(), failed);
  std::fflush(stdout);
  return failed == 0 ? 0 : 1;
}

}

#define TEST(name)                                         \
  static void name();                                      \
  static testing::Registrar registrar_##name(#name, name); \
  static void name()

#define CHECK(condition)                                                            \
  do {                                                                              \
    if (!(condition)) {                                                             \
      std::printf("  check failed at %s:%d: %s\n", __FILE__, __LINE__, #condition); \
      ++testing::Failures();                                                        \
      return;                                                                       \
    }                                                                               \
  } while (false)

#define CHECK_EQ(left, right)                                                                \
  do {                                                                                       \
    if (!((left) == (right))) {                                                              \
      std::printf("  check failed at %s:%d: %s == %s\n", __FILE__, __LINE__, #left, #right); \
      ++testing::Failures();                                                                 \
      return;                                                                                \
    }                                                                                        \
  } while (false)

#define TEST_MAIN(suite)                       \
  int main(int argc, char** argv) {            \
    return testing::RunAll(suite, argc, argv); \
  }

#endif
