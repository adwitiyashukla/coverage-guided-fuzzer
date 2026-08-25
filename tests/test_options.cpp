#include "options.h"

#include <string>
#include <vector>

#include "check.h"

using namespace fuzz;

namespace {

bool Parse(const std::vector<std::string>& arguments, Options* options, std::string* error) {
  std::vector<char*> argv;
  argv.push_back(const_cast<char*>("fuzz_test"));
  for (const std::string& argument : arguments) {
    argv.push_back(const_cast<char*>(argument.c_str()));
  }
  return ParseOptions(static_cast<int>(argv.size()), argv.data(), options, error);
}

}

TEST(DefaultsAreSensible) {
  Options options;
  std::string error;
  CHECK(Parse({}, &options, &error));
  CHECK_EQ(options.command, std::string("fuzz"));
  CHECK_EQ(options.max_len, 4096u);
  CHECK_EQ(options.timeout_ms, 1000u);
  CHECK(options.use_fork);
  CHECK(options.deterministic);
  CHECK(options.use_cmplog);
}

TEST(CommandAndPositionalsAreSeparated) {
  Options options;
  std::string error;
  CHECK(Parse({"cmin", "in", "out"}, &options, &error));
  CHECK_EQ(options.command, std::string("cmin"));
  CHECK_EQ(options.positional.size(), 2u);
  CHECK_EQ(options.positional[0], std::string("in"));
  CHECK_EQ(options.positional[1], std::string("out"));
}

TEST(NumericFlagsAreParsed) {
  Options options;
  std::string error;
  CHECK(Parse({"fuzz", "-max_len=128", "-runs=999", "-workers=4", "-seed=17"}, &options, &error));
  CHECK_EQ(options.max_len, 128u);
  CHECK_EQ(options.max_runs, 999u);
  CHECK_EQ(options.workers, 4u);
  CHECK_EQ(options.seed, 17u);
}

TEST(BooleanFlagsAcceptBothForms) {
  Options options;
  std::string error;
  CHECK(Parse({"fuzz", "-fork=0", "-cmp=false", "-deterministic=no"}, &options, &error));
  CHECK(!options.use_fork);
  CHECK(!options.use_cmplog);
  CHECK(!options.deterministic);
}

TEST(DoubleDashIsAccepted) {
  Options options;
  std::string error;
  CHECK(Parse({"fuzz", "--max_len=64"}, &options, &error));
  CHECK_EQ(options.max_len, 64u);
}

TEST(UnknownOptionIsRejected) {
  Options options;
  std::string error;
  CHECK(!Parse({"fuzz", "-nonsense=1"}, &options, &error));
  CHECK(!error.empty());
}

TEST(BadNumberIsRejected) {
  Options options;
  std::string error;
  CHECK(!Parse({"fuzz", "-max_len=abc"}, &options, &error));
  CHECK(!error.empty());
}

TEST(ZeroLengthIsRejected) {
  Options options;
  std::string error;
  CHECK(!Parse({"fuzz", "-max_len=0"}, &options, &error));
}

TEST(HelpStopsParsing) {
  Options options;
  std::string error;
  CHECK(Parse({"fuzz", "--help", "-nonsense=1"}, &options, &error));
  CHECK(options.help);
}

TEST(UsageMentionsEveryCommand) {
  const std::string usage = UsageText("fuzz_json");
  CHECK(usage.find("fuzz") != std::string::npos);
  CHECK(usage.find("tmin") != std::string::npos);
  CHECK(usage.find("cmin") != std::string::npos);
  CHECK(usage.find("cov") != std::string::npos);
  CHECK(usage.find("run") != std::string::npos);
}

TEST_MAIN("options")
