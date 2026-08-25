#include "options.h"

#include <cstdlib>
#include <cstring>

namespace fuzz {
namespace {

bool ParseUnsigned(const std::string& text, uint64_t* out) {
  if (text.empty()) {
    return false;
  }
  char* end = nullptr;
  const unsigned long long value = std::strtoull(text.c_str(), &end, 10);
  if (end == nullptr || *end != '\0') {
    return false;
  }
  *out = static_cast<uint64_t>(value);
  return true;
}

bool ParseBool(const std::string& text, bool* out) {
  if (text == "1" || text == "true" || text == "yes") {
    *out = true;
    return true;
  }
  if (text == "0" || text == "false" || text == "no") {
    *out = false;
    return true;
  }
  return false;
}

}

bool ParseOptions(int argc, char** argv, Options* options, std::string* error) {
  bool command_seen = false;
  for (int i = 1; i < argc; ++i) {
    std::string argument = argv[i];
    if (argument == "-h" || argument == "--help" || argument == "help") {
      options->help = true;
      return true;
    }
    if (!argument.empty() && argument[0] == '-') {
      const size_t equals = argument.find('=');
      std::string name =
          equals == std::string::npos ? argument.substr(1) : argument.substr(1, equals - 1);
      std::string value = equals == std::string::npos ? "" : argument.substr(equals + 1);
      if (!name.empty() && name[0] == '-') {
        name = name.substr(1);
      }
      uint64_t number = 0;
      bool flag = false;
      if (name == "out" || name == "o") {
        options->output_dir = value;
      } else if (name == "dict") {
        options->dictionary_path = value;
      } else if (name == "stats_csv") {
        options->stats_csv = value;
      } else if (name == "max_len") {
        if (!ParseUnsigned(value, &number)) {
          *error = "bad value for max_len";
          return false;
        }
        options->max_len = static_cast<size_t>(number);
      } else if (name == "timeout_ms") {
        if (!ParseUnsigned(value, &options->timeout_ms)) {
          *error = "bad value for timeout_ms";
          return false;
        }
      } else if (name == "rss_limit_mb") {
        if (!ParseUnsigned(value, &options->rss_limit_mb)) {
          *error = "bad value for rss_limit_mb";
          return false;
        }
      } else if (name == "seed") {
        if (!ParseUnsigned(value, &options->seed)) {
          *error = "bad value for seed";
          return false;
        }
      } else if (name == "runs") {
        if (!ParseUnsigned(value, &options->max_runs)) {
          *error = "bad value for runs";
          return false;
        }
      } else if (name == "max_time") {
        if (!ParseUnsigned(value, &options->max_time_s)) {
          *error = "bad value for max_time";
          return false;
        }
      } else if (name == "workers") {
        if (!ParseUnsigned(value, &number) || number == 0) {
          *error = "bad value for workers";
          return false;
        }
        options->workers = static_cast<uint32_t>(number);
      } else if (name == "persist") {
        if (!ParseUnsigned(value, &number) || number == 0) {
          *error = "bad value for persist";
          return false;
        }
        options->persist = static_cast<uint32_t>(number);
      } else if (name == "status_interval_ms") {
        if (!ParseUnsigned(value, &number)) {
          *error = "bad value for status_interval_ms";
          return false;
        }
        options->status_interval_ms = static_cast<uint32_t>(number);
      } else if (name == "trim_limit") {
        if (!ParseUnsigned(value, &number)) {
          *error = "bad value for trim_limit";
          return false;
        }
        options->trim_limit = static_cast<uint32_t>(number);
      } else if (name == "fork") {
        if (!ParseBool(value, &options->use_fork)) {
          *error = "bad value for fork";
          return false;
        }
      } else if (name == "deterministic") {
        if (!ParseBool(value, &options->deterministic)) {
          *error = "bad value for deterministic";
          return false;
        }
      } else if (name == "cmp") {
        if (!ParseBool(value, &options->use_cmplog)) {
          *error = "bad value for cmp";
          return false;
        }
      } else if (name == "quiet") {
        if (!ParseBool(value, &flag)) {
          *error = "bad value for quiet";
          return false;
        }
        options->quiet = flag;
      } else if (name == "final_stats") {
        if (!ParseBool(value, &options->print_final_stats)) {
          *error = "bad value for final_stats";
          return false;
        }
      } else if (name == "require_crash") {
        if (!ParseBool(value, &options->require_crash)) {
          *error = "bad value for require_crash";
          return false;
        }
      } else if (name == "exit_on_crash") {
        if (!ParseBool(value, &options->exit_on_crash)) {
          *error = "bad value for exit_on_crash";
          return false;
        }
      } else {
        *error = "unknown option " + argument;
        return false;
      }
      continue;
    }
    if (!command_seen) {
      options->command = argument;
      command_seen = true;
    } else {
      options->positional.push_back(argument);
    }
  }
  if (options->max_len == 0) {
    *error = "max_len must be greater than zero";
    return false;
  }
  return true;
}

std::string UsageText(const std::string& program) {
  std::string text;
  text += "usage: " + program + " <command> [inputs] [options]\n";
  text += "\n";
  text += "commands:\n";
  text += "  fuzz <corpus_dir>      run the fuzzing loop\n";
  text += "  run <file...>          execute the target once per file\n";
  text += "  tmin <file>            shrink a crashing input\n";
  text += "  cmin <in_dir> <out>    minimize a corpus to the smallest covering set\n";
  text += "  cov <corpus_dir>       report coverage reached by a corpus\n";
  text += "  bench [file]           measure executions per second\n";
  text += "\n";
  text += "options:\n";
  text += "  -out=DIR               findings directory (default findings)\n";
  text += "  -max_len=N             maximum input size in bytes (default 4096)\n";
  text += "  -timeout_ms=N          per execution timeout (default 1000)\n";
  text += "  -rss_limit_mb=N        per execution memory limit (default 2048)\n";
  text += "  -seed=N                random seed, 0 picks one from the clock\n";
  text += "  -runs=N                stop after N executions\n";
  text += "  -max_time=N            stop after N seconds\n";
  text += "  -workers=N             parallel worker processes (default 1)\n";
  text += "  -fork=0|1              isolate each execution in a child process\n";
  text += "  -persist=N             executions per child process in fork mode\n";
  text += "  -deterministic=0|1     run deterministic stages on new inputs\n";
  text += "  -cmp=0|1               use comparison tracing for tokens and input to state\n";
  text += "  -dict=FILE             load a token dictionary\n";
  text += "  -stats_csv=FILE        append a stats row every status interval\n";
  text += "  -trim_limit=N          trimming rounds per new input\n";
  text += "  -exit_on_crash=0|1     stop the run on the first new crash\n";
  text += "  -require_crash=0|1     exit non zero unless a crash was found\n";
  text += "  -quiet=0|1             suppress the status view\n";
  return text;
}

}
