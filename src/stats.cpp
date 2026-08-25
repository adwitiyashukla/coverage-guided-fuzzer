#include "stats.h"

#include <cstdio>
#include <string>

#include "common.h"
#include "fs.h"

namespace fuzz {

uint64_t Stats::ElapsedMicros() const {
  const uint64_t now = NowMicros();
  return now > start_us ? now - start_us : 1;
}

double Stats::ExecutionsPerSecond() const {
  const double seconds = static_cast<double>(ElapsedMicros()) / 1e6;
  if (seconds <= 0.0) {
    return 0.0;
  }
  return static_cast<double>(execs) / seconds;
}

StatusView::StatusView(bool enabled, uint32_t interval_ms, const std::string& csv_path)
    : enabled_(enabled), interval_ms_(interval_ms), csv_path_(csv_path) {}

void StatusView::WriteCsvHeader() {
  if (csv_path_.empty() || header_written_) {
    return;
  }
  WriteFileText(csv_path_,
                "elapsed_s,execs,execs_per_sec,corpus,favored,edges,crashes,unique_crashes,hangs,"
                "unique_hangs,cycles,tokens\n");
  header_written_ = true;
}

void StatusView::MaybeRender(const Stats& stats, bool force) {
  const uint64_t now = NowMicros();
  if (!force && now - last_render_us_ < static_cast<uint64_t>(interval_ms_) * 1000ULL) {
    return;
  }
  last_render_us_ = now;

  if (!csv_path_.empty()) {
    WriteCsvHeader();
    char row[512];
    std::snprintf(row, sizeof(row), "%.1f,%llu,%.0f,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
                  static_cast<double>(stats.ElapsedMicros()) / 1e6,
                  static_cast<unsigned long long>(stats.execs), stats.ExecutionsPerSecond(),
                  static_cast<unsigned long long>(stats.corpus_count),
                  static_cast<unsigned long long>(stats.favored),
                  static_cast<unsigned long long>(stats.edges),
                  static_cast<unsigned long long>(stats.crashes),
                  static_cast<unsigned long long>(stats.unique_crashes),
                  static_cast<unsigned long long>(stats.hangs),
                  static_cast<unsigned long long>(stats.unique_hangs),
                  static_cast<unsigned long long>(stats.cycles),
                  static_cast<unsigned long long>(stats.tokens));
    AppendFileText(csv_path_, row);
  }

  if (!enabled_) {
    return;
  }
  char line[512];
  const int written = std::snprintf(
      line, sizeof(line),
      "[%s] execs %s (%.0f/s) corpus %llu/%llu edges %llu crashes %llu hangs %llu cycles %llu "
      "stage %s",
      HumanDuration(stats.ElapsedMicros()).c_str(), HumanCount(stats.execs).c_str(),
      stats.ExecutionsPerSecond(), static_cast<unsigned long long>(stats.favored),
      static_cast<unsigned long long>(stats.corpus_count),
      static_cast<unsigned long long>(stats.edges),
      static_cast<unsigned long long>(stats.unique_crashes),
      static_cast<unsigned long long>(stats.unique_hangs),
      static_cast<unsigned long long>(stats.cycles), stats.stage.c_str());
  std::string text(line, written > 0 ? static_cast<size_t>(written) : 0);
  if (text.size() < last_width_) {
    text.append(last_width_ - text.size(), ' ');
  }
  last_width_ = text.size();
  std::fprintf(stderr, "\r%s", text.c_str());
  std::fflush(stderr);
}

void StatusView::Finish(const Stats& stats, const std::string& backend,
                        const std::string& executor) {
  if (enabled_) {
    std::fprintf(stderr, "\n");
  }
  std::printf("coverage backend  %s\n", backend.c_str());
  std::printf("executor          %s\n", executor.c_str());
  std::printf("elapsed           %s\n", HumanDuration(stats.ElapsedMicros()).c_str());
  std::printf("executions        %llu\n", static_cast<unsigned long long>(stats.execs));
  std::printf("executions/sec    %.0f\n", stats.ExecutionsPerSecond());
  std::printf("corpus entries    %llu\n", static_cast<unsigned long long>(stats.corpus_count));
  std::printf("favored entries   %llu\n", static_cast<unsigned long long>(stats.favored));
  std::printf("edges covered     %llu\n", static_cast<unsigned long long>(stats.edges));
  std::printf("unique crashes    %llu\n", static_cast<unsigned long long>(stats.unique_crashes));
  std::printf("total crashes     %llu\n", static_cast<unsigned long long>(stats.crashes));
  std::printf("unique hangs      %llu\n", static_cast<unsigned long long>(stats.unique_hangs));
  std::printf("queue cycles      %llu\n", static_cast<unsigned long long>(stats.cycles));
  std::printf("dictionary tokens %llu\n", static_cast<unsigned long long>(stats.tokens));
  std::printf("input to state    %llu\n", static_cast<unsigned long long>(stats.i2s_hits));
  std::printf("trimmed bytes     %llu\n", static_cast<unsigned long long>(stats.trimmed_bytes));
  std::fflush(stdout);
}

}
