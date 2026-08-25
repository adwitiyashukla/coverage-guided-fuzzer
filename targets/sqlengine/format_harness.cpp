#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

#include "db/database.h"
#include "exec/executor.h"
#include "fuzz/target.h"

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

std::string ScratchPath() {
#if defined(_WIN32)
  const int pid = _getpid();
#else
  const int pid = static_cast<int>(getpid());
#endif
  return "fuzz_sqlengine_" + std::to_string(pid) + ".db";
}

bool WriteScratch(const std::string& path, const uint8_t* data, size_t size) {
  std::FILE* file = std::fopen(path.c_str(), "wb");
  if (file == nullptr) {
    return false;
  }
  const size_t written = std::fwrite(data, 1, size, file);
  std::fclose(file);
  return written == size;
}

}

extern "C" int FuzzTestOneInput(const uint8_t* data, size_t size) {
  if (size < 64 || size > (1u << 20)) {
    return 0;
  }
  const std::string path = ScratchPath();
  if (!WriteScratch(path, data, size)) {
    return 0;
  }

  sqldb::Database database;
  sqldb::Options options;
  options.synchronous = false;
  options.buffer_pool_frames = 16;
  const sqldb::Status opened = database.Open(path, options);
  if (opened.ok()) {
    FUZZ_COVER(81);
    sqldb::ResultSet result;
    if (database.Execute("SELECT * FROM users", &result).ok()) {
      FUZZ_COVER(82);
    }
    if (database.Execute("INSERT INTO users VALUES (4242, 'fuzz', 4.5)", &result).ok()) {
      FUZZ_COVER(83);
    }
    if (database.Execute("SELECT name FROM users WHERE id > 1 ORDER BY name", &result).ok()) {
      FUZZ_COVER(84);
    }
    database.Close();
  }
  std::remove(path.c_str());
  return 0;
}
