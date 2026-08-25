#ifndef FUZZ_TARGETS_INI_PARSER_H_
#define FUZZ_TARGETS_INI_PARSER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace inilite {

struct Setting {
  std::string section;
  std::string key;
  std::string value;
};

class Config {
 public:
  bool Parse(const uint8_t* data, size_t size);
  const std::vector<Setting>& settings() const { return settings_; }
  const std::string& error() const { return error_; }

 private:
  std::vector<Setting> settings_;
  std::string error_;
};

}

#endif
