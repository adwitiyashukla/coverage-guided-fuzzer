#include "ini_parser.h"

#include <cstring>

#include "fuzz/target.h"

namespace inilite {
namespace {

constexpr size_t kSectionCapacity = 64;

size_t LineEnd(const uint8_t* data, size_t size, size_t start) {
  size_t position = start;
  while (position < size && data[position] != '\n') {
    ++position;
  }
  return position;
}

std::string Trim(const uint8_t* data, size_t begin, size_t end) {
  while (begin < end && (data[begin] == ' ' || data[begin] == '\t' || data[begin] == '\r')) {
    ++begin;
  }
  while (end > begin && (data[end - 1] == ' ' || data[end - 1] == '\t' || data[end - 1] == '\r')) {
    --end;
  }
  return std::string(reinterpret_cast<const char*>(data + begin), end - begin);
}

}

bool Config::Parse(const uint8_t* data, size_t size) {
  char section[kSectionCapacity];
  section[0] = '\0';
  settings_.clear();
  error_.clear();
  size_t position = 0;
  while (position < size) {
    const size_t end = LineEnd(data, size, position);
    size_t begin = position;
    position = end + 1;
    while (begin < end && (data[begin] == ' ' || data[begin] == '\t')) {
      ++begin;
    }
    if (begin >= end) {
      continue;
    }
    if (data[begin] == ';' || data[begin] == '#') {
      FUZZ_COVER(31);
      continue;
    }
    if (data[begin] == '[') {
      FUZZ_COVER(32);
      size_t close = begin + 1;
      while (close < end && data[close] != ']') {
        ++close;
      }
      if (close >= end) {
        error_ = "unterminated section";
        return false;
      }
      const size_t length = close - begin - 1;
      std::memcpy(section, data + begin + 1, length);
      section[length] = '\0';
      continue;
    }
    size_t separator = begin;
    while (separator < end && data[separator] != '=') {
      ++separator;
    }
    if (separator >= end) {
      FUZZ_COVER(33);
      error_ = "missing separator";
      return false;
    }
    Setting setting;
    setting.section = section;
    setting.key = Trim(data, begin, separator);
    setting.value = Trim(data, separator + 1, end);
    if (setting.key.empty()) {
      error_ = "empty key";
      return false;
    }
    FUZZ_COVER(34);
    settings_.push_back(std::move(setting));
  }
  return true;
}

}
