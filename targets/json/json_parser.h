#ifndef FUZZ_TARGETS_JSON_PARSER_H_
#define FUZZ_TARGETS_JSON_PARSER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace jsonlite {

enum class ValueKind { kNull, kBool, kNumber, kString, kArray, kObject };

struct Value;

struct Member {
  std::string key;
  Value* value;
};

struct Value {
  ValueKind kind = ValueKind::kNull;
  bool boolean = false;
  double number = 0.0;
  std::string text;
  std::vector<Value*> elements;
  std::vector<Member> members;
};

class Document {
 public:
  ~Document();
  bool Parse(const uint8_t* data, size_t size);
  const Value* root() const { return root_; }
  const std::string& error() const { return error_; }

 private:
  Value* NewValue();
  bool ParseValue(Value** out);
  bool ParseString(std::string* out);
  bool ParseNumber(Value* value);
  bool ParseArray(Value* value);
  bool ParseObject(Value* value);
  bool ParseLiteral(const char* text, size_t length);
  void SkipWhitespace();
  bool AtEnd() const { return position_ >= size_; }
  uint8_t Peek() const { return position_ < size_ ? data_[position_] : 0; }

  const uint8_t* data_ = nullptr;
  size_t size_ = 0;
  size_t position_ = 0;
  uint32_t depth_ = 0;
  std::string error_;
  Value* root_ = nullptr;
  std::vector<Value*> pool_;
};

}

#endif
