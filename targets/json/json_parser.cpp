#include "json_parser.h"

#include <cstdlib>
#include <cstring>

#include "fuzz/target.h"

namespace jsonlite {
namespace {

constexpr uint32_t kMaxDepth = 200;
constexpr size_t kNumberCapacity = 32;

bool IsDigit(uint8_t c) {
  return c >= '0' && c <= '9';
}

int HexDigit(uint8_t c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

void AppendCodepoint(std::string* out, uint32_t codepoint) {
  if (codepoint < 0x80) {
    out->push_back(static_cast<char>(codepoint));
  } else if (codepoint < 0x800) {
    out->push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
    out->push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
  } else {
    out->push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
    out->push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3f)));
    out->push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
  }
}

}

Document::~Document() {
  for (Value* value : pool_) {
    delete value;
  }
}

Value* Document::NewValue() {
  Value* value = new Value();
  pool_.push_back(value);
  return value;
}

void Document::SkipWhitespace() {
  while (position_ < size_) {
    const uint8_t c = data_[position_];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
      ++position_;
    } else {
      break;
    }
  }
}

bool Document::ParseLiteral(const char* text, size_t length) {
  if (size_ - position_ < length) {
    error_ = "truncated literal";
    return false;
  }
  if (std::memcmp(data_ + position_, text, length) != 0) {
    error_ = "unknown literal";
    return false;
  }
  position_ += length;
  return true;
}

bool Document::ParseString(std::string* out) {
  FUZZ_COVER(11);
  if (Peek() != '"') {
    error_ = "expected string";
    return false;
  }
  ++position_;
  out->clear();
  while (position_ < size_) {
    const uint8_t c = data_[position_++];
    if (c == '"') {
      return true;
    }
    if (c != '\\') {
      out->push_back(static_cast<char>(c));
      continue;
    }
    if (position_ >= size_) {
      error_ = "truncated escape";
      return false;
    }
    const uint8_t escape = data_[position_++];
    switch (escape) {
      case 'n':
        out->push_back('\n');
        break;
      case 't':
        out->push_back('\t');
        break;
      case 'r':
        out->push_back('\r');
        break;
      case 'b':
        out->push_back('\b');
        break;
      case 'f':
        out->push_back('\f');
        break;
      case '/':
        out->push_back('/');
        break;
      case '"':
        out->push_back('"');
        break;
      case '\\':
        out->push_back('\\');
        break;
      case 'u': {
        FUZZ_COVER(12);
        if (position_ + 4 > size_) {
          error_ = "truncated unicode escape";
          return false;
        }
        uint32_t codepoint = 0;
        for (int i = 0; i < 4; ++i) {
          const int digit = HexDigit(data_[position_ + i]);
          if (digit < 0) {
            error_ = "bad unicode escape";
            return false;
          }
          codepoint = (codepoint << 4) | static_cast<uint32_t>(digit);
        }
        position_ += 4;
        AppendCodepoint(out, codepoint);
        break;
      }
      default:
        error_ = "unknown escape";
        return false;
    }
  }
  error_ = "unterminated string";
  return false;
}

bool Document::ParseNumber(Value* value) {
  FUZZ_COVER(13);
  const size_t start = position_;
  if (Peek() == '-') {
    ++position_;
  }
  while (position_ < size_ && IsDigit(data_[position_])) {
    ++position_;
  }
  if (position_ < size_ && data_[position_] == '.') {
    ++position_;
    while (position_ < size_ && IsDigit(data_[position_])) {
      ++position_;
    }
  }
  if (position_ < size_ && (data_[position_] == 'e' || data_[position_] == 'E')) {
    ++position_;
    if (position_ < size_ && (data_[position_] == '+' || data_[position_] == '-')) {
      ++position_;
    }
    while (position_ < size_ && IsDigit(data_[position_])) {
      ++position_;
    }
  }
  if (position_ == start) {
    error_ = "empty number";
    return false;
  }
  char text[kNumberCapacity];
  const size_t length = position_ - start;
  std::memcpy(text, data_ + start, length);
  text[length] = '\0';
  value->kind = ValueKind::kNumber;
  value->number = std::strtod(text, nullptr);
  return true;
}

bool Document::ParseArray(Value* value) {
  FUZZ_COVER(14);
  ++position_;
  value->kind = ValueKind::kArray;
  SkipWhitespace();
  if (Peek() == ']') {
    ++position_;
    return true;
  }
  while (true) {
    Value* element = nullptr;
    if (!ParseValue(&element)) {
      return false;
    }
    value->elements.push_back(element);
    SkipWhitespace();
    const uint8_t c = Peek();
    if (c == ',') {
      ++position_;
      SkipWhitespace();
      continue;
    }
    if (c == ']') {
      ++position_;
      return true;
    }
    error_ = "expected comma or end of array";
    return false;
  }
}

bool Document::ParseObject(Value* value) {
  FUZZ_COVER(15);
  ++position_;
  value->kind = ValueKind::kObject;
  SkipWhitespace();
  if (Peek() == '}') {
    ++position_;
    return true;
  }
  while (true) {
    SkipWhitespace();
    Member member;
    if (!ParseString(&member.key)) {
      return false;
    }
    SkipWhitespace();
    if (Peek() != ':') {
      error_ = "expected colon";
      return false;
    }
    ++position_;
    SkipWhitespace();
    if (!ParseValue(&member.value)) {
      return false;
    }
    value->members.push_back(member);
    SkipWhitespace();
    const uint8_t c = Peek();
    if (c == ',') {
      ++position_;
      continue;
    }
    if (c == '}') {
      ++position_;
      return true;
    }
    error_ = "expected comma or end of object";
    return false;
  }
}

bool Document::ParseValue(Value** out) {
  SkipWhitespace();
  if (AtEnd()) {
    error_ = "unexpected end of input";
    return false;
  }
  if (depth_ >= kMaxDepth) {
    error_ = "nesting too deep";
    return false;
  }
  Value* value = NewValue();
  *out = value;
  const uint8_t c = Peek();
  if (c == '{') {
    ++depth_;
    const bool parsed = ParseObject(value);
    --depth_;
    return parsed;
  }
  if (c == '[') {
    ++depth_;
    const bool parsed = ParseArray(value);
    --depth_;
    return parsed;
  }
  if (c == '"') {
    value->kind = ValueKind::kString;
    return ParseString(&value->text);
  }
  if (c == 't') {
    if (!ParseLiteral("true", 4)) {
      return false;
    }
    value->kind = ValueKind::kBool;
    value->boolean = true;
    return true;
  }
  if (c == 'f') {
    if (!ParseLiteral("false", 5)) {
      return false;
    }
    value->kind = ValueKind::kBool;
    value->boolean = false;
    return true;
  }
  if (c == 'n') {
    if (!ParseLiteral("null", 4)) {
      return false;
    }
    value->kind = ValueKind::kNull;
    return true;
  }
  return ParseNumber(value);
}

bool Document::Parse(const uint8_t* data, size_t size) {
  data_ = data;
  size_ = size;
  position_ = 0;
  depth_ = 0;
  error_.clear();
  root_ = nullptr;
  if (!ParseValue(&root_)) {
    return false;
  }
  SkipWhitespace();
  if (!AtEnd()) {
    error_ = "trailing data";
    return false;
  }
  return true;
}

}
