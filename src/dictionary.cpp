#include "dictionary.h"

#include <algorithm>
#include <fstream>

#include "hash.h"

namespace fuzz {
namespace {

int HexValue(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

}

bool ParseDictionaryLine(const std::string& line, Bytes* token) {
  size_t begin = line.find('"');
  if (begin == std::string::npos) {
    return false;
  }
  size_t end = line.rfind('"');
  if (end == begin) {
    return false;
  }
  token->clear();
  for (size_t i = begin + 1; i < end; ++i) {
    char c = line[i];
    if (c != '\\') {
      token->push_back(static_cast<uint8_t>(c));
      continue;
    }
    if (i + 1 >= end) {
      return false;
    }
    char next = line[++i];
    if (next == 'x') {
      if (i + 2 >= end) {
        return false;
      }
      const int high = HexValue(line[i + 1]);
      const int low = HexValue(line[i + 2]);
      if (high < 0 || low < 0) {
        return false;
      }
      token->push_back(static_cast<uint8_t>((high << 4) | low));
      i += 2;
    } else if (next == '\\') {
      token->push_back('\\');
    } else if (next == '"') {
      token->push_back('"');
    } else if (next == 'n') {
      token->push_back('\n');
    } else if (next == 'r') {
      token->push_back('\r');
    } else if (next == 't') {
      token->push_back('\t');
    } else if (next == '0') {
      token->push_back('\0');
    } else {
      return false;
    }
  }
  return !token->empty();
}

bool Dictionary::LoadFile(const std::string& path, std::string* error) {
  std::ifstream file(path);
  if (!file.is_open()) {
    *error = "cannot open dictionary " + path;
    return false;
  }
  std::string line;
  size_t number = 0;
  while (std::getline(file, line)) {
    ++number;
    size_t first = line.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
      continue;
    }
    if (line[first] == '#') {
      continue;
    }
    Bytes token;
    if (!ParseDictionaryLine(line, &token)) {
      *error = "bad dictionary entry at line " + std::to_string(number);
      return false;
    }
    Add(token);
  }
  MarkUserTokens();
  return true;
}

bool Dictionary::Add(const Bytes& token) {
  if (token.empty() || token.size() > kMaxTokenSize || tokens_.size() >= kMaxTokens) {
    return false;
  }
  const uint64_t digest = HashBytes(token.data(), token.size(), 0x51ed270bULL);
  if (std::find(hashes_.begin(), hashes_.end(), digest) != hashes_.end()) {
    return false;
  }
  hashes_.push_back(digest);
  tokens_.push_back(token);
  return true;
}

const Bytes& Dictionary::Pick(Rng* rng) const {
  return tokens_[rng->Below(static_cast<uint32_t>(tokens_.size()))];
}

void Dictionary::MarkUserTokens() {
  user_tokens_ = tokens_.size();
}

void Dictionary::Clear() {
  tokens_.clear();
  hashes_.clear();
  user_tokens_ = 0;
}

}
