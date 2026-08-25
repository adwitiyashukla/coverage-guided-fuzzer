#ifndef FUZZ_DICTIONARY_H_
#define FUZZ_DICTIONARY_H_

#include <cstddef>
#include <string>
#include <vector>

#include "common.h"
#include "rng.h"

namespace fuzz {

class Dictionary {
 public:
  static constexpr size_t kMaxTokens = 4096;
  static constexpr size_t kMaxTokenSize = 128;

  bool LoadFile(const std::string& path, std::string* error);
  bool Add(const Bytes& token);
  size_t size() const { return tokens_.size(); }
  bool empty() const { return tokens_.empty(); }
  const Bytes& at(size_t index) const { return tokens_[index]; }
  const Bytes& Pick(Rng* rng) const;
  size_t user_tokens() const { return user_tokens_; }
  void MarkUserTokens();
  void Clear();

 private:
  std::vector<Bytes> tokens_;
  std::vector<uint64_t> hashes_;
  size_t user_tokens_ = 0;
};

bool ParseDictionaryLine(const std::string& line, Bytes* token);

}

#endif
