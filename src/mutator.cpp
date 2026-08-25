#include "mutator.h"

#include <algorithm>
#include <cstring>

namespace fuzz {
namespace {

const std::vector<int8_t> kInteresting8 = {-128, -1, 0, 1, 16, 32, 64, 100, 127};
const std::vector<int16_t> kInteresting16 = {-128, -1,   0,      1,    16,   32,  64,
                                             100,  127,  -32768, -129, 128,  255, 256,
                                             512,  1000, 1024,   4096, 32767};
const std::vector<int32_t> kInteresting32 = {
    -128,       -1,     0,     1,     16,    32,        64,        100,  127,   -32768,
    -129,       128,    255,   256,   512,   1000,      1024,      4096, 32767, -2147483647 - 1,
    -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647};

void ReadValue(const uint8_t* data, uint8_t width, bool big_endian, uint64_t* out) {
  uint64_t value = 0;
  for (uint8_t i = 0; i < width; ++i) {
    const uint8_t byte = big_endian ? data[width - 1 - i] : data[i];
    value |= static_cast<uint64_t>(byte) << (8 * i);
  }
  *out = value;
}

void WriteValue(uint8_t* data, uint64_t value, uint8_t width, bool big_endian) {
  for (uint8_t i = 0; i < width; ++i) {
    const uint8_t byte = static_cast<uint8_t>((value >> (8 * i)) & 0xff);
    if (big_endian) {
      data[width - 1 - i] = byte;
    } else {
      data[i] = byte;
    }
  }
}

}

const std::vector<int8_t>& Interesting8() {
  return kInteresting8;
}
const std::vector<int16_t>& Interesting16() {
  return kInteresting16;
}
const std::vector<int32_t>& Interesting32() {
  return kInteresting32;
}

Mutator::Mutator(Rng* rng, const Dictionary* dictionary, size_t max_size)
    : rng_(rng), dictionary_(dictionary), max_size_(max_size) {}

void Mutator::Havoc(Bytes* input, const Bytes* splice_source) {
  if (input->empty()) {
    input->push_back(static_cast<uint8_t>(rng_->Below(256)));
  }
  const uint32_t stack = 1u << (1 + rng_->Below(7));
  for (uint32_t i = 0; i < stack; ++i) {
    ApplyOne(input, splice_source);
  }
  if (input->size() > max_size_) {
    input->resize(max_size_);
  }
}

void Mutator::ApplyOne(Bytes* input, const Bytes* splice_source) {
  const bool has_dict = dictionary_ != nullptr && !dictionary_->empty();
  const bool has_splice = splice_source != nullptr && splice_source->size() >= 2;
  const uint32_t choices = 15;
  uint32_t op = rng_->Below(choices);
  if (op == 11 && !has_dict) {
    op = 0;
  }
  if (op == 12 && !has_dict) {
    op = 1;
  }
  if (op == 13 && !has_splice) {
    op = 2;
  }
  const size_t size = input->size();
  switch (op) {
    case 0: {
      last_op_ = "flip-bit";
      const size_t position = rng_->Below(static_cast<uint32_t>(size));
      (*input)[position] ^= static_cast<uint8_t>(1u << rng_->Below(8));
      break;
    }
    case 1: {
      last_op_ = "set-byte";
      const size_t position = rng_->Below(static_cast<uint32_t>(size));
      (*input)[position] = static_cast<uint8_t>(rng_->Below(256));
      break;
    }
    case 2: {
      last_op_ = "interesting-8";
      const size_t position = rng_->Below(static_cast<uint32_t>(size));
      const int8_t value = kInteresting8[rng_->Below(static_cast<uint32_t>(kInteresting8.size()))];
      (*input)[position] = static_cast<uint8_t>(value);
      break;
    }
    case 3: {
      if (size < 2) {
        last_op_ = "set-byte";
        (*input)[rng_->Below(static_cast<uint32_t>(size))] = static_cast<uint8_t>(rng_->Below(256));
        break;
      }
      last_op_ = "interesting-16";
      const size_t position = rng_->Below(static_cast<uint32_t>(size - 1));
      const int16_t value =
          kInteresting16[rng_->Below(static_cast<uint32_t>(kInteresting16.size()))];
      WriteValue(input->data() + position, static_cast<uint16_t>(value), 2, rng_->OneIn(2));
      break;
    }
    case 4: {
      if (size < 4) {
        last_op_ = "set-byte";
        (*input)[rng_->Below(static_cast<uint32_t>(size))] = static_cast<uint8_t>(rng_->Below(256));
        break;
      }
      last_op_ = "interesting-32";
      const size_t position = rng_->Below(static_cast<uint32_t>(size - 3));
      const int32_t value =
          kInteresting32[rng_->Below(static_cast<uint32_t>(kInteresting32.size()))];
      WriteValue(input->data() + position, static_cast<uint32_t>(value), 4, rng_->OneIn(2));
      break;
    }
    case 5: {
      last_op_ = "arith-8";
      const size_t position = rng_->Below(static_cast<uint32_t>(size));
      const int delta = static_cast<int>(rng_->Between(1, kArithMax));
      if (rng_->OneIn(2)) {
        (*input)[position] = static_cast<uint8_t>((*input)[position] + delta);
      } else {
        (*input)[position] = static_cast<uint8_t>((*input)[position] - delta);
      }
      break;
    }
    case 6: {
      if (size < 2) {
        last_op_ = "flip-bit";
        (*input)[0] ^= static_cast<uint8_t>(1u << rng_->Below(8));
        break;
      }
      last_op_ = "arith-16";
      const size_t position = rng_->Below(static_cast<uint32_t>(size - 1));
      const bool big_endian = rng_->OneIn(2);
      uint64_t value = 0;
      ReadValue(input->data() + position, 2, big_endian, &value);
      const int delta = static_cast<int>(rng_->Between(1, kArithMax));
      value = rng_->OneIn(2) ? value + delta : value - delta;
      WriteValue(input->data() + position, value & 0xffff, 2, big_endian);
      break;
    }
    case 7: {
      if (size < 4) {
        last_op_ = "flip-bit";
        (*input)[rng_->Below(static_cast<uint32_t>(size))] ^=
            static_cast<uint8_t>(1u << rng_->Below(8));
        break;
      }
      last_op_ = "arith-32";
      const size_t position = rng_->Below(static_cast<uint32_t>(size - 3));
      const bool big_endian = rng_->OneIn(2);
      uint64_t value = 0;
      ReadValue(input->data() + position, 4, big_endian, &value);
      const int delta = static_cast<int>(rng_->Between(1, kArithMax));
      value = rng_->OneIn(2) ? value + delta : value - delta;
      WriteValue(input->data() + position, value & 0xffffffffULL, 4, big_endian);
      break;
    }
    case 8: {
      if (size < 2) {
        last_op_ = "set-byte";
        (*input)[0] = static_cast<uint8_t>(rng_->Below(256));
        break;
      }
      last_op_ = "delete-block";
      const size_t length =
          std::min<size_t>(size - 1, 1 + rng_->Below(static_cast<uint32_t>(size / 2 + 1)));
      const size_t position = rng_->Below(static_cast<uint32_t>(size - length + 1));
      input->erase(input->begin() + static_cast<long>(position),
                   input->begin() + static_cast<long>(position + length));
      break;
    }
    case 9: {
      if (size >= max_size_) {
        last_op_ = "set-byte";
        (*input)[rng_->Below(static_cast<uint32_t>(size))] = static_cast<uint8_t>(rng_->Below(256));
        break;
      }
      last_op_ = "clone-block";
      const size_t length =
          std::min<size_t>(max_size_ - size, 1 + rng_->Below(static_cast<uint32_t>(size)));
      const size_t source = rng_->Below(static_cast<uint32_t>(size - length + 1));
      const size_t destination = rng_->Below(static_cast<uint32_t>(size + 1));
      Bytes block(input->begin() + static_cast<long>(source),
                  input->begin() + static_cast<long>(source + length));
      input->insert(input->begin() + static_cast<long>(destination), block.begin(), block.end());
      break;
    }
    case 10: {
      last_op_ = "overwrite-block";
      const size_t length = 1 + rng_->Below(static_cast<uint32_t>(size));
      const size_t position = rng_->Below(static_cast<uint32_t>(size - length + 1));
      const uint8_t value = rng_->OneIn(2) ? static_cast<uint8_t>(rng_->Below(256))
                                           : (*input)[rng_->Below(static_cast<uint32_t>(size))];
      std::memset(input->data() + position, value, length);
      break;
    }
    case 11: {
      last_op_ = "dict-overwrite";
      const Bytes& token = dictionary_->Pick(rng_);
      if (token.size() > size) {
        break;
      }
      const size_t position = rng_->Below(static_cast<uint32_t>(size - token.size() + 1));
      std::memcpy(input->data() + position, token.data(), token.size());
      break;
    }
    case 12: {
      last_op_ = "dict-insert";
      const Bytes& token = dictionary_->Pick(rng_);
      if (size + token.size() > max_size_) {
        break;
      }
      const size_t position = rng_->Below(static_cast<uint32_t>(size + 1));
      input->insert(input->begin() + static_cast<long>(position), token.begin(), token.end());
      break;
    }
    case 13: {
      last_op_ = "splice-insert";
      const size_t length =
          std::min<size_t>(max_size_ - std::min(size, max_size_),
                           1 + rng_->Below(static_cast<uint32_t>(splice_source->size())));
      if (length == 0) {
        break;
      }
      const size_t source = rng_->Below(static_cast<uint32_t>(splice_source->size() - length + 1));
      const size_t destination = rng_->Below(static_cast<uint32_t>(size + 1));
      input->insert(input->begin() + static_cast<long>(destination),
                    splice_source->begin() + static_cast<long>(source),
                    splice_source->begin() + static_cast<long>(source + length));
      break;
    }
    default: {
      last_op_ = "swap-bytes";
      if (size < 2) {
        (*input)[0] = static_cast<uint8_t>(rng_->Below(256));
        break;
      }
      const size_t first = rng_->Below(static_cast<uint32_t>(size));
      const size_t second = rng_->Below(static_cast<uint32_t>(size));
      std::swap((*input)[first], (*input)[second]);
      break;
    }
  }
}

bool Mutator::Splice(Bytes* input, const Bytes& other) {
  if (input->size() < 2 || other.size() < 2) {
    return false;
  }
  size_t first_difference = 0;
  size_t last_difference = 0;
  const size_t common = std::min(input->size(), other.size());
  bool found = false;
  for (size_t i = 0; i < common; ++i) {
    if ((*input)[i] != other[i]) {
      if (!found) {
        first_difference = i;
        found = true;
      }
      last_difference = i;
    }
  }
  if (!found || last_difference < first_difference + 1) {
    return false;
  }
  const size_t split =
      first_difference + rng_->Below(static_cast<uint32_t>(last_difference - first_difference)) + 1;
  input->resize(split);
  input->insert(input->end(), other.begin() + static_cast<long>(split), other.end());
  if (input->size() > max_size_) {
    input->resize(max_size_);
  }
  last_op_ = "splice";
  return true;
}

size_t Mutator::InputToState(const Bytes& input, const CmpLog& log, std::vector<Bytes>* out,
                             size_t limit) {
  size_t produced = 0;
  for (size_t i = 0; i < log.size() && produced < limit; ++i) {
    const CmpEntry& entry = log.at(i);
    if (entry.width < 2 || input.size() < entry.width) {
      continue;
    }
    for (int direction = 0; direction < 2 && produced < limit; ++direction) {
      const uint64_t needle = direction == 0 ? entry.a : entry.b;
      const uint64_t replacement = direction == 0 ? entry.b : entry.a;
      if (needle == replacement) {
        continue;
      }
      for (int endian = 0; endian < 2 && produced < limit; ++endian) {
        const Bytes pattern = EncodeValue(needle, entry.width, endian == 1);
        const Bytes value = EncodeValue(replacement, entry.width, endian == 1);
        auto position = std::search(input.begin(), input.end(), pattern.begin(), pattern.end());
        while (position != input.end() && produced < limit) {
          Bytes candidate = input;
          const size_t offset = static_cast<size_t>(position - input.begin());
          std::memcpy(candidate.data() + offset, value.data(), value.size());
          out->push_back(std::move(candidate));
          ++produced;
          position = std::search(position + 1, input.end(), pattern.begin(), pattern.end());
        }
      }
    }
  }
  return produced;
}

size_t Mutator::HarvestTokens(const CmpLog& log, Dictionary* dictionary) {
  size_t added = 0;
  for (size_t i = 0; i < log.size(); ++i) {
    const CmpEntry& entry = log.at(i);
    if (entry.is_const == 0) {
      continue;
    }
    const uint64_t operands[2] = {entry.a, entry.b};
    for (uint64_t value : operands) {
      if (!ValueIsInteresting(value, entry.width)) {
        continue;
      }
      if (dictionary->Add(EncodeValue(value, entry.width, false))) {
        ++added;
      }
      if (entry.width > 1 && dictionary->Add(EncodeValue(value, entry.width, true))) {
        ++added;
      }
    }
  }
  return added;
}

DeterministicStage::DeterministicStage(const Bytes& base, const Dictionary* dictionary)
    : base_(base), dictionary_(dictionary) {
  for (int stage = 0; stage < 11; ++stage) {
    total_ += StageLength(stage);
  }
  stage_name_ = "bitflip-1";
}

uint64_t DeterministicStage::StageLength(int stage) const {
  const uint64_t size = base_.size();
  const uint64_t tokens = dictionary_ == nullptr ? 0 : dictionary_->size();
  switch (stage) {
    case 0:
      return size * 8;
    case 1:
      return size * 8;
    case 2:
      return size;
    case 3:
      return size * 2 * kArithMax;
    case 4:
      return size < 2 ? 0 : (size - 1) * 2 * 2 * kArithMax;
    case 5:
      return size < 4 ? 0 : (size - 3) * 2 * 2 * kArithMax;
    case 6:
      return size * kInteresting8.size();
    case 7:
      return size < 2 ? 0 : (size - 1) * kInteresting16.size() * 2;
    case 8:
      return size < 4 ? 0 : (size - 3) * kInteresting32.size() * 2;
    case 9:
      return size * tokens;
    case 10:
      return (size + 1) * tokens;
    default:
      return 0;
  }
}

bool DeterministicStage::Advance() {
  while (stage_ < 11 && index_ >= StageLength(stage_)) {
    ++stage_;
    index_ = 0;
  }
  return stage_ < 11;
}

bool DeterministicStage::Next(Bytes* out) {
  while (Advance()) {
    const bool built = Build(stage_, index_, out);
    ++index_;
    ++produced_;
    if (built) {
      return true;
    }
  }
  return false;
}

bool DeterministicStage::Build(int stage, uint64_t index, Bytes* out) {
  *out = base_;
  const uint64_t size = base_.size();
  switch (stage) {
    case 0: {
      stage_name_ = "bitflip-1";
      (*out)[index / 8] ^= static_cast<uint8_t>(1u << (index % 8));
      return true;
    }
    case 1: {
      stage_name_ = "bitflip-2";
      const uint64_t position = index / 8;
      const uint64_t bit = index % 8;
      (*out)[position] ^= static_cast<uint8_t>(1u << bit);
      if (bit == 7) {
        if (position + 1 >= size) {
          return false;
        }
        (*out)[position + 1] ^= 1u;
      } else {
        (*out)[position] ^= static_cast<uint8_t>(1u << (bit + 1));
      }
      return true;
    }
    case 2: {
      stage_name_ = "byteflip";
      (*out)[index] ^= 0xff;
      return true;
    }
    case 3: {
      stage_name_ = "arith-8";
      const uint64_t position = index / (2 * kArithMax);
      const uint64_t rest = index % (2 * kArithMax);
      const int delta = static_cast<int>(rest % kArithMax) + 1;
      const bool add = rest < static_cast<uint64_t>(kArithMax);
      (*out)[position] =
          static_cast<uint8_t>(add ? base_[position] + delta : base_[position] - delta);
      return true;
    }
    case 4:
    case 5: {
      const uint8_t width = stage == 4 ? 2 : 4;
      stage_name_ = stage == 4 ? "arith-16" : "arith-32";
      const uint64_t per_position = 2 * 2 * kArithMax;
      const uint64_t position = index / per_position;
      uint64_t rest = index % per_position;
      const bool big_endian = rest >= (2 * kArithMax);
      rest = rest % (2 * kArithMax);
      const int delta = static_cast<int>(rest % kArithMax) + 1;
      const bool add = rest < static_cast<uint64_t>(kArithMax);
      uint64_t value = 0;
      ReadValue(base_.data() + position, width, big_endian, &value);
      value = add ? value + delta : value - delta;
      const uint64_t mask = width == 2 ? 0xffffULL : 0xffffffffULL;
      WriteValue(out->data() + position, value & mask, width, big_endian);
      return true;
    }
    case 6: {
      stage_name_ = "interesting-8";
      const uint64_t position = index / kInteresting8.size();
      const uint64_t choice = index % kInteresting8.size();
      (*out)[position] = static_cast<uint8_t>(kInteresting8[choice]);
      return true;
    }
    case 7: {
      stage_name_ = "interesting-16";
      const uint64_t per_position = kInteresting16.size() * 2;
      const uint64_t position = index / per_position;
      const uint64_t rest = index % per_position;
      const bool big_endian = rest >= kInteresting16.size();
      const uint64_t choice = rest % kInteresting16.size();
      WriteValue(out->data() + position, static_cast<uint16_t>(kInteresting16[choice]), 2,
                 big_endian);
      return true;
    }
    case 8: {
      stage_name_ = "interesting-32";
      const uint64_t per_position = kInteresting32.size() * 2;
      const uint64_t position = index / per_position;
      const uint64_t rest = index % per_position;
      const bool big_endian = rest >= kInteresting32.size();
      const uint64_t choice = rest % kInteresting32.size();
      WriteValue(out->data() + position, static_cast<uint32_t>(kInteresting32[choice]), 4,
                 big_endian);
      return true;
    }
    case 9: {
      stage_name_ = "dict-overwrite";
      const uint64_t tokens = dictionary_->size();
      const uint64_t position = index / tokens;
      const Bytes& token = dictionary_->at(index % tokens);
      if (position + token.size() > size) {
        return false;
      }
      std::memcpy(out->data() + position, token.data(), token.size());
      return true;
    }
    case 10: {
      stage_name_ = "dict-insert";
      const uint64_t tokens = dictionary_->size();
      const uint64_t position = index / tokens;
      const Bytes& token = dictionary_->at(index % tokens);
      out->insert(out->begin() + static_cast<long>(position), token.begin(), token.end());
      return true;
    }
    default:
      return false;
  }
}

}
