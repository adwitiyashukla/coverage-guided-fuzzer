#include "bitmap.h"

#include <cstring>

#include "hash.h"

namespace fuzz {
namespace {

uint8_t BuildBucket(int count) {
  if (count == 0)
    return 0;
  if (count == 1)
    return 1;
  if (count == 2)
    return 2;
  if (count == 3)
    return 4;
  if (count <= 7)
    return 8;
  if (count <= 15)
    return 16;
  if (count <= 31)
    return 32;
  if (count <= 127)
    return 64;
  return 128;
}

struct BucketTable {
  uint8_t value[256];
  BucketTable() {
    for (int i = 0; i < 256; ++i) {
      value[i] = BuildBucket(i);
    }
  }
};

const BucketTable& Buckets() {
  static const BucketTable table;
  return table;
}

}

void ClassifyCounts(uint8_t* trace, size_t size) {
  const BucketTable& table = Buckets();
  const size_t words = size / sizeof(uint64_t);
  uint64_t block = 0;
  for (size_t word = 0; word < words; ++word) {
    std::memcpy(&block, trace + word * sizeof(uint64_t), sizeof(block));
    if (block == 0) {
      continue;
    }
    uint8_t* bytes = trace + word * sizeof(uint64_t);
    for (size_t i = 0; i < sizeof(uint64_t); ++i) {
      bytes[i] = table.value[bytes[i]];
    }
  }
  for (size_t i = words * sizeof(uint64_t); i < size; ++i) {
    trace[i] = table.value[trace[i]];
  }
}

NewBits ScanNewBits(const uint8_t* trace, uint8_t* virgin, size_t size) {
  NewBits result = NewBits::kNone;
  const size_t words = size / sizeof(uint64_t);
  uint64_t block = 0;
  for (size_t word = 0; word < words; ++word) {
    std::memcpy(&block, trace + word * sizeof(uint64_t), sizeof(block));
    if (block == 0) {
      continue;
    }
    const size_t begin = word * sizeof(uint64_t);
    for (size_t i = begin; i < begin + sizeof(uint64_t); ++i) {
      const uint8_t current = trace[i];
      if (current == 0) {
        continue;
      }
      uint8_t& seen = virgin[i];
      if ((seen & current) == 0) {
        continue;
      }
      if (seen == 0xff) {
        result = NewBits::kEdge;
      } else if (result == NewBits::kNone) {
        result = NewBits::kHitCount;
      }
      seen = static_cast<uint8_t>(seen & ~current);
    }
  }
  for (size_t i = words * sizeof(uint64_t); i < size; ++i) {
    const uint8_t current = trace[i];
    if (current == 0) {
      continue;
    }
    uint8_t& seen = virgin[i];
    if ((seen & current) == 0) {
      continue;
    }
    if (seen == 0xff) {
      result = NewBits::kEdge;
    } else if (result == NewBits::kNone) {
      result = NewBits::kHitCount;
    }
    seen = static_cast<uint8_t>(seen & ~current);
  }
  return result;
}

NewBits PeekNewBits(const uint8_t* trace, const uint8_t* virgin, size_t size) {
  NewBits result = NewBits::kNone;
  for (size_t i = 0; i < size; ++i) {
    const uint8_t current = trace[i];
    if (current == 0) {
      continue;
    }
    const uint8_t seen = virgin[i];
    if ((seen & current) == 0) {
      continue;
    }
    if (seen == 0xff) {
      return NewBits::kEdge;
    }
    result = NewBits::kHitCount;
  }
  return result;
}

uint32_t CountNonZero(const uint8_t* map, size_t size) {
  uint32_t total = 0;
  const size_t words = size / sizeof(uint64_t);
  uint64_t block = 0;
  for (size_t word = 0; word < words; ++word) {
    std::memcpy(&block, map + word * sizeof(uint64_t), sizeof(block));
    if (block == 0) {
      continue;
    }
    const size_t begin = word * sizeof(uint64_t);
    for (size_t i = begin; i < begin + sizeof(uint64_t); ++i) {
      total += map[i] != 0 ? 1u : 0u;
    }
  }
  for (size_t i = words * sizeof(uint64_t); i < size; ++i) {
    total += map[i] != 0 ? 1u : 0u;
  }
  return total;
}

uint32_t CountCoveredEdges(const uint8_t* virgin, size_t size) {
  uint32_t total = 0;
  for (size_t i = 0; i < size; ++i) {
    total += virgin[i] != 0xff ? 1u : 0u;
  }
  return total;
}

std::vector<uint32_t> TouchedIndices(const uint8_t* trace, size_t size) {
  std::vector<uint32_t> indices;
  const size_t words = size / sizeof(uint64_t);
  uint64_t block = 0;
  for (size_t word = 0; word < words; ++word) {
    std::memcpy(&block, trace + word * sizeof(uint64_t), sizeof(block));
    if (block == 0) {
      continue;
    }
    const size_t begin = word * sizeof(uint64_t);
    for (size_t i = begin; i < begin + sizeof(uint64_t); ++i) {
      if (trace[i] != 0) {
        indices.push_back(static_cast<uint32_t>(i));
      }
    }
  }
  for (size_t i = words * sizeof(uint64_t); i < size; ++i) {
    if (trace[i] != 0) {
      indices.push_back(static_cast<uint32_t>(i));
    }
  }
  return indices;
}

uint64_t TraceHash(const uint8_t* trace, size_t size) {
  const size_t words = size / sizeof(uint64_t);
  uint64_t hash = 0x9e3779b97f4a7c15ULL;
  uint64_t block = 0;
  for (size_t word = 0; word < words; ++word) {
    std::memcpy(&block, trace + word * sizeof(uint64_t), sizeof(block));
    if (block == 0) {
      continue;
    }
    hash = MixHash(hash ^ (block + word));
  }
  return hash ^ HashBytes(trace + words * sizeof(uint64_t), size - words * sizeof(uint64_t), hash);
}

void ResetVirgin(uint8_t* virgin, size_t size) {
  std::memset(virgin, 0xff, size);
}

}
