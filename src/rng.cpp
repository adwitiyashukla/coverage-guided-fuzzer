#include "rng.h"

namespace fuzz {
namespace {

inline uint64_t Rotl(uint64_t value, int bits) {
  return (value << bits) | (value >> (64 - bits));
}

}

uint64_t SplitMix64(uint64_t* state) {
  uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

Rng::Rng(uint64_t seed) {
  Reseed(seed);
}

void Rng::Reseed(uint64_t seed) {
  seed_ = seed;
  uint64_t mix = seed ^ 0x2545f4914f6cdd1dULL;
  for (int i = 0; i < 4; ++i) {
    state_[i] = SplitMix64(&mix);
  }
}

uint64_t Rng::Next() {
  const uint64_t result = Rotl(state_[0] + state_[3], 23) + state_[0];
  const uint64_t t = state_[1] << 17;
  state_[2] ^= state_[0];
  state_[3] ^= state_[1];
  state_[1] ^= state_[2];
  state_[0] ^= state_[3];
  state_[2] ^= t;
  state_[3] = Rotl(state_[3], 45);
  return result;
}

uint32_t Rng::Below(uint32_t bound) {
  if (bound <= 1) {
    return 0;
  }
  uint64_t product = static_cast<uint64_t>(static_cast<uint32_t>(Next() >> 32)) * bound;
  return static_cast<uint32_t>(product >> 32);
}

uint32_t Rng::Between(uint32_t low, uint32_t high) {
  if (high <= low) {
    return low;
  }
  return low + Below(high - low + 1);
}

bool Rng::OneIn(uint32_t n) {
  return Below(n) == 0;
}

}
