#ifndef FUZZ_RNG_H_
#define FUZZ_RNG_H_

#include <cstdint>

namespace fuzz {

class Rng {
 public:
  explicit Rng(uint64_t seed);

  uint64_t Next();
  uint32_t Below(uint32_t bound);
  uint32_t Between(uint32_t low, uint32_t high);
  bool OneIn(uint32_t n);
  uint64_t Seed() const { return seed_; }
  void Reseed(uint64_t seed);

 private:
  uint64_t seed_;
  uint64_t state_[4];
};

uint64_t SplitMix64(uint64_t* state);

}

#endif
