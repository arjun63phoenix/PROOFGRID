#pragma once
#include <stdint.h>

// Lock-free SPSC ring buffer from RF-Sentinel v3 (ring.h)
template <typename T, uint16_t N>
struct Ring {
  static_assert((N & (N - 1)) == 0, "N must be a power of 2");
  volatile uint16_t h = 0, t = 0;
  T buf[N];

  bool push(const T& v) {
    uint16_t nh = (h + 1) & (N - 1);
    if (nh == t) return false;
    buf[h] = v;
    __sync_synchronize();
    h = nh;
    return true;
  }

  bool pop(T& v) {
    if (t == h) return false;
    v = buf[t];
    __sync_synchronize();
    t = (t + 1) & (N - 1);
    return true;
  }
};
