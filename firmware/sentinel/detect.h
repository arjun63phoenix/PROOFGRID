#pragma once
#include <math.h>
#include <stdint.h>

// Identical EWMA + Hysteresis FSM from RF-Sentinel v3 (detect.h)
struct Ewma {
  float m = 0, v = 1;
  uint8_t n = 0;

  void reset() { m = 0; v = 1; n = 0; }

  float step(float x, float fl = 1.f, float thr = 4.f, bool hold = false) {
    if (n == 0) m = x;
    float s = sqrtf(v);
    if (s < fl) s = fl;
    float d = x - m, z = d / s;
    if (n < 20) { n++; z = 0; }
    float a = (z < thr && !hold) ? 0.05f : 0.0005f;
    m += a * d;
    v = (1 - a) * (v + a * d * d);
    return z;
  }
};

enum St : uint8_t { IDLE, SUSPECT, ALERT, COOL };

struct Fsm {
  St s = IDLE;
  uint8_t c = 0;

  void reset() { s = IDLE; c = 0; }

  St step(bool hot) {
    switch (s) {
      case IDLE:    if (hot) { s = SUSPECT; c = 1; } break;
      case SUSPECT: if (!hot) { s = IDLE; c = 0; } else if (++c >= 3) { s = ALERT; c = 0; } break;
      case ALERT:   if (hot) c = 0; else if (++c >= 5) { s = COOL; c = 0; } break;
      case COOL:    if (hot) { s = SUSPECT; c = 1; } else if (++c >= 10) { s = IDLE; c = 0; } break;
    }
    return s;
  }
};
