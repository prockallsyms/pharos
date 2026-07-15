// Polymorphic class + a sibling NEON/SIMD function, for the aarch64
// graceful-degradation regression (#3c). ROSE's aarch64 semantics don't
// implement every NEON operand encoding (see neon_sum() below for the exact
// one) and used to abort() the whole OOAnalyzer run the first time it hit
// one. Task 1 (#3c) made that a catchable per-function skip instead. This
// fixture proves it: neon_sum() below trips the unimplemented-operand fatal
// assertion and gets skipped, while Widget's constructor (plain scalar code,
// no NEON) still installs its vtable and is fully recovered.
#include <arm_neon.h>

class Widget {
public:
  Widget() { tag_ = 7; }
  virtual int kind() const { return tag_; }
  virtual ~Widget() {}
private:
  int tag_;
};

// Forces a NEON vector-immediate + vector-add + vector-load sequence in a
// non-constructor function, strictly isolated from Widget's ctor/vtable path.
//
// The immediate 0x1FF is not representable via a plain byte-shifted (LSL)
// MOVI encoding, so at -O1+ GCC emits the "MSL" (shifting-ones) immediate
// form: `movi v1.4s, #0x1, msl #8`. ROSE's aarch64 disassembler represents
// that operand as an SgAsmBinaryMsl node, which
// Dispatcher::read()/BaseSemantics has no case for -- it hits
// `ASSERT_not_reachable("not implemented yet SgAsmBinaryMsl")`
// (Rose/BinaryAnalysis/InstructionSemantics/BaseSemantics/Dispatcher.C:596).
// Before #3c that Sawyer assertion called abort() and killed the whole
// OOAnalyzer run; after #3c it is a catchable SemanticsAbortException, so
// this function is skipped and analysis continues.
volatile int g_sink;
int neon_sum(const int *p) {
  int32x4_t v = vdupq_n_s32(0x1FF);      // NEON: MSL-shifted vector immediate
  int32x4_t w = vld1q_s32(p);
  int32x4_t s = vaddq_s32(v, w);
  return vgetq_lane_s32(s, 0) + vgetq_lane_s32(s, 3);
}

int main() {
  Widget *w = new Widget();
  g_sink = w->kind();
  int arr[4] = {1, 2, 3, 4};
  g_sink += neon_sum(arr);
  delete w;
  return 0;
}
