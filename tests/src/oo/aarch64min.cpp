// Minimal non-polymorphic C++ class for aarch64 OO-recovery bring-up (#3a).
// No virtual functions / no RTTI on purpose: exercises this-ptr (x0), a method,
// a member, and new/delete only.
#include <cstdlib>

class Counter {
public:
  Counter() { count_ = 0; }
  void bump(int by) { count_ += by; }
  int value() const { return count_; }
private:
  int count_;
};

// volatile sink so the optimizer can't elide the object at -O0 (belt-and-suspenders).
volatile int g_sink;

int main() {
  Counter* c = new Counter();
  c->bump(3);
  c->bump(4);
  g_sink = c->value();
  delete c;
  return 0;
}
