# ELF aarch64 Core (#3a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover a simple non-polymorphic C++ class (ctor/dtor, one non-virtual method, a data member, `new`/`delete`) from a cross-compiled aarch64 ELF executable, proving the aarch64 instruction-semantics + ABI pipeline end to end.

**Architecture:** Pharos delegates instruction semantics to ROSE, which already ships `DispatcherAarch64`. So this is arch-abstraction, not ISA implementation: detect aarch64, create the Pharos symbolic RiscOperators + ROSE aarch64 dispatcher for it (lifting the X86-only `global_rops` gate), teach the ABI layer that `this` is in x0, and register an AAPCS64 calling convention. Hybrid strategy: minimal branching consolidated behind small accessors; no full ArchInfo framework yet.

**Tech Stack:** C++ (libpharos), ROSE binary analysis, SWI-Prolog (oorules), CMake/ctest golden tests, `g++-aarch64-linux-gnu` cross-compiler, Docker dev container `pharos-build`.

## Global Constraints

- All work stays as LOCAL commits (no fork/PR) — user decision.
- Every aarch64 change must be **arch-conditional and inert on x86/PE**: all 57 existing x86-64 + MSVC ooanalyzer/ooprolog tests must still pass at the end.
- Build/test in the `pharos-build` container; `export MSYS_NO_PATHCONV=1` for docker commands; `docker cp` needs Windows drive-letter source paths (`C:/...`), and space-containing host paths must be staged through a space-free dir first.
- Builds run detached (`docker exec -d ... && touch marker`) + poll, per the dev-container recipe.
- Non-goals (do NOT implement here): vtables/vtable-install scan, Itanium RTTI, inheritance, `.so`, stripped binaries, the real target, ARM32. Those are #3b/#3c.
- ROSE aarch64 architecture class: `Rose::BinaryAnalysis::Architecture::ArmAarch64` (header `<Rose/BinaryAnalysis/Architecture/ArmAarch64.h>`). `get_arch_name()` returns `"arm-a64"` for these binaries.

---

## File Structure

- `libpharos/convention.hpp` — add `ABI::SYSV_AARCH64` enum value.
- `libpharos/descriptors.cpp` — aarch64 ABI detection; create `global_rops` for aarch64 (the gate); `get_this_ptr_reg`/`_name` → x0.
- `libpharos/semantics.hpp` — a base-typed dispatcher pointer + a `make_dispatcher()` factory.
- `libpharos/defuse.hpp` / `defuse.cpp` — `dispatcher` member becomes base-typed; use `make_dispatcher()`.
- `libpharos/badcode.cpp` — arch-guard the x86 junk-code heuristic.
- `libpharos/convention.cpp` — define + register `__aarch64call` (AAPCS64) against the aarch64 register dictionary.
- `tests/src/oo/aarch64min.cpp` — new minimal non-polymorphic fixture source.
- `tests/ooex_gcc_aarch64/Debug/` — cross-compiled fixture binary (`aarch64min.exe`) + `.symbols`.
- `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/` — goldens (`.facts`/`.results`/`.json`).

---

## Task 1: aarch64 cross-toolchain, minimal fixture, failing baseline

**Files:**
- Create: `tests/src/oo/aarch64min.cpp`
- Create (binary, committed): `tests/ooex_gcc_aarch64/Debug/aarch64min.exe`, `tests/ooex_gcc_aarch64/Debug/aarch64min.symbols`

**Interfaces:**
- Produces: the fixture binary path `tests/ooex_gcc_aarch64/Debug/aarch64min.exe` and the demonstrated current-failure signal (`FATAL ... architecture 'arm-a64'`), consumed as the regression baseline by Tasks 3–5.

- [ ] **Step 1: Install the cross toolchain in the container**

```bash
export MSYS_NO_PATHCONV=1
docker exec pharos-build bash -c "apt-get update -qq && apt-get install -y g++-aarch64-linux-gnu >/tmp/apt.log 2>&1; aarch64-linux-gnu-g++ --version | head -1"
```
Expected: prints an aarch64 g++ version (e.g. `aarch64-linux-gnu-g++ (Ubuntu ...) 13.2.0`).

- [ ] **Step 2: Write the minimal fixture source**

Create `tests/src/oo/aarch64min.cpp`:
```cpp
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
```

- [ ] **Step 3: Cross-compile and stage the fixture**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
docker cp "$W/tests/src/oo/aarch64min.cpp" pharos-build:/tmp/aarch64min.cpp
docker exec pharos-build bash -c '
  aarch64-linux-gnu-g++ -O0 -g -no-pie -o /tmp/aarch64min.exe /tmp/aarch64min.cpp &&
  file /tmp/aarch64min.exe | cut -d: -f2- &&
  nm --defined-only /tmp/aarch64min.exe | awk "NF==3 && \$3!=\"\" {printf \"%s name %s None\n\", \$1, \$3}" > /tmp/aarch64min.symbols &&
  wc -l /tmp/aarch64min.symbols'
```
Expected: `ELF 64-bit LSB executable, ARM aarch64, ... not stripped`, and a non-empty `.symbols`.

- [ ] **Step 4: Run current ooanalyzer to confirm the failing baseline**

```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --no-semantics --prolog-facts=/tmp/a.facts --json=/tmp/a.json /tmp/aarch64min.exe 2>&1 | grep -iE "unsupported architecture|not currently supported|arm-a64"'
```
Expected: prints `unsupported architecture 'arm-a64'` and `This tool requires instruction semantics, which are not currently supported for architecture 'arm-a64'`. This is the "failing test" the rest of the plan makes pass.

- [ ] **Step 5: Commit the fixture + baseline**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
mkdir -p "$W/tests/ooex_gcc_aarch64/Debug"
docker cp pharos-build:/tmp/aarch64min.exe "$W/tests/ooex_gcc_aarch64/Debug/aarch64min.exe"
docker cp pharos-build:/tmp/aarch64min.symbols "$W/tests/ooex_gcc_aarch64/Debug/aarch64min.symbols"
cd "$W"
git add tests/src/oo/aarch64min.cpp tests/ooex_gcc_aarch64/Debug/aarch64min.exe tests/ooex_gcc_aarch64/Debug/aarch64min.symbols
git commit -m "test(arm): minimal aarch64 fixture + failing baseline (#3a)"
```

---

## Task 2: ABI enum + aarch64 detection + x0 this-pointer

**Files:**
- Modify: `libpharos/convention.hpp:73-79` (ABI enum)
- Modify: `libpharos/descriptors.cpp:196-206` (ABI detection) and `libpharos/descriptors.cpp:795-816` (this-ptr reg)

**Interfaces:**
- Consumes: `get_architecture()` → `Architecture::BaseConstPtr`; `dynamic_cast<...::Architecture::ArmAarch64 const*>`.
- Produces: `ABI::SYSV_AARCH64`; `get_this_ptr_reg()`/`get_this_ptr_reg_name()` return `x0` for it. Consumed by Task 3 (gate) and Task 4 (CC).

- [ ] **Step 1: Add the enum value**

In `libpharos/convention.hpp`, extend the ABI enum:
```cpp
  enum class ABI {
    UNKNOWN,  // Not restricted to a specific ABI
    MSVC_32,  // Windows PE 32-bit
    MSVC_64,  // Windows PE 64-bit
    SYSV_32,  // ELF 32-bit (System V i386)
    SYSV_64,  // ELF 64-bit (System V AMD64)
    SYSV_AARCH64,  // ELF 64-bit (AArch64 / AAPCS64) -- this-ptr in x0, not rdi
  };
```

- [ ] **Step 2: Detect aarch64 in ABI detection**

In `libpharos/descriptors.cpp`, replace the ABI-detection block (currently at ~196-206):
```cpp
    // Detect the ABI from the file format and architecture word size.
    {
      SgAsmElfFileHeader* elfHdr = isSgAsmElfFileHeader(hdr);
      if (elfHdr) {
        auto *arch = &*get_architecture();
        if (dynamic_cast<Rose::BinaryAnalysis::Architecture::ArmAarch64 const *>(arch)) {
          abi_ = ABI::SYSV_AARCH64;
        } else {
          abi_ = (arch_bytes == 8) ? ABI::SYSV_64 : ABI::SYSV_32;
        }
      } else {
        abi_ = (arch_bytes == 8) ? ABI::MSVC_64 : ABI::MSVC_32;
      }
      OINFO << "Detected ABI: "
            << (abi_ == ABI::SYSV_AARCH64 ? "SYSV_AARCH64" :
                abi_ == ABI::SYSV_64 ? "SYSV_64" :
                abi_ == ABI::SYSV_32 ? "SYSV_32" :
                abi_ == ABI::MSVC_64 ? "MSVC_64" : "MSVC_32") << LEND;
    }
```
Add near the top of `descriptors.cpp` if not already present:
```cpp
#include <Rose/BinaryAnalysis/Architecture/ArmAarch64.h>
```

- [ ] **Step 3: Return x0 for the aarch64 this-pointer**

In `libpharos/descriptors.cpp`, add a case to both `get_this_ptr_reg()` and `get_this_ptr_reg_name()`:
```cpp
    case ABI::SYSV_AARCH64: return get_arch_reg("x0");
```
(and, in `get_this_ptr_reg_name()`)
```cpp
    case ABI::SYSV_AARCH64: return std::string("x0");
```

- [ ] **Step 4: Build**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan/libpharos"
for f in convention.hpp descriptors.cpp; do docker cp "$W/$f" pharos-build:/root/pharos/libpharos/$f; done
docker exec -d pharos-build bash -c "cd /root/pharos/build && rm -f /root/T2_DONE /root/T2_FAIL && (cmake --build . --target ooanalyzer -j6 >/root/t2.log 2>&1 && touch /root/T2_DONE || touch /root/T2_FAIL)"
```
Poll `/root/T2_DONE`/`/root/T2_FAIL`; expected: DONE.

- [ ] **Step 5: Verify detection + no x86 regression yet**

```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --no-semantics --prolog-facts=/tmp/a.facts --json=/tmp/a.json /tmp/aarch64min.exe 2>&1 | grep -iE "Detected ABI"'
```
Expected: `Detected ABI: SYSV_AARCH64`. (It will still FATAL later — the gate is Task 3.)

```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && ctest -R "ooex_gcc_x64_Debug_ooex(0|4|8)$" -j4 2>&1 | grep -iE "% tests|failed"'
```
Expected: `100% tests passed`.

- [ ] **Step 6: Commit**

```bash
cd "C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
git add libpharos/convention.hpp libpharos/descriptors.cpp
git commit -m "feat(arm): detect aarch64 ABI (SYSV_AARCH64), this-ptr in x0 (#3a)"
```

---

## Task 3: Dispatcher selection + lift the semantics gate (smoke-test milestone)

This is the milestone that validates Risk (a): Pharos's `SymbolicRiscOperators` driving ROSE's aarch64 dispatcher.

**Files:**
- Modify: `libpharos/semantics.hpp:32-33` (dispatcher typedefs) + add `make_dispatcher` factory
- Modify: `libpharos/defuse.hpp:218` (dispatcher member type)
- Modify: `libpharos/defuse.cpp:710` (use factory)
- Modify: `libpharos/descriptors.cpp:157-165` (create `global_rops` for aarch64 — the gate)
- Modify: `libpharos/badcode.cpp:94` (arch-guard)

**Interfaces:**
- Consumes: `ABI::SYSV_AARCH64` / `ArmAarch64` detection (Task 2); `ds.get_architecture()`.
- Produces: `make_dispatcher(const Architecture::BaseConstPtr&, const RiscOperatorsPtr&)` returning a base `BaseSemantics::DispatcherPtr`; a non-null `global_rops` for aarch64. Consumed by Task 4/5 (PDG must build for the fixture).

- [ ] **Step 1: Add base-typed dispatcher alias + factory declaration**

In `libpharos/semantics.hpp`, keep the X86 aliases but add a base dispatcher type and a factory:
```cpp
using RoseDispatcherX86 = Semantics2::DispatcherX86;
using DispatcherPtr = Semantics2::DispatcherX86Ptr;   // (existing; X86-specific)
// Architecture-neutral dispatcher pointer for holding either an X86 or Aarch64 dispatcher.
using BaseDispatcherPtr =
  Rose::BinaryAnalysis::InstructionSemantics::BaseSemantics::DispatcherPtr;
// Create the correct ROSE instruction dispatcher for the specimen's architecture.
BaseDispatcherPtr make_dispatcher(
  const Rose::BinaryAnalysis::Architecture::BaseConstPtr & arch,
  const Rose::BinaryAnalysis::InstructionSemantics::BaseSemantics::RiscOperatorsPtr & rops);
```
Add includes at the top of `semantics.hpp`:
```cpp
#include <Rose/BinaryAnalysis/InstructionSemantics/DispatcherAarch64.h>
#include <Rose/BinaryAnalysis/Architecture/X86.h>
#include <Rose/BinaryAnalysis/Architecture/ArmAarch64.h>
```

- [ ] **Step 2: Define the factory**

In `libpharos/semantics.cpp` (add near the other dispatcher-related code):
```cpp
BaseDispatcherPtr make_dispatcher(
  const Rose::BinaryAnalysis::Architecture::BaseConstPtr & arch,
  const Rose::BinaryAnalysis::InstructionSemantics::BaseSemantics::RiscOperatorsPtr & rops)
{
  namespace IS = Rose::BinaryAnalysis::InstructionSemantics;
  if (dynamic_cast<Rose::BinaryAnalysis::Architecture::ArmAarch64 const *>(&*arch)) {
    return IS::DispatcherAarch64::instance(arch, rops);
  }
  // Default / x86 path (unchanged behaviour for PE and ELF x86).
  return IS::DispatcherX86::instance(arch, rops);
}
```

- [ ] **Step 3: Widen the dispatcher member type**

In `libpharos/defuse.hpp:218`, change:
```cpp
  DispatcherPtr dispatcher;
```
to:
```cpp
  BaseDispatcherPtr dispatcher;   // X86 or Aarch64, chosen by make_dispatcher()
```
If any code does `dispatcher->` calls specific to `DispatcherX86`, they are on the base `Dispatcher` API (`processInstruction`, `operators`, `findRegister`) and remain valid. (Verify the build; if a truly X86-only method is called, guard it by architecture.)

- [ ] **Step 4: Use the factory at the creation site**

In `libpharos/defuse.cpp:710`, change:
```cpp
  dispatcher = RoseDispatcherX86::instance(ds.get_architecture(), rops);
```
to:
```cpp
  dispatcher = make_dispatcher(ds.get_architecture(), rops);
```

- [ ] **Step 5: Lift the gate — create global_rops for aarch64**

In `libpharos/descriptors.cpp:157-165`, change the X86-only guard so `global_rops` is created for aarch64 too:
```cpp
  global_rops = NULL;
  auto *arch = &*get_architecture();
  bool arch_supported =
    dynamic_cast<Rose::BinaryAnalysis::Architecture::X86 const *>(arch) ||
    dynamic_cast<Rose::BinaryAnalysis::Architecture::ArmAarch64 const *>(arch);
  if (!arch_supported) {
    GWARN << "Analyzing executable with unsupported architecture '" << get_arch_name()
          << "', results may be incorrect." << LEND;
  }
  else {
    global_rops = SymbolicRiscOperators::instance(*this);
  }
```

- [ ] **Step 6: Arch-guard the badcode heuristic**

In `libpharos/badcode.cpp`, guard the X86-specific junk-code analysis (it builds its own `RoseDispatcherX86` at line 94 and uses `x86_*` instruction kinds). At the entry of the function that runs it, return early for non-X86:
```cpp
  // The bad-code heuristic is X86-instruction-kind specific; skip it on other architectures
  // (graceful degradation -- it is a quality heuristic, not correctness-critical).  #3a
  if (!dynamic_cast<Rose::BinaryAnalysis::Architecture::X86 const *>(&*ds.get_architecture()))
    return false;
```
(Place after the existing signature/locals; return the function's existing "not bad code" value — `false` for a bad-code predicate. Confirm the exact return type when editing.)

- [ ] **Step 7: Build**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan/libpharos"
for f in semantics.hpp semantics.cpp defuse.hpp defuse.cpp descriptors.cpp badcode.cpp; do docker cp "$W/$f" pharos-build:/root/pharos/libpharos/$f; done
docker exec -d pharos-build bash -c "cd /root/pharos/build && rm -f /root/T3_DONE /root/T3_FAIL && (cmake --build . --target ooanalyzer -j6 >/root/t3.log 2>&1 && touch /root/T3_DONE || touch /root/T3_FAIL)"
```
Poll; expected DONE. If FAIL, read `/root/t3.log` (most likely a `dispatcher->` call needing the base API, or a missing include).

- [ ] **Step 8: Smoke test — no FATAL, functions analyzed via aarch64 semantics**

```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --prolog-facts=/tmp/a.facts --json=/tmp/a.json /tmp/aarch64min.exe > /tmp/a.log 2>&1; echo exit=$?; grep -ciE "not currently supported|FATAL" /tmp/a.log; grep -cE "^callingConvention|^funcParameter|^thisPtr" /tmp/a.facts'
```
Expected: `exit=0`; zero FATAL/unsupported lines; a **non-zero** count of analysis facts (the aarch64 functions were symbolically executed — the core milestone). If the count is zero or it crashes, Risk (a) has materialized — capture the error and stop for review.

- [ ] **Step 9: x86 regression check**

```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && ctest -R "ooex_gcc_x64|ooex_gcc_x86|ooex_vs2010_Debug_ooex(4|8)$" -j6 2>&1 | grep -iE "% tests|failed"'
```
Expected: `100% tests passed`.

- [ ] **Step 10: Commit**

```bash
cd "C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
git add libpharos/semantics.hpp libpharos/semantics.cpp libpharos/defuse.hpp libpharos/defuse.cpp libpharos/descriptors.cpp libpharos/badcode.cpp
git commit -m "feat(arm): select ROSE aarch64 dispatcher + create rops for aarch64 (#3a)"
```

---

## Task 4: AAPCS64 calling convention

**Files:**
- Modify: `libpharos/convention.cpp` — `CallingConventionMatcher::CallingConventionMatcher()` (starts line 1241); add `__aarch64call` after the `__sysv64call` block (~1417).
- Modify: `libpharos/descriptors.cpp` — `get_retval_reg_name()` (line ~831): return `x0` for `SYSV_AARCH64` (folded in from Task 3's hand-off; the return-value register is ABI-specific like the this-pointer register).

**Interfaces:**
- Consumes: `ABI::SYSV_AARCH64` (Task 2). Needs the **aarch64** register dictionary — the matcher currently hardcodes the amd64 dictionary (`convention.cpp:1245`), so the aarch64 registers (x0–x30, sp) must be fetched from the aarch64 arch's dictionary.
- Produces: a registered `__aarch64call` convention so parameter + this-pointer detection works on aarch64 methods; `get_retval_reg_name()` → `x0` for aarch64.

- [ ] **Step 0: Fix the aarch64 return-value register (`descriptors.cpp`)**

`get_retval_reg_name()` currently returns `rax`/`eax` purely by `arch_bytes`, so aarch64 wrongly gets `rax`. Make it ABI-aware (aarch64 returns in x0), preserving the existing behavior for every other ABI:
```cpp
DescriptorSet::get_retval_reg_name() const
{
  if (abi_ == ABI::SYSV_AARCH64) return "x0";
  return (arch_bytes == 8) ? "rax" : "eax";
}
```
(Match the exact return type of the existing signature — do not change it.)

- [ ] **Step 1: Fetch the aarch64 register dictionary in the matcher ctor**

In `libpharos/convention.cpp`, inside `CallingConventionMatcher::CallingConventionMatcher()`, after the existing amd64 `regdict` is set up, obtain the aarch64 dictionary (name to confirm at build time — try `"aarch64"`, fall back to `"arm-a64"`):
```cpp
  // AArch64 register dictionary for the AAPCS64 convention (the default `regdict` above is
  // amd64-only).  findByName returns boost::optional<Architecture::Base::Ptr>.
  RegisterDictionaryPtr a64dict;
  if (auto a64arch = Rose::BinaryAnalysis::Architecture::findByName("aarch64"))
    a64dict = (*a64arch)->registerDictionary();
```
Add include if needed:
```cpp
#include <Rose/BinaryAnalysis/Architecture/ArmAarch64.h>
```

- [ ] **Step 2: Define and register `__aarch64call`**

After the `__sysv64call` `conventions.push_back(cc);` (~line 1417), add:
```cpp
  // AArch64 (AAPCS64): integer/pointer args in x0-x7, this and return value in x0,
  // callee-saved x19-x28 (+ sp). Only matches specimens whose register dictionary has these
  // registers (i.e. aarch64), so it is inert for x86 binaries.
  if (a64dict) {
    RegisterDescriptor x0 = a64dict->find("x0");
    RegisterDescriptor x1 = a64dict->find("x1");
    RegisterDescriptor x2 = a64dict->find("x2");
    RegisterDescriptor x3 = a64dict->find("x3");
    RegisterDescriptor x4 = a64dict->find("x4");
    RegisterDescriptor x5 = a64dict->find("x5");
    RegisterDescriptor x6 = a64dict->find("x6");
    RegisterDescriptor x7 = a64dict->find("x7");
    CallingConvention a64 = CallingConvention(64, "__aarch64call", "GNU C Compiler");
    a64.set_stack_alignment(128);
    a64.set_stack_cleanup(CallingConvention::CLEANUP_CALLEE);
    a64.set_retval_register(x0);
    a64.set_param_order(CallingConvention::ORDER_RTL);
    a64.add_reg_param(x0);
    a64.add_reg_param(x1);
    a64.add_reg_param(x2);
    a64.add_reg_param(x3);
    a64.add_reg_param(x4);
    a64.add_reg_param(x5);
    a64.add_reg_param(x6);
    a64.add_reg_param(x7);
    a64.set_this_register(x0);
    for (const char * r : {"x19","x20","x21","x22","x23","x24","x25","x26","x27","x28"})
      a64.add_nonvolatile(a64dict, r);
    a64.set_abi(CallingConvention::ABI::SYSV_AARCH64);
    conventions.push_back(a64);
  }
```

- [ ] **Step 3: Build**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan/libpharos"
for f in convention.cpp descriptors.cpp; do docker cp "$W/$f" pharos-build:/root/pharos/libpharos/$f; done
docker exec -d pharos-build bash -c "cd /root/pharos/build && rm -f /root/T4_DONE /root/T4_FAIL && (cmake --build . --target ooanalyzer -j6 >/root/t4.log 2>&1 && touch /root/T4_DONE || touch /root/T4_FAIL)"
```
Poll; expected DONE. If FAIL on `findByName`/`registerDictionary` types, read `/root/t4.log` and adjust the API (the return is `boost::optional`; the registry name may be `"arm-a64"`).

- [ ] **Step 4: Verify this-pointer / method facts now appear**

```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --prolog-facts=/tmp/a.facts --json=/tmp/a.json /tmp/aarch64min.exe >/tmp/a.log 2>&1; grep -cE "^thisPtrUsage|^thisPtrDefinition|^methodMemberAccess|^funcParameter" /tmp/a.facts'
```
Expected: a **non-zero** count (the AAPCS64 convention let OOAnalyzer see x0 as `this`/param). Compare against the same query before Task 4 (should have been lower/zero for this-ptr facts).

- [ ] **Step 5: Commit**

```bash
cd "C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
git add libpharos/convention.cpp libpharos/descriptors.cpp
git commit -m "feat(arm): AAPCS64 calling convention (__aarch64call, this+retval in x0) (#3a)"
```

---

## Task 4b: aarch64 fact-production wiring (regdict + JUMP_SLOT imports)

Discovered during Task 4: with the AAPCS64 convention in place, `__aarch64call` matches all functions but this-ptr/param facts are still 0, because of two small wiring gaps the plan under-scoped. Both are needed before Task 5 can recover the class.

**Files:**
- Modify: `libpharos/oosolver.cpp` (fact exporter, lines ~710, ~733, ~889, ~910)
- Modify: `libpharos/descriptors.cpp` (import-reloc loop, ~line 284)

**Interfaces:**
- Consumes: `ds.get_regdict()` (returns the specimen's register dictionary — amd64 for x86, aarch64 for aarch64).
- Produces: correctly-named register facts (funcParameter/callParameter/callReturn) on aarch64, and new/delete resolved as imports so heap objects are tracked.

- [ ] **Step 1 (G1): name registers with the specimen's dictionary, not the amd64 default**

`unparseX86Register(reg, registers)` (`misc.cpp:1416`) does `registers->lookup(reg)`, but the fact-exporter call sites pass `{}`, which defaults to the **amd64** dictionary — so aarch64 registers fall through to a numeric-garbage name. Pass the specimen's dictionary instead. At each of the four fact-emitting call sites in `oosolver.cpp` (~710, ~733, ~889, ~910), change:
```cpp
        std::string regname = unparseX86Register(cpd.get_register(), {});
```
to pass the specimen regdict (the exporter has `ooa`):
```cpp
        std::string regname = unparseX86Register(cpd.get_register(), ooa.ds.get_regdict());
```
Apply the analogous change to the `fpd.get_register()` sites (~889, ~910). This is inert on x86/PE (their `get_regdict()` IS the amd64 dictionary). Do NOT touch the `GTRACE`/`GDEBUG`/`SDEBUG` logging calls to `unparseX86Register` elsewhere — they are debug output, not facts.

- [ ] **Step 2 (G2): recognize the aarch64 PLT JUMP_SLOT relocation**

The import-reloc loop in `descriptors.cpp` only matches x86/i386 jump-slot relocs. aarch64 PLT imports (including `_Znwm`/`_ZdlPvm` = operator new/delete) use `R_AARCH64_JUMP_SLOT`, whose raw ELF type value is `0x402` (1026); ROSE has no named enum constant for it (its `get_type()` returns the raw ELF number, as confirmed for x86). Extend the check at `descriptors.cpp:284`:
```cpp
              if (rel->get_type() == SgAsmElfRelocEntry::R_X86_64_JUMP_SLOT ||
                  rel->get_type() == SgAsmElfRelocEntry::R_386_JMP_SLOT ||
                  rel->get_type() == 1026 /* R_AARCH64_JUMP_SLOT (no ROSE enum) */) {
```

- [ ] **Step 3: Build (detached + poll)**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan/libpharos"
for f in oosolver.cpp descriptors.cpp; do docker cp "$W/$f" pharos-build:/root/pharos/libpharos/$f; done
docker exec -d pharos-build bash -c "cd /root/pharos/build && rm -f /root/T4B_DONE /root/T4B_FAIL && (cmake --build . --target ooanalyzer -j6 >/root/t4b.log 2>&1 && touch /root/T4B_DONE || touch /root/T4B_FAIL)"
```
Poll `/root/T4B_DONE`/`/root/T4B_FAIL`.

- [ ] **Step 4: Verify facts now carry real registers + new/delete imports**

```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --prolog-facts=/tmp/a.facts --json=/tmp/a.json /tmp/aarch64min.exe >/tmp/a.log 2>&1; echo "funcParameter:"; grep -E "^funcParameter\(" /tmp/a.facts | head; echo "thisPtr/method facts:"; grep -cE "^thisPtrUsage|^thisPtrDefinition|^methodMemberAccess" /tmp/a.facts; echo "new/delete imports:"; grep -ciE "_Znwm|_ZdlPv|thisPtrAllocation" /tmp/a.facts'
```
Expected: `funcParameter` facts now show real register names (e.g. `x0`) not numeric tuples; new/delete import/allocation facts present. If this-ptr facts are still 0, do a BOUNDED investigation and report DONE_WITH_CONCERNS with the finding — do not hack.

- [ ] **Step 5: x86 regression**

```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && ctest -R "ooex_gcc_x64|ooex_gcc_x86" -j6 2>&1 | grep -iE "% tests|failed"'
```
Expected: 100% pass (the regdict change is inert on x86; the new reloc constant only adds an aarch64 case).

- [ ] **Step 6: Commit**

```bash
cd "C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
git add libpharos/oosolver.cpp libpharos/descriptors.cpp
git commit -m "feat(arm): emit aarch64 registers in facts + resolve aarch64 PLT imports (#3a)"
```

---

## Task 5: Close remaining couplings, end-to-end recovery, golden, full regression

Task 4 confirmed the calling convention is registered and matches all aarch64 functions, but the fixture still recovers **zero** classes, blocked by two more x86-couplings discovered during bring-up (spec Risk (c)). This task fixes those two couplings, then achieves and locks in end-to-end recovery. Read `.superpowers/sdd/task-4-report.md` (concerns section) for the full diagnosis before starting.

**Files:**
- Modify: `libpharos/descriptors.cpp` and/or `libpharos/ooanalyzer.cpp` — recognize aarch64 `new`/`delete` PLT imports (gap G1).
- Modify: `libpharos/oosolver.cpp` — arch-neutral register-name unparsing for `funcParameter`/`funcReturn` fact export (gap G2).
- Create (goldens): `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/aarch64min.{facts,results,json}`

**Interfaces:**
- Consumes: the working aarch64 pipeline (Tasks 2–4) — dispatcher, `global_rops`, `__aarch64call` convention, x0 this/retval.
- Produces: a committed regression test (`ooanalyzer_test_ooex_gcc_aarch64_Debug_aarch64min` + `ooprolog_...`) via the existing golden glob in `tools/ooanalyzer/CMakeLists.txt`.

- [ ] **Step 0a: Fix G1 — aarch64 new/delete PLT-import recognition**

Diagnosis (from Task 4): on this dynamically-linked aarch64 ELF, `operator new`/`operator delete` (`_Znwm`/`_ZdlPvm`) are PLT imports, but OOAnalyzer does not identify them, so heap-object (and thus class/method) detection is gated off entirely.

Investigate the root cause and fix it, arch-conditionally:
- Check `descriptors.cpp`'s ELF relocation/import loop: it recognizes `R_X86_64_JUMP_SLOT`/`R_386_JMP_SLOT` to register imports via `add_import`. aarch64 uses **`R_AARCH64_JUMP_SLOT`** (ROSE enum value — confirm the exact `SgAsmElfRelocEntry` constant). If aarch64 JUMP_SLOT relocs aren't recognized, the imports (incl. `_Znwm`/`_ZdlPvm`) are never registered — add the aarch64 constant to that branch.
- Confirm `ooanalyzer.cpp`'s new/delete identification then matches them (the Itanium `_Znwm`/`_ZdlPvm`/`_ZdlPv` names are already in `tags.yaml`). If a separate x86 assumption remains in the new/delete detection path, fix it arch-conditionally.
- Success sub-signal: after this fix, ooanalyzer on the fixture no longer reports "No new() methods were found" (or the new/delete imports appear in the facts).

- [ ] **Step 0b: Fix G2 — arch-neutral register unparsing in fact export**

Diagnosis (from Task 4): `oosolver.cpp` calls `unparseX86Register()` unconditionally when emitting `funcParameter`/`funcReturn` facts, producing wrong/empty register names on aarch64.

Replace the unconditional `unparseX86Register(...)` in the fact-export path with an architecture-neutral register-name lookup (use the specimen's register dictionary — e.g. the register's name via `ds.get_regdict()` / the architecture's register dictionary — the same mechanism that yields `x0`…). Keep x86 output byte-identical (on x86 the neutral lookup must produce the same names as `unparseX86Register` did). Confirm x86 goldens are unaffected in Step 4.

- [ ] **Step 0c: Build (detached + poll)**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan/libpharos"
for f in descriptors.cpp ooanalyzer.cpp oosolver.cpp; do docker cp "$W/$f" pharos-build:/root/pharos/libpharos/$f; done
docker exec -d pharos-build bash -c "cd /root/pharos/build && rm -f /root/T5_DONE /root/T5_FAIL && (cmake --build . --target ooanalyzer -j6 >/root/t5.log 2>&1 && touch /root/T5_DONE || touch /root/T5_FAIL)"
```
Poll `/root/T5_DONE`/`/root/T5_FAIL`; on FAIL read `/root/t5.log`, fix, rebuild.

- [ ] **Step 1: Full run and inspect recovered class**

```bash
docker exec pharos-build bash -c '
G=/root/pharos; OUT=$G/build/tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/aarch64min
mkdir -p $(dirname $OUT)
$G/build/tools/ooanalyzer/ooanalyzer --no-site-file --no-user-file --config=$G/build/tests/testconfig.yaml --verbose=4 \
  --json=$OUT.rawjson --prolog-facts=$OUT.facts --prolog-results=$OUT.results /tmp/aarch64min.exe >$OUT.output 2>$OUT.error
echo exit=$?
grep -E "finalClass\(|finalMethod\(|finalMember\(|finalMethodProperty\(" $OUT.results
python3 -c "import json;d=json.load(open(\"$OUT.rawjson\"));print(\"structures:\",list(d[\"structures\"].keys()))"'
```
Expected: at least one `finalClass` (the `Counter` class) with an associated method and member. If empty, the AAPCS64 params or method detection need iteration — inspect `$OUT.error`; do not fabricate a golden.

- [ ] **Step 2: Stage the fixture into the container git tree and generate goldens**

```bash
docker exec pharos-build bash -c '
G=/root/pharos; D=ooex_gcc_aarch64/Debug
mkdir -p $G/tests/$D $G/tools/ooanalyzer/tests/$D
cp /tmp/aarch64min.exe $G/tests/$D/aarch64min.exe
cp /tmp/aarch64min.symbols $G/tests/$D/aarch64min.symbols
OUT=$G/build/tools/ooanalyzer/tests/$D/aarch64min; GND=$G/tools/ooanalyzer/tests/$D/aarch64min
sort $OUT.facts > $GND.facts; sort $OUT.results > $GND.results; cp $OUT.rawjson $GND.json
echo "goldens: $(wc -l < $GND.facts) facts, $(wc -l < $GND.results) results"'
```

- [ ] **Step 3: Reconfigure cmake so the glob registers the new test, and run it**

```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && cmake . >/dev/null 2>&1 && ctest -R "ooex_gcc_aarch64" --output-on-failure 2>&1 | tail -8'
```
Expected: `ooanalyzer_test_ooex_gcc_aarch64_Debug_aarch64min` and `ooprolog_...` both **Passed** (goldens are self-consistent by construction).

- [ ] **Step 4: Full regression — x86-64, x86, clang, MSVC all still green**

```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && ctest -R "ooex_gcc|ooex_clang|ooex_vs" -j6 2>&1 | grep -iE "% tests|failed"'
```
Expected: `100% tests passed`. (This is the Global Constraint: aarch64 changes inert on x86/PE.)

- [ ] **Step 5: Copy goldens to the worktree and commit**

```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"; D=ooex_gcc_aarch64/Debug
for e in facts results json; do docker cp pharos-build:/root/pharos/tools/ooanalyzer/tests/$D/aarch64min.$e "$W/tools/ooanalyzer/tests/$D/aarch64min.$e"; done
cd "$W"
# Commit the coupling fixes (G1/G2) and the golden as two commits.
git add libpharos/descriptors.cpp libpharos/ooanalyzer.cpp libpharos/oosolver.cpp
git commit -m "feat(arm): recognize aarch64 new/delete PLT imports + arch-neutral fact-export registers (#3a)"
git add tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/
git commit -m "test(arm): aarch64 non-RTTI OO-recovery golden (Counter class) (#3a)"
```
(If a file listed above was not actually modified, drop it from its `git add`.)

- [ ] **Step 6: Update notes + memory**

Append a "#3a done" section to `docs/superpowers/plans/notes/field-hardening-2026-07-11.md` (what aarch64 now recovers, the fix points, what remains for #3b/#3c), and update the `pharos-port-scope` memory (#3 status: #3a done, #3b/#3c remaining). Commit:
```bash
cd "C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
git add docs/superpowers/plans/notes/field-hardening-2026-07-11.md
git commit -m "docs(arm): record #3a aarch64 core completion"
```

---

## Notes for the implementer

- **ROSE API confirmation points** (verify at build time, adjust if the compiler disagrees — these are the only non-certain spots): `Architecture::findByName` argument for aarch64 (`"aarch64"` vs `"arm-a64"`) and its `boost::optional` return; `DispatcherAarch64::instance(arch, rops)` argument types (header confirms `(const Architecture::BaseConstPtr&, const BaseSemantics::RiscOperatorsPtr&)`); the exact aarch64 register names in ROSE's dictionary (`x0`…`x28`, `sp`).
- **If the smoke test (Task 3 Step 8) fails**, the likely cause is a latent x86 assumption in `SymbolicRiscOperators` or a register-role lookup; capture the exact error and pause — this is the pre-identified Risk (a) and may need a small targeted fix rather than plan changes.
- **Do not** widen the vtable-install scan, add RTTI parsing, or touch `.so`/stripped handling — those are #3b/#3c and would break the "minimal vertical slice" boundary.
