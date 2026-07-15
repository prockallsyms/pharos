# ELF aarch64 real-world hardening (#3c) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make aarch64 analysis survive ROSE's incomplete NEON/SIMD semantics (which currently `abort()` the whole run on real optimized code), so real binaries like `libsamd-core.so` analyze instead of crashing; then measure real recovery and close the #3b base pure-virtual vftable gap.

**Architecture:** Install a Sawyer assertion-failure handler that THROWS instead of aborting, and broaden Pharos's existing per-instruction `try/catch` so a function containing an unhandled instruction is skipped (no facts) rather than crashing the process. Pharos-contained; no ROSE rebuild.

**Tech Stack:** C++ (libpharos), ROSE/Sawyer, SWI-Prolog, CMake/ctest goldens, `aarch64-linux-gnu-g++`, container `pharos-build`.

## Global Constraints

- LOCAL commits only.
- Every change arch-conditional / behavior-preserving on x86: full x86/MSVC/clang regression (`ctest -R "ooex_gcc|ooex_clang|ooex_vs"`, currently **198/198**) stays 100%. The assertion handler is inert when no assertion fires (the existing corpus fires none), so it must not change any existing golden.
- Container recipe: `export MSYS_NO_PATHCONV=1`; `docker cp` Windows drive-letter source paths (`C:/...`); builds DETACHED + poll; cross-compile `aarch64-linux-gnu-g++`, inspect `aarch64-linux-gnu-objdump`/`readelf` inside the container; stage host files with spaces via a space-free temp dir first.
- Sawyer handler API (confirmed): `Sawyer::Assert::assertFailureHandler` is a settable `void(*)(const char *mesg, const char *expr, const std::string &note, const char *filename, unsigned linenum, const char *funcname)`; Sawyer calls it after emitting the fatal message and, if it returns, calls `abort()` — so the handler must NOT return (throwing is the sanctioned way to avoid the abort).
- Do NOT extend ROSE's NEON semantics and do NOT build an opcode blocklist (out of scope — skip-on-failure only).

---

## Task 1: Throwing assertion handler + broaden per-instruction catch (core) + libsamd validation

**Files:** Create `libpharos/semantics_abort.hpp` (tiny exception type) or add the type to an existing `libpharos` header (e.g. `misc.hpp`); modify one `libpharos` init path (install the handler); modify `libpharos/defuse.cpp` (broaden catch).

**Interfaces:** Produces `pharos::SemanticsAbortException` (a `std::runtime_error` subclass) thrown from the Sawyer handler; consumed by the broadened catch in `defuse.cpp`.

- [ ] **Step 1: Add a catchable exception type + throwing handler + install it**

Add a small exception type (header, e.g. in `libpharos/misc.hpp` near other exceptions, or a new `libpharos/semantics_abort.hpp` included where needed):
```cpp
namespace pharos {
// Thrown by our Sawyer assertion-failure handler so a ROSE fatal assertion (e.g. an unimplemented
// aarch64 NEON instruction) becomes a catchable per-function failure instead of a process abort().
struct SemanticsAbortException : public std::runtime_error {
  explicit SemanticsAbortException(const std::string & what) : std::runtime_error(what) {}
};
}
```
Add the handler + install it once at startup (in `DescriptorSet::init()` in `descriptors.cpp`, guarded so it installs only once; or in the ooanalyzer `main`). Handler:
```cpp
namespace {
[[noreturn]] void pharos_throwing_assert_handler(
    const char *mesg, const char *expr, const std::string &note,
    const char *filename, unsigned linenum, const char *funcname) {
  std::ostringstream ss;
  ss << "ROSE assertion failed: " << (mesg ? mesg : "")
     << (expr ? std::string(" [") + expr + "]" : "") << " " << note
     << " at " << (filename ? filename : "?") << ":" << linenum
     << " (" << (funcname ? funcname : "?") << ")";
  throw pharos::SemanticsAbortException(ss.str());
}
}
```
Install (once):
```cpp
  static std::once_flag handler_once;
  std::call_once(handler_once, []{ Sawyer::Assert::assertFailureHandler = pharos_throwing_assert_handler; });
```
Add the include: `#include <Sawyer/Assert.h>` (path per the tree's ROSE include convention).

- [ ] **Step 2: Broaden the per-instruction catch in `defuse.cpp`**

At the two `processInstruction` sites (`defuse.cpp:~422` and `~461`), the code currently does
`catch (const SemanticsException &e) { ... skip ... }`. Add a catch for the new type with the same
skip/recover behavior (log at debug, abandon this instruction/function's analysis, continue):
```cpp
      catch (const SemanticsException &e) {
        // ... existing handling ...
      }
      catch (const pharos::SemanticsAbortException &e) {
        // A ROSE fatal assertion (e.g. unimplemented aarch64 NEON semantics) was converted to a
        // throw by our handler; treat it like a semantics failure -- skip and continue.
        SDEBUG << "Skipping instruction/function after ROSE assertion: " << e.what() << LEND;
        // (mirror whatever the SemanticsException arm does: break out of the instruction loop /
        //  mark the function's analysis abandoned so per-function state resets cleanly.)
      }
```
Match the exact control-flow of the sibling `SemanticsException` arm (break vs return vs continue) so per-function state resets identically. If a broader outer try/catch around the whole function PDG build also exists, mirror there too so a throw from anywhere in the instruction loop is contained at function granularity.

- [ ] **Step 3: Build (detached + poll)** — `docker cp` the changed files, build `ooanalyzer`, poll `/root/T1C_DONE`/`/root/T1C_FAIL`.

- [ ] **Step 4: Validate the real library no longer crashes + record recovery**

Stage the real library (once): `docker cp "C:/Users/SamuelVaclavik/.claude/jobs/941e0c71/tmp/libsamd-core.so" pharos-build:/tmp/libsamd-core.so` (if that staged copy is gone, re-stage from `C:/Users/SamuelVaclavik/Desktop/Pentest Notes/BSC SpyAI/exports/opt/samd/lib/libsamd-core.so.0.1.0` via a space-free temp dir). Then:
```bash
docker exec pharos-build bash -c '
G=/root/pharos; OOA=$G/build/tools/ooanalyzer/ooanalyzer
timeout 900 $OOA --no-semantics --threads=6 --per-function-timeout=20 --json=/tmp/samd.json --prolog-facts=/tmp/samd.facts /tmp/libsamd-core.so >/tmp/samd.log 2>&1
echo "exit=$?"
echo "crash? $(grep -c "SAWYER_BACKTRACE\|dumped core" /tmp/samd.log)"
echo "skipped-after-assert: $(grep -c "after ROSE assertion" /tmp/samd.log)"
echo "possibleVFTableWrite=$(grep -c possibleVFTableWrite /tmp/samd.facts) itaniumRTTI=$(grep -c itaniumRTTI /tmp/samd.facts) itaniumRTTIBase=$(grep -c itaniumRTTIBase /tmp/samd.facts)"
python3 -c "import json;d=json.load(open(\"/tmp/samd.json\"));ss=d[\"structures\"];named=[v.get(\"demangled_name\") for v in ss.values() if v.get(\"demangled_name\") and not str(v.get(\"demangled_name\")).startswith(\"cls_\")];print(\"classes:\",len(ss),\"named:\",len(named));print(\"sample:\",named[:15])"'
```
Expected: `exit=0`, crash count 0 (no SIGABRT), a non-zero skipped-after-assert count, and a non-zero recovered class/RTTI count. Record the exact numbers for the report/notes. (If it still crashes, the fatal path isn't routing through `assertFailureHandler` — investigate whether it's a raw `abort()`/`exit()` vs a Sawyer assert; report DONE_WITH_CONCERNS with the finding.)

- [ ] **Step 5: x86 regression** — `ctest -R "ooex_gcc_x64|ooex_gcc_x86" -j6` = 100%.

- [ ] **Step 6: Commit** — the exception type, handler+install, and the broadened catch. Message: `feat(arm): survive ROSE aarch64 semantics aborts via throwing assert handler (#3c)`.

---

## Task 2: NEON-skip regression fixture + golden

**Files:** Create `tests/src/oo/aarch64neon.cpp`; committed binary `tests/ooex_gcc_aarch64/Debug/aarch64neon.exe` + `.symbols`; golden `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/aarch64neon.{facts,results,json}`.

**Interfaces:** A deterministic small fixture that (a) contains a polymorphic class whose constructor installs a vtable normally, and (b) contains a non-constructor function using a NEON/SIMD instruction ROSE can't emulate — so the graceful-skip path is exercised while the class still recovers.

- [ ] **Step 1: Write the fixture source**

Create `tests/src/oo/aarch64neon.cpp` — a polymorphic class (so vtable/RTTI recovery is exercised) plus a separate function that forces a NEON vector instruction. Use an explicit NEON intrinsic so the emission is reliable across compilers:
```cpp
#include <arm_neon.h>
class Widget {
public:
  Widget() { tag_ = 7; }
  virtual int kind() const { return tag_; }
  virtual ~Widget() {}
private:
  int tag_;
};
// Forces a NEON/SIMD instruction (vector movi/dup + add) in a non-constructor function, so ROSE's
// aarch64 semantics hit the unimplemented path and this function is skipped (not the ctor).
volatile int g_sink;
int neon_sum(const int *p) {
  int32x4_t v = vdupq_n_s32(1);          // NEON: vector immediate
  int32x4_t w = vld1q_s32(p);
  int32x4_t s = vaddq_s32(v, w);
  return vgetq_lane_s32(s, 0) + vgetq_lane_s32(s, 3);
}
int main() {
  Widget *w = new Widget();
  g_sink = w->kind();
  int arr[4] = {1,2,3,4};
  g_sink += neon_sum(arr);
  delete w;
  return 0;
}
```
(If `vdupq_n_s32` doesn't produce an instruction ROSE crashes on, adjust to whatever NEON op reproduces the `IP_movi vectorType`-class abort — confirm by checking the pre-#3c binary crashes and the post-#3c binary skips. `aarch64-linux-gnu-objdump -d` to confirm a vector instruction is present.)

- [ ] **Step 2: Cross-compile + confirm graceful skip**
```bash
docker exec pharos-build bash -c '
cd /root/pharos/tests/src/oo
aarch64-linux-gnu-g++ -O0 -g -no-pie -o /tmp/aarch64neon.exe aarch64neon.cpp
aarch64-linux-gnu-objdump -d /tmp/aarch64neon.exe | grep -iE "movi|dup|add .*\.4s|ld1" | head
nm --defined-only /tmp/aarch64neon.exe | awk "NF==3 && \$3!=\"\" {printf \"%s name %s None\n\", \$1, \$3}" > /tmp/aarch64neon.symbols
OOA=/root/pharos/build/tools/ooanalyzer/ooanalyzer
$OOA --no-site-file --no-user-file --config=/root/pharos/build/tests/testconfig.yaml --json=/tmp/n.rawjson --prolog-facts=/tmp/n.facts --prolog-results=/tmp/n.results /tmp/aarch64neon.exe >/tmp/n.log 2>&1
echo "exit=$? crash=$(grep -c "dumped core\|SAWYER_BACKTRACE" /tmp/n.log) skipped=$(grep -c "after ROSE assertion" /tmp/n.log)"
grep -E "finalClass\(|finalVFTable\(" /tmp/n.results'
```
Expected: `exit=0`, `crash=0`, `skipped>=1` (the `neon_sum` function skipped), and `Widget` still recovers a `finalClass` + `finalVFTable` (ctor vtable install intact). If Widget does not recover, the NEON instruction may be reached during the ctor/vtable path — adjust the fixture so NEON is strictly isolated to `neon_sum`.

- [ ] **Step 3: Generate golden + register + run** — sort facts/results into `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/aarch64neon.{facts,results}`, rawjson→json; `cmake .`; `ctest -R "ooex_gcc_aarch64_Debug_aarch64neon"` PASS.

- [ ] **Step 4: Full regression** — `ctest -R "ooex_gcc|ooex_clang|ooex_vs" -j6` = 100%.

- [ ] **Step 5: Commit** — fixture (`.exe`,`.symbols`,source) + golden. Message: `test(arm): aarch64 NEON graceful-skip fixture + golden (#3c)`.

---

## Task 3: Base pure-virtual vftable gap — fix or document

**Files:** Investigate `libpharos/ooanalyzer.cpp` (`analyze_possible_vtable`); possibly `descriptors.cpp` (reloc application) / `oosolver.cpp`. If fixed, regenerate the affected goldens `oopolyApie` + `liboopolyA` (+ any variant that gains the 4th vftable).

- [ ] **Step 1: Diagnose why the base (pure-virtual `Shape`) vtable isn't emitted on PIE/`.so`**

On `oopolyApie`/`liboopolyA`, only 3/4 `finalVFTable` recover (derivees), and in `oopolyApie` the base vtable is misclassified (a `finalVBTable` with zero-reading slots). Run the tool on `/tmp/oopolyApie.exe`, inspect the facts for the base vtable address (Shape, whose slots are `__cxa_pure_virtual`), and determine whether `analyze_possible_vtable` rejects it because (a) its entries read as 0 (relocation not applied to that region) or (b) its entries are `__cxa_pure_virtual` and fail the code-pointer test. Use `superpowers:systematic-debugging`.

- [ ] **Step 2: Fix if bounded, else document**

If the cause is a bounded, arch-conditional issue (e.g. the pure-virtual base vtable needs its `__cxa_pure_virtual` entries accepted, or a reloc range wasn't applied), apply the minimal fix, keeping x86 inert. Verify all four aarch64 polymorphic variants reach 4/4 `finalVFTable`, and confirm x86 regression 100%. If the cause is deeper than a bounded fix (risks x86 or the solver), STOP fixing and instead update the field-hardening note with a precise root-cause writeup and leave it as a documented limitation — this task is NON-GATING for #3c.

- [ ] **Step 3: If fixed — regenerate affected goldens** (`oopolyApie`, `liboopolyA`, any other), re-run `ctest -R "ooex_gcc_aarch64"` and full regression = 100%. Commit code + regenerated goldens. If documented-only, commit just the note. Message (fixed): `fix(arm): recover pure-virtual base vtable on aarch64 PIE/.so (#3c)`; (documented): `docs(arm): document aarch64 base pure-virtual vftable limitation (#3c)`.

---

## Task 4: Docs + memory + wrap

- [ ] **Step 1: Field-hardening note** — append a "#3c" section to `docs/superpowers/plans/notes/field-hardening-2026-07-11.md`: the ROSE-NEON-abort problem + the throwing-handler/skip solution; the `libsamd-core.so` recovery numbers (from Task 1 Step 4); the NEON fixture; the base-vftable outcome (fixed or documented); full regression count.
- [ ] **Step 2: Memory** — update `pharos-port-scope` memory: #3c DONE with the real-target recovery result.
- [ ] **Step 3: Commit docs.** Message: `docs(arm): #3c real-world hardening — libsamd-core recovery + NEON graceful-skip`.

---

## Notes for the implementer
- The whole point of Task 1 is that ROSE's fatal must route through `Sawyer::Assert::fail` → `assertFailureHandler`. Confirm empirically in Step 4 (the real library previously SIGABRT'd; it must now complete). If some fatal path uses a raw `abort()`/`exit()` not going through the handler, that specific path can't be caught this way — report it precisely rather than forcing a workaround.
- Golden generation (all tasks): run with `--config=$G/build/tests/testconfig.yaml`, sort facts+results into the ground path, rawjson→`.json`; `cmake .` registers new `.results` goldens; tests are self-consistent by construction.
- Keep the handler install idempotent and process-global; it must be set before any function analysis. Verify the 198/198 baseline is unchanged (handler inert when no assertion fires).
