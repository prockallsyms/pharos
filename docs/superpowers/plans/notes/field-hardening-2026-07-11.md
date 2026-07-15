# ELF Field-Hardening Findings — 2026-07-11

Empirical testing of OOAnalyzer on realistic ELF inputs (beyond the `-O0 -g -no-pie`
unstripped test fixtures). Test class: `oopoly` (Shape ← Circle/Triangle/Rectangle,
virtual, RTTI) unless noted; plus a real distro library.

## Results matrix (oopoly, x86-64)

| Variant | Result | Notes |
|---|---|---|
| `-O0 -no-pie` (baseline) | 4 classes, names, methods | reference |
| `-O0 -fPIE -pie` (PIE exe) | **4 classes, names, methods** ✅ | modern distro default; **fixed** this session (`c68e95c`) — RTTI kind-map was keyed by file offset, missing rebased typeinfo addresses |
| stripped (`-O0 -no-pie`, `strip`) | **4 classes + class names** ✅ | RTTI (class names) survives stripping — it lives in `.rodata`/relocations, not symbols. Method names are lost (they come from the symbol table). |
| `-O2 -no-pie` | 3 classes | inlining reduces recovery; inherent (same on MSVC) |
| `-O2 -fPIE -pie`, stripped | 0 classes | `-O2` **devirtualized + inlined** this trivial program entirely — zero vftable writes / this-pointers exist in the binary. Inherent limit of static recovery on heavily-optimized *trivial* code, not an ELF bug. |

## Real distro library: `libyaml-cpp.so.0.8.0` (288 KB, 24 vtables)

- **Default settings: timed out at 20 min** — the known large-file scalability limit (documented in `share/prolog/oorules/README.md`).
- **With the documented tuning** (`--no-semantics --threads=6 --per-function-timeout=20`): **completes, recovers 94 classes / 418 methods / 2373 usages** ✅. So the tool handles a real C++ library with appropriate settings — this is the field workflow for real binaries.

## Fix made this session

**RTTI kind-map rebase (`c68e95c`)**: keyed the Itanium type_info kind map by `baseVa + r_offset` instead of the file-relative `r_offset`, so RTTI class names work on rebased (`ET_DYN`) binaries — **PIE executables** (very common) and shared objects. `baseVa` is 0 for `-no-pie ET_EXEC`, so existing goldens are unchanged (57 ELF+MSVC tests still pass).

## Remaining limitations (documented, not fixed)

1. ~~**Shared objects (`.so`): vftable-install detection fails**~~ **FIXED 2026-07-13** (`56e0e2d`) — see the deep-dive below. `.so`s now recover polymorphic classes + RTTI names identically to executables. The `.so` `finalInheritance` gap is also now closed by RTTI-driven inheritance (`98d8dc6`, see below).
2. **Optimized (`-O2`) code**: devirtualization + inlining reduce or eliminate recoverable OO structure. Inherent and universal (affects MSVC too); worse on trivial programs.
3. **Large binaries**: need the documented tuning (`--no-semantics`, `--threads`, per-function timeout, or the serialized multi-step flow) to complete in reasonable time/memory.
4. **Golden-test flow flakiness**: on some complex/PIE binaries the integrated `ooanalyzer` and standalone `ooprolog` flows produce divergent JSON (a test-harness artifact; the integrated recovery a user gets is correct and deterministic). This is why `ooex9-x86` and a PIE golden are not in the CI set.

## Deep-dive: `.so` vtable-install detection — SOLVED (`56e0e2d`, 2026-07-13)

**Real root cause (deeper than first thought).** In a `-fPIC` shared object the vtables *and*
type_info objects live in `.data.rel.ro`/`.got` and are **entirely ZERO in the file**. Every
pointer is materialized by a relocation at load time:
- the GOT slot the ctor loads the vtable through (`GLOB_DAT` → `_ZTV…`),
- the vtable's own typeinfo slot and virtual-function entries (`R_X86_64_64` → `_ZTI…`, method addrs),
- misc pointers (`RELATIVE`).

Pharos analyses the *static* image, so it read zeros: `analyze_possible_vtable` and the Itanium
typeinfo reader (which read `ds.memory` directly) rejected every vtable, and the ctor's GOT read
(consumed by the symbolic engine) was an opaque symbolic value so the install write wasn't
concrete either. Result: `possibleVFTableWrite=0`, no polymorphic/RTTI recovery on `.so`.

**Fix (two parts, both in the reloc loop / readMemory).**
1. **Apply data relocations to the loaded memory image** during init (`descriptors.cpp`): resolve
   `GLOB_DAT`(defined) / `R_X86_64_64`(defined) / `RELATIVE` and write the result back into the
   memmap (`memory.get_memmap()->at(slot).limit(n).write(...)`). Now vtable validation + typeinfo
   reads see real pointers.
2. **Return the resolved GOT slot as concrete from `readMemory`** (`riscops.cpp`): record
   `GLOB_DAT` slot→target in `resolved_pointers_`; when a constant read hits it, return the vtable
   address as a concrete `SymbolicValue`. Now the ctor's `mov reg,[rip+GOT]; lea; mov [this],reg`
   records a concrete write, which `find_vtable_installations` keys on.

**The subtle trap that ate two build cycles:** ROSE's `SgAsmElfRelocEntry::get_type()` returns the
**raw ELF type number** — for x86-64 that is `1`(R_X86_64_64), `6`(GLOB_DAT), `7`(JUMP_SLOT),
`8`(RELATIVE), the *same small integers as the `R_386_*` constants*. ROSE's `R_X86_64_*` enum
values are offset by **+100** and do NOT match `get_type()`. So you must compare against the
`R_386_*` names (or both), exactly as the pre-existing JUMP_SLOT import handling quietly does.
Matching only `R_X86_64_GLOB_DAT` silently matches nothing.

**Verified:** `oopoly.so` recovers 4 classes + RTTI names identical to the exe; regression fixture
`liboopoly` added; all ELF + MSVC ooanalyzer/partitioner tests pass. Gated to 64-bit (i386 REL
in-place addends unhandled).

## RTTI-driven inheritance from Itanium type_info (`98d8dc6`, 2026-07-13)

Wire `itaniumRTTIBase` facts into inheritance recovery (Itanium analog of MSVC
`reasonDerivedClass_D`). `itaniumTI2Class/2` (rtti.pl) maps a type_info → class id: route 1
(preferred, committed) via a detected vftable; route 2 (fallback, vtable-less bases) via the
demangled RTTI name matching a method symbol's class name (needs non-stripped). `reasonDerivedClass_G/3`
(rules.pl) turns each non-virtual `itaniumRTTIBase` edge into `factDerivedClass`. Recovers
multiple-inheritance/diamond bases the layout analysis missed — `ooex5` (+Derived→Base2, and drops
a spurious thunk-class), `ooex8` (+D→B, D→C), `ooex10` (+Group→Inner2), and the `.so` `liboopoly`
(+all three →Shape edges, previously zero). Inert on MSVC/PE.

### Virtual bases (`2fbbe8b`, 2026-07-13)

A virtual base's `itaniumRTTIBase` offset is a *vtable* offset (the slot holding the base's real
object offset), not an object offset — the object offset is only knowable per complete-object
type. `add_itanium_rtti_facts` now reads that slot from the deriving class's detected vtable and
emits `itaniumVirtualBase(DerivedTI, BaseTI, ObjectOffset)`; a second `reasonDerivedClass_G` clause
turns it into `factDerivedClass`. Done in `add_itanium_rtti_facts` (per detected vftable, with its
vptr) not `emit_itanium_typeinfo`, whose `visited` dedup would drop the per-class vptr. `ooex8`/`ooex9`
now recover `B→A` (@0xc x64 / @0x8 x86, read from B's vtable); the finalInheritance diamond-suppression
guard drops the redundant transitive `D→A`.

### Deferred items — disposition (2026-07-13)

- **Virtual bases:** DONE (above), for the resolvable case.
- **`C→A` (virtual base whose owner has no detected vftable):** *inherently unrecoverable* — a
  class never instantiated standalone (like `C` in the diamond) has no complete-object vtable, so
  its vbase offset exists only inside construction vtables per containing object. Not pursued.
- **Stripped vtable-less bases:** *not pursued.* Such a base has no vftable (route 1) and no method
  symbol (route 2). The only bridge is a layout-recovered `factDerivedClass` at the RTTI offset
  (route 3), which (a) can't help `.so` (layout recovers nothing there), (b) needs an added
  RTTI-naming path for nameless classes, and (c) makes `itaniumTI2Class` mutually recursive with
  `reasonDerivedClass_G` — real instability risk in the reasoning core, untestable without a
  stripped fixture. Consistent with the existing "stripped loses method-level info" limitation.
- **Diamond vftable-class / ctor-class fragmentation:** *not pursued.* A pre-existing OOAnalyzer-wide
  behaviour (classes split into a vftable-class and a constructor-class) that also affects MSVC;
  unifying them is deep class-identity-solver work with high regression risk across the whole tool,
  well beyond the ELF/Itanium port.

## Net field-readiness

PIE executables and stripped binaries — the two most common real-world conditions — now work for class recovery (+ names on PIE, + names when not stripped). **Shared objects (`.so`) now recover polymorphic classes + RTTI names + inheritance** (`56e0e2d`, `98d8dc6`), closing the biggest field gap. **RTTI-driven inheritance** now recovers multiple-inheritance and virtual/diamond bases the layout analysis missed. Real libraries work with the documented large-file tuning. Remaining ELF gaps are all deliberately not pursued (see disposition above): virtual bases whose owner has no standalone vtable, stripped vtable-less bases, and the pre-existing (MSVC-wide) vftable-class/ctor-class fragmentation.

## ELF aarch64 core (#3a) — status 2026-07-13: PARTIAL (G1+G2 landed, recovery still blocked)

Tasks 1–4 wired aarch64 detection, ROSE's aarch64 dispatcher + rops, and the AAPCS64
`__aarch64call` convention (this/retval in `x0`). Task 5 closed the two anticipated
fact-pipeline couplings (`9855e84`):

- **G1 — new/delete PLT imports:** `descriptors.cpp` now matches aarch64 JUMP_SLOT relocations.
  Confirmed constant: `R_AARCH64_JUMP_SLOT = 1026 (0x402)`; ROSE has **no** enum for it (only
  `R_386_JMP_SLOT=7`, `R_X86_64_JUMP_SLOT=107`), and `get_type()` returns the raw ELF number, so
  the literal `1026` is used beside the x86 names. `_Znwm`/`_ZdlPvm` imports are now registered.
- **G2 — fact-export register names:** `oosolver.cpp`'s four `unparseX86Register(reg, {})` calls
  now pass `ooa.ds.get_regdict()`. The `{}` had defaulted the helper to the amd64 dictionary
  (mis-naming aarch64 regs as `rax`); the specimen dict yields `x0`. `unparseX86Register` is
  actually arch-neutral (a `regdict->lookup` with fallback). Facts now emit `funcReturn(…, x0, …)`.
  x86/MSVC/clang regression unchanged: **188/188 pass**.

**Still recovers ZERO classes.** Bounded investigation found two further, distinct x86-instruction
couplings — both OUTSIDE the #3a task's three-file scope (descriptors/ooanalyzer/oosolver):

- **C3 (blocks new/delete → heap objects):** aarch64 PLT stubs are `adrp;ldr;add;br` (4 insns),
  not a single `jmp`. `FunctionDescriptor::update_target_address()` (`funcs.cpp:349`) only
  recognizes a lone `SgAsmX86Instruction` of kind `x86_jmp`/`x86_farjmp` as a thunk, so the stub
  is never a thunk, `follow_thunks()` never returns the GOT slot, and the registered import is
  never linked → new()/delete() unidentified. Stubs have no ELF symbols (objdump's `@plt` labels
  are synthesized), so name matching won't help. Fix belongs in `funcs.cpp`, arch-conditional
  (mirror the existing x86 CET-endbr handling), setting `target_address` to the GOT slot.
- **C4 (blocks this-call/members):** `ThisCallMethod::find_this_pointer()` (`method.cpp:208`) and
  the def-use engine it depends on (`defuse.cpp` ×9, `pdg.cpp` ×8, `usage.cpp` ×2, `cdg.cpp` ×4)
  loop with `isSgAsmX86Instruction(...) ; if(!insn) continue;` — every aarch64 instruction is
  skipped, so no this-pointer/member accesses are found and no function becomes `__thiscall`.

`isSgAsmX86Instruction` appears **82× across 18 libpharos files**; the OO-recovery-critical ones
(funcs.cpp thunk detection; defuse/pdg/usage def-use; method.cpp this-call) are the blockers.
Reaching a `Counter` `finalClass` needs the core analysis engine de-x86-coupled — a cross-cutting
change with cross-arch regression review, out of #3a's scope. **Recommend a dedicated follow-on
task** scoped to funcs.cpp/method.cpp/defuse.cpp/pdg.cpp/usage.cpp (fold into #3b engine work).
No aarch64 golden was fabricated; no fixture test registered.

## #3b DONE (2026-07-14): aarch64 vtable-install + Itanium RTTI recovery

Reused the x86-64 Itanium RTTI/inheritance machinery (route via detected vftable is
ISA-independent once a vtable install fires); the aarch64-specific work was recognizing the
`adrp`/`add`/`str` PIC vtable-install idiom and applying it across non-PIE, PIE, `.so`, and
stripped variants. All four aarch64 `oopoly` fixtures (`Shape` ← `Triangle`/`Circle`/`Rectangle`,
same class layout as the x86 field-hardening matrix above) now recover:

| Variant | Golden | `finalClass` | `finalVFTable` names | `finalInheritance` | Method names |
|---|---|---|---|---|---|
| non-PIE exe | `oopolyA` | 4 | 4/4 named (Triangle/Circle/Rectangle/Shape) | 3 edges (→Shape) | present (non-stripped) |
| PIE exe | `oopolyApie` | 4 | **4/4** named (Triangle/Circle/Rectangle/Shape) — base-vftable gap FIXED in #3c, see below | 3 edges (→Shape) | present (non-stripped) |
| `.so` | `liboopolyA` | 4 | **4/4** named (same fix as PIE) | 3 edges (→Shape) | present (non-stripped) |
| stripped exe | `oopolyAstrip` (new golden, this task) | 4 | 4/4 named (Triangle/Circle/Rectangle/Shape) | 3 edges (→Shape) | **absent** — RTTI class names survive stripping (they live in `.rodata`/relocations, same as x86), method names don't (symbol-table-only), identical behavior to the x86 stripped row above |

**Base pure-virtual vftable gap — FIXED in #3c (2026-07-14).** Root cause (confirmed empirically,
not "likely"): a pure-virtual base class's vtable function slot relocates via `R_AARCH64_ABS64`
against the **undefined external** `__cxa_pure_virtual` (symbol value 0). The #3b reloc-application
loop (`descriptors.cpp`) only patches ABS64 slots when `symval != 0`, so this slot stayed **0** in
the analyzed image. `analyze_possible_vtable` (called with `allow_base` from the base ctor) then let
`VirtualBaseTable::analyze` greedily claim the zero-filled region (zero is a valid vbtable
object-offset entry), emitting `possibleVBTableWrite` and a zero-reading `finalVBTable` instead of a
`finalVFTable`. This only affected the relocation-driven variants (PIE exe + `.so`); on non-PIE the
linker statically stores the local `__cxa_pure_virtual@plt` stub address in the slot, so it reads as
a mapped code pointer and classifies as a vftable (hence non-PIE/stripped were already 4/4).

**Fix:** in the reloc loop, for `R_AARCH64_ABS64` (raw ELF type `257`, AArch64-only) against an
undefined function symbol (`symval == 0`, non-empty name) that has a PLT/GOT import (a
`R_AARCH64_JUMP_SLOT` for the same name), resolve the slot to that symbol's GOT slot address
(`baseVa + jump_slot r_offset`). A small AArch64-only pre-pass builds the name→GOT-slot map first
(the JUMP_SLOT lives in `.rela.plt`, a *later* section than the vtable's `.rela.dyn`). The patched
slot now reads as a mapped pointer, so `VirtualBaseTable::analyze` rejects it (mapped entry ⇒ not a
vbtable) and `VirtualFunctionTable` claims it — exactly reproducing the non-PIE flip. Gated to raw
type `257` (never emitted by x86-64/i386), so x86 is untouched.

**Verified:** all four aarch64 polymorphic variants now recover **4/4** `finalVFTable` (Shape now a
proper vftable-class with its RTTI name + `itaniumVFTableTypeInfo`, and the derivees' inheritance
edges point to it). `oopolyApie` + `liboopolyA` goldens regenerated. `ctest -R ooex_gcc_aarch64` =
12/12; x86 regression `ooex_gcc_x64|ooex_gcc_x86` = 54/54; full `ooex_gcc|ooex_clang|ooex_vs`
(ooanalyzer+ooprolog+partitioner) = **200/200**, no x86 golden drift.

**Test-harness fix (not a libpharos/ISA change):** `oopolyAstrip.symbols` is the first
fully-empty (0-byte) `.symbols` file in the whole test suite (fully stripped, zero symbols).
`tools/ooanalyzer/tests/ooanalyzer-symbolizer.py.in`'s `Xlator` built an empty-alternation regex
from the empty symbol dict, which matches `''` everywhere and then `KeyError`s looking up `''` in
the empty dict. Fixed with a one-line guard (skip substitution when the symbol map is empty) —
shared, ISA-independent test infra, exercised for the first time by a totally-symbol-less binary;
x86/MSVC/clang regression unaffected (no other fixture has an empty `.symbols`).

**Real-target smoke test (`endoscope-main`, observational — not a golden):** real-world stripped
aarch64 PIE binary (BSC SpyAI endoscope firmware, 18.9 KB). Run with the documented large-file
tuning (`--no-semantics --threads=6 --per-function-timeout=20`): exit=0, completed cleanly —
`OOAnalyzer analysis complete, found: 2 classes, 2 methods, 0 virtual calls, and 14 usage
instructions.` Both classes came via dynamic-symbol-demangled method names
(`samd::PlatformCapabilities` dtor, a `std::basic_string` ctor helper) — **zero vtable installs,
zero `itaniumRTTI` facts, zero `finalClass`/`vftables` entries** (`possibleVFTableWrite=0`,
`itaniumRTTI=0`, `finalClass=0` in the facts). This is a valid "zero" data point, not a bug: the binary is
small (embedded platform-capability/config code) and the log shows `No new()/delete() methods were
found`, i.e. this particular executable doesn't appear to instantiate any polymorphic (vtable-bearing)
C++ classes in the analyzed region — there's simply no RTTI/vtable structure for #3b's machinery to
find here. The #3a this-pointer/member recovery and Itanium demangling (both prerequisites) are
visibly working (real class names from real dynamic symbols); #3b's vtable/RTTI path is unexercised
by this specific target, not shown to be broken.

**Full regression:** `ctest -R "ooex_gcc|ooex_clang|ooex_vs" -j6` → **198/198 pass, 0 failed
(100%)**. This includes the 4 new aarch64 polymorphic fixtures added across #3b (`oopolyA`,
`oopolyApie`, `liboopolyA`, `oopolyAstrip`) plus the pre-existing `aarch64min` — each with an
`ooanalyzer_test_*` and an `ooprolog_test_*` — alongside the `partitioner_test_*` suite the regex
also selects. All x86/MSVC/clang goldens unchanged.

## #3c DONE (2026-07-14): aarch64 real-world hardening — the real target analyzes

**The blocker on real code:** unlike the `-O0` synthetic fixtures, real optimized aarch64 uses NEON/SIMD
pervasively, and ROSE's `DispatcherAarch64` semantics are incomplete — it hit an unimplemented vector
instruction (`IP_movi … vectorType`, an `SgAsmBinaryMsl` MSL-immediate operand `Dispatcher::read()`
can't emulate) and **`abort()`ed the whole process** (SIGABRT). The real `libsamd-core.so` crashed hard.

**Fix — graceful degradation (Pharos-contained, no ROSE rebuild) (`b5328e5`, `75dc773`):** install a
Sawyer `assertFailureHandler` that **throws** a catchable `pharos::SemanticsAbortException` instead of
returning (Sawyer only `abort()`s if the handler returns). Installed once, before `create_partitioner`
so it also covers the partitioning/emulation window (the `--semantics` path). ROSE's fatal assertion on
an unhandled instruction now becomes an exception caught at function granularity → that function is
skipped (no facts) and analysis continues. Pharos's per-instruction `defuse.cpp` catch was also broadened
to the new type (belt-and-suspenders for `--semantics` runs). Inert on x86/MSVC (no assertion fires on
that corpus; if one ever did it previously aborted, so throwing is strictly no-worse).

**NEON graceful-skip regression fixture (`d8798d1`):** `aarch64neon` — a polymorphic `Widget` plus an
isolated `neon_sum()` whose `vdupq_n_s32(0x1FF)` lowers to `movi v1.4s, #0x1, msl #8` (the MSL-immediate
that trips ROSE). Confirms the abort is survived (fires 2×, exit 0, no core) and `Widget` still recovers
its `finalVFTable` + RTTI name. Committed golden.

**Base pure-virtual vftable fix (`3df33e0`):** see the dedicated subsection above — all four aarch64
polymorphic variants now recover 4/4 `finalVFTable`.

**HEADLINE — the real pentest target now analyzes.** `libsamd-core.so` (630 KB, **stripped** aarch64
`.so`, 91 `__cxxabiv1` RTTI relocs) went from a hard SIGABRT to a clean run
(`--no-semantics --threads=6 --per-function-timeout=20`, exit 0, no core; 6 NEON fatals survived as
skips). Recovers **188 classes / 170 named**, 31 `itaniumRTTI`, 13 inheritance edges, 28 vtable installs —
and the names are the *actual application types*: `samd::Application`, `samd::IAnalysisBin`,
`samd::ISinkBin`, `samd::ISourceBin`, `samd::ConfigManager`, `samd::Error`, plus the expected `std::`
template instantiations. This is the whole ARM port (#3a+#3b+#3c) paying off on real target code.

**Full regression: 200/200** (`ooex_gcc|ooex_clang|ooex_vs`), including the new `aarch64neon` fixture; no
x86/MSVC/clang golden drift. All changes arch-conditional and inert on x86.

**Remaining (documented, non-blocking):** functions using instructions ROSE can't emulate are skipped
(no facts) rather than analyzed — accepted loss (extending ROSE's NEON semantics is out of scope). The
`endoscope-main` executable itself has no polymorphic classes (its OO structure lives in `libsamd-*.so`,
which is where recovery happens).

**Caveat (graceful-degradation design, from the #3c final review):** the throwing assert handler is
process-global and fires on *any* ROSE fatal assertion. If a `catch(std::exception&)`/`catch(...)`
inside ROSE sat between the throw site and our per-function catch, it could swallow the exception and
let ROSE continue in an inconsistent state — turning a loud `abort()` into a silent wrong result. Not
observed on the tested corpus (libsamd-core recovers 188 sane, correctly-named types; regression
200/200), and it's inherent to the deliberately-chosen skip-don't-crash approach. If a future target
shows garbage facts, add a sentinel checked at the top-level specimen handler rather than relying only
on the per-instruction catch.
