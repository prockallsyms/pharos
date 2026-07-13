# ELF Field-Hardening Findings — 2026-07-11

Empirical testing of OOAnalyzer on realistic ELF inputs (beyond the `-O0 -g -no-pie`
unstripped test fixtures). Test class: `oopoly` (Shape ← Circle/Triangle/Rectangle,
virtual, RTTI) unless noted; plus a real distro library.

## Results matrix (oopoly, x86-64)

| Variant | Result | Notes |
|---|---|---|
| `-O0 -no-pie` (baseline) | 4 classes, names, methods | reference |
| `-O0 -fPIE -pie` (PIE exe) | **4 classes, names, methods** ✅ | modern distro default; **fixed** this session (`2c7f19d`) — RTTI kind-map was keyed by file offset, missing rebased typeinfo addresses |
| stripped (`-O0 -no-pie`, `strip`) | **4 classes + class names** ✅ | RTTI (class names) survives stripping — it lives in `.rodata`/relocations, not symbols. Method names are lost (they come from the symbol table). |
| `-O2 -no-pie` | 3 classes | inlining reduces recovery; inherent (same on MSVC) |
| `-O2 -fPIE -pie`, stripped | 0 classes | `-O2` **devirtualized + inlined** this trivial program entirely — zero vftable writes / this-pointers exist in the binary. Inherent limit of static recovery on heavily-optimized *trivial* code, not an ELF bug. |

## Real distro library: `libyaml-cpp.so.0.8.0` (288 KB, 24 vtables)

- **Default settings: timed out at 20 min** — the known large-file scalability limit (documented in `share/prolog/oorules/README.md`).
- **With the documented tuning** (`--no-semantics --threads=6 --per-function-timeout=20`): **completes, recovers 94 classes / 418 methods / 2373 usages** ✅. So the tool handles a real C++ library with appropriate settings — this is the field workflow for real binaries.

## Fix made this session

**RTTI kind-map rebase (`2c7f19d`)**: keyed the Itanium type_info kind map by `baseVa + r_offset` instead of the file-relative `r_offset`, so RTTI class names work on rebased (`ET_DYN`) binaries — **PIE executables** (very common) and shared objects. `baseVa` is 0 for `-no-pie ET_EXEC`, so existing goldens are unchanged (57 ELF+MSVC tests still pass).

## Remaining limitations (documented, not fixed)

1. ~~**Shared objects (`.so`): vftable-install detection fails**~~ **FIXED 2026-07-13** (`cd6486e`) — see the deep-dive below. `.so`s now recover polymorphic classes + RTTI names identically to executables. The `.so` `finalInheritance` gap is also now closed by RTTI-driven inheritance (`0fcb919`, see below).
2. **Optimized (`-O2`) code**: devirtualization + inlining reduce or eliminate recoverable OO structure. Inherent and universal (affects MSVC too); worse on trivial programs.
3. **Large binaries**: need the documented tuning (`--no-semantics`, `--threads`, per-function timeout, or the serialized multi-step flow) to complete in reasonable time/memory.
4. **Golden-test flow flakiness**: on some complex/PIE binaries the integrated `ooanalyzer` and standalone `ooprolog` flows produce divergent JSON (a test-harness artifact; the integrated recovery a user gets is correct and deterministic). This is why `ooex9-x86` and a PIE golden are not in the CI set.

## Deep-dive: `.so` vtable-install detection — SOLVED (`cd6486e`, 2026-07-13)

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

## RTTI-driven inheritance from Itanium type_info (`0fcb919`, 2026-07-13)

Wire `itaniumRTTIBase` facts into inheritance recovery (Itanium analog of MSVC
`reasonDerivedClass_D`). `itaniumTI2Class/2` (rtti.pl) maps a type_info → class id: route 1
(preferred, committed) via a detected vftable; route 2 (fallback, vtable-less bases) via the
demangled RTTI name matching a method symbol's class name (needs non-stripped). `reasonDerivedClass_G/3`
(rules.pl) turns each non-virtual `itaniumRTTIBase` edge into `factDerivedClass`. Recovers
multiple-inheritance/diamond bases the layout analysis missed — `ooex5` (+Derived→Base2, and drops
a spurious thunk-class), `ooex8` (+D→B, D→C), `ooex10` (+Group→Inner2), and the `.so` `liboopoly`
(+all three →Shape edges, previously zero). Inert on MSVC/PE. **Remaining:** virtual bases (the
`itaniumRTTIBase` offset is a vtable offset there, not an object offset — deferred); classes are
still fragmented into vftable-class + ctor-class on some diamonds (pre-existing, not worsened);
route 2 can't identify a *stripped* vtable-less base.

## Net field-readiness

PIE executables and stripped binaries — the two most common real-world conditions — now work for class recovery (+ names on PIE, + names when not stripped). **Shared objects (`.so`) now recover polymorphic classes + RTTI names + inheritance** (`cd6486e`, `0fcb919`), closing the biggest field gap. **RTTI-driven inheritance** now recovers multiple-inheritance/diamond bases the layout analysis missed. Real libraries work with the documented large-file tuning. Remaining ELF gaps: virtual-base inheritance edges, unifying fragmented diamond hierarchies (vftable-class vs ctor-class), and identifying stripped vtable-less bases.
