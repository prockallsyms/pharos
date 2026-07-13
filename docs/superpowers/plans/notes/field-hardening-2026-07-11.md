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

1. **Shared objects (`.so`): vftable-install detection fails** — `oopoly.so` yields `possibleVFTableWrite=0`, so polymorphic-class + RTTI recovery doesn't fire on `.so`s (non-virtual classes + `new`/`delete` still work). Likely because position-independent vtable installs load the vtable via RIP-relative/GOT rather than the immediate-constant address the X86 installation scanner (`ooanalyzer.cpp` `analyze_vtable_installations`) keys on. PIE *executables* are unaffected (they detect the writes). Fixing `.so` needs the installation scanner to recognize RIP-relative vtable loads — a contained but non-trivial follow-on.
2. **Optimized (`-O2`) code**: devirtualization + inlining reduce or eliminate recoverable OO structure. Inherent and universal (affects MSVC too); worse on trivial programs.
3. **Large binaries**: need the documented tuning (`--no-semantics`, `--threads`, per-function timeout, or the serialized multi-step flow) to complete in reasonable time/memory.
4. **Golden-test flow flakiness**: on some complex/PIE binaries the integrated `ooanalyzer` and standalone `ooprolog` flows produce divergent JSON (a test-harness artifact; the integrated recovery a user gets is correct and deterministic). This is why `ooex9-x86` and a PIE golden are not in the CI set.

## Deep-dive: `.so` vtable-install detection (attempted 2026-07-13, reverted)

Investigated thoroughly; hit a deep wall in the symbolic-execution memory model. Recorded here so it's resumable.

**Mechanism.** In `-no-pie` and PIE *executables*, the ctor installs the vtable with a direct
constant/`lea [rip+vtable]` — the written value is concrete, so `find_vtable_installations`
(`ooanalyzer.cpp`, which keys on `aa.value->isConcrete()`) detects it. In a **shared object**
the ctor is GOT-indirect: `mov rax,[rip+GOT_slot]; lea rdx,[rax+0x10]; mov [this],rdx`. The
vtable address is *loaded from the GOT*, so the written value is only concrete if the GOT read
returns a concrete value.

**Why it fails.** Pharos's `SymbolicRiscOperators::readMemory` (`riscops.cpp`) initializes data
reads as fresh *symbolic* loader/global variables (it does not return the memory image's
concrete bytes). The GOT slot is neither an import nor a `GlobalMemoryDescriptor`, so the read
is symbolic → the written vtable value is symbolic → not detected. `possibleVFTableWrite=0`.

**What was tried (works up to the last step).**
1. Resolve `GLOB_DAT`/`RELATIVE` relocs against in-binary symbols in `descriptors.cpp` (the GOT
   slot for `_ZTV6Circle` → `base + 0x3d28`). Store in a `resolved_pointers_` map + patch the
   memory image.  ✅ verified: the slot reads back the vtable address.
2. In `readMemory`, when a constant read hits `resolved_pointers_`, `initialize_memory` with the
   concrete target.  ✅ verified: the hook **fires and resolves correctly** (`GOTREAD
   0x403FC0 -> 0x403D28`).
3. **Still `possibleVFTableWrite=0`.** So `initialize_memory` with a constant does not make the
   value that `find_vtable_installations` reads from the use-def (`aa.value`) concrete.

**Resumption hypothesis.** The abstract-access value recorded in the use-def/PDG for the write
is captured independently of (or before) the `readMemory` callback's `initialize_memory`, OR
`initialize_memory` with a constant behaves differently than with a loader variable (imports
work via the same call). Next step: trace how/when `aa.value` for the store is produced relative
to the memory-state initialization, in `defuse.cpp` (use-def build) + `riscops.cpp`
(`readMemory`/`initialize_memory`). This is core symbolic-engine work, not a localized fix.

## Net field-readiness

PIE executables and stripped binaries — the two most common real-world conditions — now work for class recovery (+ names on PIE, + names when not stripped). Real libraries work with the documented large-file tuning. The main gap for field use is **polymorphic recovery from shared objects** (limitation #1).
