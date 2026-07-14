# ELF aarch64 vtable + Itanium RTTI (Sub-project #3b) — Design

**Status:** approved 2026-07-14 (user delegated full autonomy: write spec + execute without further approval)
**Part of:** Pharos OOAnalyzer ARM port, sub-project #3. #3a (aarch64 core, non-RTTI OO recovery) is DONE.
#3b is the full polymorphic story: vtable-install detection + Itanium RTTI (class names + inheritance)
on aarch64 executables (non-PIE + PIE), shared objects, and stripped binaries — aimed at the real
target `endoscope-main` (PIE + stripped + `.so`, see memory `pharos-field-test-arm`).

## Goal

Recover polymorphic C++ classes from aarch64 ELF binaries with RTTI class names and inheritance —
the aarch64 equivalent of what #2 delivered for x86-64 — across the executable, PIE, `.so`, and
stripped variants.

## Approach

Reuse, don't rewrite:
- The Itanium RTTI parsing (`add_itanium_rtti_facts` / `emit_itanium_typeinfo` in `oosolver.cpp`,
  the `itanium_demangle` wrapper) and the inheritance rules (`reasonDerivedClass_G`,
  `itaniumTI2Class`, `itaniumVirtualBase` in `rtti.pl`/`rules.pl`) are **ISA-independent** — they
  read type_info structs from `ds.memory` and reason over facts. They should work on aarch64 once
  vtables are detected and vtable/typeinfo memory is readable.
- The x86-64 `.so` **relocation-application** infrastructure (the `descriptors.cpp` reloc loop that
  writes resolved reloc targets into the memmap, plus `resolved_pointers_` + the `readMemory`
  concrete-return hook in `riscops.cpp`) is generalized to aarch64 reloc types rather than
  duplicated.

Established feasibility facts (from the #3b spike):
- aarch64 vtable install is `adrp x, PAGE; add r, x, #lo12; str r, [this]` → the installed vptr is a
  **concrete** address (ROSE's `DispatcherAarch64` evaluates adrp+add). Detectable once the scanner
  accepts aarch64 instructions.
- The `__cxxabiv1` kind-map relocations exist as `R_AARCH64_ABS64` and are matched by symbol name
  (type-independent), so the RTTI kind-map populates on aarch64.
- Baseline: current tool on a polymorphic aarch64 exe recovers classes as *isolated ctor-based
  classes* with **zero** vtables/RTTI/inheritance (scanner is `isSgAsmX86Instruction`-gated).

## Stages (each independently testable + committable)

### Stage 1 — non-PIE aarch64 executable
- Un-gate the vtable-install scanner: `find_vtable_installations` (`libpharos/ooanalyzer.cpp` ~604)
  requires `isSgAsmX86Instruction(insn)`; widen it to also accept aarch64 instructions
  (`isSgAsmAarch64Instruction`, or base `SgAsmInstruction` with the existing value/mem/mapped/
  not-call checks doing the real filtering). The installed value is already concrete.
- Verify #2's RTTI path fires: `itaniumVFTableTypeInfo` / `itaniumRTTI` / `itaniumRTTIBase` facts
  emit, `reasonRTTIInformation` names the vftable, `reasonDerivedClass_G` recovers inheritance.
- Expected: polymorphic classes recover with names (`Shape`/`Rectangle`/…) + inheritance, matching
  the x86-64 result. Vtable/typeinfo contents are absolute/in-image on `-no-pie` (directly readable).

### Stage 2 — PIE executable + shared object (relocation-driven)
- Extend the reloc-application loop in `descriptors.cpp` with aarch64 data-reloc types, matched by
  **raw ELF value** (ROSE `get_type()` returns the raw number; there are no ROSE enum constants for
  these): `R_AARCH64_ABS64` = 257, `R_AARCH64_GLOB_DAT` = 1025, `R_AARCH64_RELATIVE` = 1027
  (JUMP_SLOT = 1026 already handled for imports). Write the resolved target into the memmap so the
  vtable's own contents (typeinfo pointer, vfunc pointers — zero in the PIE/.so static image) become
  readable, exactly as the x86-64 `.so` fix does. Resolution: GLOB_DAT(defined) → base+symval;
  ABS64(defined) → base+symval+addend; RELATIVE → base+addend.
- For `.so`, the ctor loads the vtable GOT-indirectly (`adrp r,PAGE; ldr r,[r,#:got_lo12:...]`).
  Record the GOT slot → target in `resolved_pointers_` (GLOB_DAT against the vtable symbol) so the
  `readMemory` hook returns the vtable address as a concrete value and the install write is concrete
  — identical mechanism to the x86-64 `.so` fix.
- Keep everything arch-conditional / 64-bit-gated (aarch64 is LP64; i386-style REL in-place addends
  are not in play).

### Stage 3 — stripped + real-target validation
- Confirm class *names* survive stripping on aarch64 (RTTI in `.rodata`/relocs; method names lost —
  same as x86-64 stripped). Non-polymorphic classes remain unnamed (expected).
- Run the real `endoscope-main` (and, opportunistically, a `libsamd-*.so`) as an **observational
  smoke test**: report how many classes / names / inheritance edges recover, and capture any
  real-world gaps as follow-ups. This is not a golden (real-world, optimized, may need tuning).

## Components / files

- `libpharos/ooanalyzer.cpp` — un-gate `find_vtable_installations` for aarch64 (Stage 1).
- `libpharos/descriptors.cpp` — aarch64 data-reloc application + GOT-slot resolution (Stage 2),
  extending the existing x86-64 `.so` reloc loop.
- `libpharos/riscops.cpp` — no change expected (the `readMemory` `resolved_pointers_` hook is
  arch-neutral); confirm it fires for aarch64 GOT reads.
- `libpharos/oosolver.cpp`, `share/prolog/oorules/{rtti.pl,rules.pl,facts.pl}` — no change expected
  (reused from #2); adjust only if an aarch64-specific gap surfaces.
- Fixtures: cross-compile `oopoly` to `tests/ooex_gcc_aarch64/Debug/` variants (`-no-pie` exe, PIE
  exe, `.so`, stripped exe) + goldens under `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/`.

## Data flow

aarch64 ELF → ROSE partition + `DispatcherAarch64` symbolic exec (#3a) → vtable-install scanner
(un-gated, Stage 1) detects the concrete vptr write → `add_itanium_rtti_facts` reads typeinfo
(memory readable directly on `-no-pie`, or via reloc-application on PIE/.so, Stage 2) → itaniumRTTI/
RTTIBase/VFTableTypeInfo facts (#2) → Prolog `reasonRTTIInformation` (names) + `reasonDerivedClass_G`
(inheritance) → finalVFTable (named) + finalInheritance.

## Definition of done

1. Polymorphic aarch64 classes recover with RTTI class names + inheritance on: **non-PIE exe** (Stage
   1), **PIE exe**, and **`.so`** (Stage 2); each with a committed golden.
2. **Stripped** aarch64 exe keeps class names (golden or documented check).
3. **Full x86/MSVC/clang regression stays green** (190/190) — every aarch64 change arch-conditional
   and inert on x86/PE.
4. `endoscope-main` recovers at least some named classes (observational; documented, not a golden).

## Non-goals

- aarch64 method-symbol *naming* of non-polymorphic classes (a #3a leftover, orthogonal).
- ARM32/aarch32.
- New RTTI reasoning (reuse #2; only wire aarch64 into it).

## Risks

- **(a)** `analyze_possible_vtable` validating aarch64 vtable entries — should pass once contents are
  readable (vfunc pointers are code addresses); watch for false rejects.
- **(b)** PIE/.so reloc-application correctness on aarch64 — mitigated by reusing the proven x86-64
  mechanism and per-variant goldens.
- **(c)** The real target is optimized real-world code and may reveal further gaps; Stage 3 is
  observational, not a hard gate, so it cannot block the sub-project.
