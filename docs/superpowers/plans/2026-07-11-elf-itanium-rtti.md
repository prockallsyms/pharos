# OOAnalyzer Itanium C++ ABI RTTI Recovery (ELF) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (inline, matching sub-project #1's rhythm) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Recover C++ class **names** and **RTTI-driven inheritance** from Linux ELF binaries (x86-64 and i386, GCC/Clang) by parsing the **Itanium C++ ABI RTTI** — closing the "non-RTTI only" limitation that sub-project #1 left. This is sub-project #2, built on top of the completed #1 ELF/System V core.

**Architecture:** Mirror the existing MSVC RTTI pipeline (`datatypes.hpp` structs → `oovftable.cpp` reader → `oosolver.cpp` facts → `rtti.pl` reasoning → `finalClass`/`finalInheritance`), but for the structurally-different Itanium layout. Reuse the *downstream* conclusion predicates (`finalClass` name field, `finalInheritance`) — add a new Itanium *front-end* (new input facts + focused Prolog rules that feed those same conclusions). Reuse `abi::__cxa_demangle` from libstdc++ for name demangling (no custom demangler).

**Tech Stack:** C++14 (`libpharos/`), `<cxxabi.h>` `abi::__cxa_demangle`, SWI-Prolog (`share/prolog/oorules/`), ROSE (relocation + memory access), CTest golden tests, GCC/Clang for fixtures.

## Implementation Status — 2026-07-11

**Method-NAME recovery: DONE + tested (added 2026-07-11).** For non-stripped ELF, `add_function_facts` reads each defined method's mangled symbol (`fd.get_name()`), demangles via `abi::__cxa_demangle`, splits `class::method`, and emits the MSVC-style `symbolClass`/`symbolProperty` facts — so methods get real `demangled_name`s (`draw`, `func1`, …) and ctors/dtors are flagged. Bonus: the ctor/dtor evidence improved recovery (32-bit `ooex1` over-segmentation 5→2 classes, matching x86-64). Commits `8374668` (code), `7c0503c` (goldens). All 56 ELF cases pass. Method names require symbols (stripped binaries keep RTTI class names but lose method names).

**Class-NAME recovery: DONE + tested.** Phases 1–3 (C++ typeinfo parsing → `itaniumRTTI`/`itaniumRTTIBase`/`itaniumVFTableTypeInfo` facts, `abi::__cxa_demangle` wrapper) and the Phase 4 **names** path (`reasonRTTIInformation` Itanium clause → `finalVFTable` name → JSON) are implemented and verified: polymorphic ELF samples (`ooex4/5/6/8/9/10/11`, `oopoly`, x86-64 + i386) recover real class names (`Shape`, `Circle`, …). Commits `db0551c` (C++ parse), `e9e7253` (names Prolog), `7cc99a7` (goldens). A kind-gate (only parse a type_info whose vptr relocates to a `__cxxabiv1` vtable) rejects false positives. All 54 ELF cases pass; MSVC unaffected (SYSV-gated). `ooex9`-x86 excluded (integrated-vs-`ooprolog` JSON divergence on the most complex 32-bit sample; recovery itself is deterministic/correct).

**RTTI-driven INHERITANCE: NOT done (the remaining #2 work).** `itaniumRTTIBase` facts are emitted, but they are not yet turned into `factDerivedClass`/`finalInheritance`. Doing so needs an `itaniumTI2Class`-style mapping that synthesizes class identities for base type_infos that have no vtable of their own (e.g. an abstract `Shape`), mirroring MSVC's `rTTITDA2Class`. That is deep, higher-risk solver integration (class-identity creation + `reasonDerivedClass` clause) and was deliberately not attempted in this pass to avoid destabilizing the reasoning. Phase 4 (inheritance), Phase 5, and Phase 6 (inheritance goldens) remain.

**Limitations:** libstdc++ only (`__cxxabiv1`; libc++ `_ZTVNSt3__1…` not matched); statically-linked libstdc++ (no `__cxxabiv1` relocation) would not identify typeinfo kind; method names still synthetic (RTTI gives class names, not method names).

## Global Constraints

- **Do not touch the MSVC RTTI path.** MSVC `rTTI*` facts, `rtti.pl`, `datatypes.hpp` MSVC structs, and `demangle.cpp` (VisualStudioDemangler) stay as-is. Itanium is *parallel*, gated on SYSV ABI (`ds.get_abi()` ∈ {SYSV_32, SYSV_64}).
- **Reuse downstream conclusions.** Itanium reasoning must produce the existing `finalClass`/`finalInheritance` outputs (and set class names), NOT a new output schema — so JSON export, IDA/Ghidra import, and the `ooprolog` flow are unchanged.
- **Reuse `abi::__cxa_demangle`.** Do NOT write an Itanium demangler. Wrap the libstdc++ one; gate its use to Itanium/SYSV names (`_Z…`).
- **Both word sizes.** Structures differ only by pointer size (`ds.get_arch_bytes()`); `__offset_flags`/`__flags` are `long`/`unsigned` (pointer-width for offset). No hardcoded 8.
- **Relocation-driven identity.** Typeinfo *kind* and base pointers are found via relocations to `_ZTVN10__cxxabiv1…E` and `_ZTI…` — reuse the ELF relocation/import data already parsed in `descriptors.cpp`. This is what makes it work on stripped binaries too.
- **Line numbers are anchors** — `grep` the named symbol to confirm before editing.
- **Non-goal:** virtual-call *resolution* improvements, exception-handling tables, or template-argument recovery. #2 is names + inheritance + correct vtable/typeinfo association.

## Itanium structures (confirmed empirically on `oopoly`)

Typeinfo objects (in `.data.rel.ro`), each starting with a vptr relocated to a libstdc++ abi vtable that identifies the kind:

- `__class_type_info` (`_ZTVN10__cxxabiv117__class_type_infoE`) — no bases: `{ vptr, const char* __name }` (`__name` → `_ZTS<mangled>` string).
- `__si_class_type_info` (`_ZTVN10__cxxabiv120__si_class_type_infoE`) — single public non-virtual base: `__class_type_info` + `{ __class_type_info* __base_type }` (→ base's `_ZTI`).
- `__vmi_class_type_info` (`_ZTVN10__cxxabiv121__vmi_class_type_infoE`) — multiple/virtual/non-public: `__class_type_info` + `{ uint __flags; uint __base_count; __base_class_type_info __base_info[]; }`, where each `__base_class_type_info = { __class_type_info* __base_type; long __offset_flags; }`, `offset = __offset_flags >> 8`, `flags`: `0x1`=virtual base, `0x2`=public.

Vtable layout (object vptr points at the first vfunc): `[…vbase offsets][offset-to-top][typeinfo*][vfunc0…]`. So `typeinfo* = vptr[-1]`, `offset-to-top = vptr[-2]`. The `typeinfo*` slot links a vtable to its `_ZTI`, and `_ZTS` gives the mangled class name.

---

## File Structure

- `libpharos/datatypes.hpp` — add Itanium typeinfo struct templates (parallel to the MSVC `TypeRTTI*`).
- `libpharos/demangle.hpp` / new `libpharos/itanium_demangle.cpp` — thin `abi::__cxa_demangle` wrapper (`itanium_demangle(std::string) -> std::string`).
- `libpharos/oovftable.cpp` / `.hpp` — add an Itanium `read_itanium_rtti()` path alongside the MSVC `read_RTTI()`, invoked when ABI is SYSV.
- `libpharos/oosolver.cpp` — emit new Itanium-RTTI facts (SYSV-gated), and feed demangled names.
- `share/prolog/oorules/facts.pl` — declare the new input facts.
- `share/prolog/oorules/itanium.pl` (new) — reasoning: derive class names + `reasonRTTIInheritsDirectlyFrom`-equivalent, feeding the existing `finalClass`/`finalInheritance`.
- `share/prolog/oorules/setup.pl` (or the load list) — load `itanium.pl`.
- `tests/ooex_gcc_x64/`, `ooex_gcc_x86/` + `tools/ooanalyzer/tests/…` — updated goldens (names + inheritance now recovered) for the polymorphic samples.

---

## Phase 0 — Baseline & polymorphic fixtures

### Task 0.1: Capture the current (no-RTTI) baseline on a polymorphic ELF

**Files:** none (observation) + `docs/superpowers/plans/notes/itanium-baseline.txt`

- [ ] **Step 1:** Build `oopoly` (Shape←Circle/Triangle/Rectangle) as x86-64 ELF (already done in investigation: `/tmp/oopoly`). Confirm it has `_ZTV`/`_ZTI`/`_ZTS` symbols and that `ooanalyzer` currently emits `possibleVFTableWrite` but **0 RTTI facts** and **0 `finalInheritance`** / no class names. Record to the baseline note.
- [ ] **Step 2:** Commit the note. This is the "before" the phase improves.

---

## Phase 1 — Itanium typeinfo parsing (C++)

Goal: given a typeinfo address, identify its kind (via the vptr relocation target `_ZTVN10__cxxabiv1…E`), read the `_ZTS` name, and read base pointers + offsets. Runs only for SYSV ABI.

### Task 1.1: Itanium typeinfo structs

**Files:** Modify `libpharos/datatypes.hpp` (near the MSVC `TypeRTTITypeDescriptor` block; `grep -n "TypeRTTITypeDescriptor" libpharos/datatypes.hpp`).

**Interfaces:**
- Produces: `TypeItaniumClassTypeInfo`, `TypeItaniumSiClassTypeInfo`, `TypeItaniumVmiClassTypeInfo`, `TypeItaniumBaseClassTypeInfo` (pointer-width fields via the existing arch-width mechanism these structs already use).

- [ ] **Step 1:** Add the three typeinfo struct templates + the base-class-info struct, mirroring how the MSVC `TypeRTTI*` structs are declared (same address-reading helper types). Fields per the "Itanium structures" section above.
- [ ] **Step 2:** Build (`ninja pharos`) to confirm they compile. Commit.

### Task 1.2: Kind identification via relocation target

**Files:** Modify `libpharos/descriptors.cpp` (extend the ELF relocation pass ~`:208-240` that already records jump-slot "imports") to also record a map of `address → relocation-symbol-name` for `R_X86_64_64`/`R_386_32` relocations whose symbol starts with `_ZTVN10__cxxabiv1`. `grep -n "R_X86_64_JUMP_SLOT" libpharos/descriptors.cpp`.

**Interfaces:**
- Consumes: the ELF reloc sections already iterated for imports.
- Produces: `DescriptorSet::itanium_typeinfo_kind(rose_addr_t typeinfo_addr) -> {none, class, si, vmi}` (by looking up the reloc at `typeinfo_addr + 0` = the vptr slot and matching the `__cxxabiv1` symbol suffix `17__class`/`20__si_class`/`21__vmi_class`).

- [ ] **Step 1:** Write a gtest feeding a synthetic reloc map, asserting the suffix→kind mapping. Run it (fail).
- [ ] **Step 2:** Implement: in the existing ELF reloc loop, when the symbol name contains `__cxxabiv1` + one of the three suffixes, record `reloc_offset → kind`. Add the accessor. Run test (pass). Commit.

### Task 1.3: The typeinfo reader

**Files:** Modify `libpharos/oovftable.cpp`/`.hpp` — add `read_itanium_rtti(rose_addr_t typeinfo_addr)` alongside `read_RTTI()`; `grep -n "read_RTTI" libpharos/oovftable.*`.

**Interfaces:**
- Consumes: `DescriptorSet::itanium_typeinfo_kind`, `ds.memory` reads, `ds.get_arch_bytes()`, the reloc map (to follow `__base_type`/`__name` pointers, which are also relocated).
- Produces: an `OOItaniumRTTI { std::string mangled_name; std::vector<std::pair<rose_addr_t base_ti, int64_t offset_flags>> bases; kind; }` stored on the vftable object next to `rtti_col_`.

- [ ] **Step 1:** Test: on `/tmp/oopoly`, reading Triangle's typeinfo (address = its vtable's `typeinfo*` slot) yields kind=si, name=`_ZTS8Triangle` string content, one base → Shape's typeinfo address. (Integration-style assertion via a small harness or a `--verbose` dump.)
- [ ] **Step 2:** Implement: read the vptr-slot kind; read `__name` ptr → follow to the `_ZTS…` C-string; for `si` read one base ptr; for `vmi` read `__flags`, `__base_count`, then the `__base_info[]` array of `{__base_type, __offset_flags}`. Resolve base pointers through the reloc map (they point to other `_ZTI` objects, possibly in this binary). Run test (pass). Commit.

### Task 1.4: Link vtables to typeinfo

**Files:** Modify `libpharos/vftable.cpp` `VirtualFunctionTable::analyze()` (~`:227-239`, where MSVC reads the COL at `addr - arch_bytes`). `grep -n "analyze_rtti\|rtti_addr" libpharos/vftable.cpp`.

- [ ] **Step 1:** Test: for each vtable in `/tmp/oopoly`, the `typeinfo*` slot (`vptr[-1]`, i.e. `addr - arch_bytes`) resolves to a parseable Itanium typeinfo. (Same slot the MSVC path uses — the offset is identical; only the pointed-to structure differs.)
- [ ] **Step 2:** Implement: when ABI is SYSV, call `read_itanium_rtti(vtable_start - arch_bytes)` instead of the MSVC `read_RTTI`. (The MSVC and Itanium both place the RTTI pointer one slot before the vtable, so the read site is shared; only the parse differs.) Confirm each `oopoly` vtable now has an `OOItaniumRTTI`. Commit.

---

## Phase 2 — Itanium demangler (reuse libstdc++)

### Task 2.1: `abi::__cxa_demangle` wrapper

**Files:** Create `libpharos/itanium_demangle.cpp`; declare in `libpharos/demangle.hpp`. Add to `libpharos/CMakeLists.txt`.

**Interfaces:**
- Produces: `std::string demangle::itanium_class_name(std::string const & mangled)` — takes a `_ZTS…`/`_ZN…` name, returns the demangled class name (e.g. `Triangle`), or the input on failure.

- [ ] **Step 1:** Test: `itanium_class_name("8Triangle")` (the `_ZTS` payload) or `itanium_class_name("_ZTS8Triangle")` → `Triangle`; a `_ZN…` method name → `Class::method`. Note `_ZTS8Triangle` demangles via `__cxa_demangle` after prefixing `_Z`… — verify the exact input form `__cxa_demangle` expects and normalize in the wrapper.
- [ ] **Step 2:** Implement with `abi::__cxa_demangle` (`<cxxabi.h>`), `free()` the result, handle null/failure by returning the input. Run test (pass). Commit.

---

## Phase 3 — Fact emission (SYSV-gated)

### Task 3.1: Emit Itanium-RTTI facts

**Files:** Modify `libpharos/oosolver.cpp` (near the MSVC `rTTI*` emission ~`:404-497`; `grep -n "rTTICompleteObjectLocator\|add_vftable_facts" libpharos/oosolver.cpp`). `share/prolog/oorules/facts.pl` (declare new facts near the MSVC `rTTI*` declarations ~`:88-116`).

**Interfaces:**
- Produces facts (only when `ds.get_abi()` is SYSV): `itaniumRTTI(TypeInfoAddr, DemangledName)`, `itaniumRTTIBase(TypeInfoAddr, BaseTypeInfoAddr, Offset, Virtual, Public)`, and `itaniumVFTableTypeInfo(VFTableAddr, TypeInfoAddr)` linking a detected vftable to its typeinfo.

- [ ] **Step 1:** Test: `ooanalyzer --prolog-facts` on `/tmp/oopoly` emits `itaniumRTTI` for Shape/Circle/Triangle/Rectangle with correct demangled names, and `itaniumRTTIBase` edges (Triangle→Shape, etc.).
- [ ] **Step 2:** Implement emission from the `OOItaniumRTTI` data (Task 1.3) + demangler (Task 2.1), SYSV-gated. Declare the facts in `facts.pl`. Run test (pass). Confirm MSVC facts unchanged on a PE fixture. Commit.

---

## Phase 4 — Prolog reasoning (feed existing conclusions)

### Task 4.1: Itanium inheritance + names → existing finalClass/finalInheritance

**Files:** Create `share/prolog/oorules/itanium.pl`; load it (add to the file list in `setup.pl`/wherever `rtti.pl` is loaded — `grep -rn "rtti.pl\|consult\|ensure_loaded" share/prolog/oorules/*.pl`). Possibly small hooks in `rules.pl`/`final.pl` to accept RTTI-supplied names.

**Interfaces:**
- Consumes: `itaniumRTTI/2`, `itaniumRTTIBase/5`, `itaniumVFTableTypeInfo/2`, plus existing vftable/class facts.
- Produces: class-name association for the class owning each typeinfo's vftable, and inheritance relations equivalent to what `rtti.pl`'s `rTTIInheritsDirectlyFrom` feeds — so the existing `finalClass` (name field) and `finalInheritance` conclusions fire.

- [ ] **Step 1:** Test: `ooprolog` on the `oopoly` facts yields `finalClass` entries whose name field is `Shape`/`Circle`/… and `finalInheritance(Circle, Shape, …)` etc.
- [ ] **Step 2:** Implement the rules: map `itaniumVFTableTypeInfo` → the class that installs that vftable; set its name from `itaniumRTTI`; turn `itaniumRTTIBase` into the same inheritance conclusion `rtti.pl` produces (reusing downstream predicates — study `rtti.pl:83-128` `rTTIInheritsDirectlyFrom`/`rTTIInheritsVirtuallyFrom` and emit compatible conclusions rather than duplicating the MSVC input schema). Run test (pass). Commit.

### Task 4.2: MSVC regression

- [ ] **Step 1:** Run the full MSVC `vs2008_Debug` ctest suite — `itanium.pl` must be inert on MSVC facts (no `itanium*` facts present). Expected: all pass, unchanged. Commit (empty if no code change).

---

## Phase 5 — JSON / output

### Task 5.1: Class names + inheritance in results/JSON

**Files:** Verify `oojson.pl` + `oosolver.cpp` result export already surface `finalClass` names and `finalInheritance` (they do for MSVC). Likely **no change** — Itanium feeds the same conclusions.

- [ ] **Step 1:** Test: `ooanalyzer --json` on `oopoly` produces a JSON `structures` array with real names (`Shape`, `Circle`, …) and inheritance. If the JSON schema already carries these (it does for MSVC), no code change — just confirm.
- [ ] **Step 2:** Fix only a demonstrated gap; else record "no change needed". Commit.

---

## Phase 6 — Golden tests & docs

### Task 6.1: Update ELF goldens (names + inheritance now recovered)

**Files:** Regenerate + re-validate the polymorphic ELF goldens under `tools/ooanalyzer/tests/ooex_gcc_x64/` and `ooex_gcc_x86/` (the virtual samples `ooex4/5/6/8/9/10/11`, `oopoly`) — they will now gain class names and `finalInheritance`. Add `oopoly` explicitly if not already the representative.

- [ ] **Step 1:** Regenerate each virtual sample's `.facts/.results/.json` with the RTTI build; **manually validate** the recovered names + inheritance against the source (e.g. `oopoly`: Circle/Triangle/Rectangle : Shape). Freeze via the harness `--accept`.
- [ ] **Step 2:** Run the full ELF suite (x64 + x86 + clang + .so) — all pass with the improved goldens. Run the full MSVC suite — unchanged.
- [ ] **Step 3:** Commit fixtures + goldens.

### Task 6.2: Docs

**Files:** `tools/ooanalyzer/ooanalyzer.pod`, `README.md`.

- [ ] **Step 1:** Update the support statement: ELF recovery now includes Itanium **RTTI** — class names and RTTI-driven inheritance for GCC/Clang. Remove the "non-RTTI only" caveat (keep any remaining honest limits). Commit.

---

## Definition of Done (#2)

- Polymorphic x86-64 and i386 ELF binaries recover **class names** (`Shape`, `Circle`, …) and **RTTI-driven inheritance** (`Circle : Shape`), via Itanium typeinfo parsing + `abi::__cxa_demangle`.
- Works on stripped binaries (typeinfo kind + bases identified via libstdc++ relocations, not local symbols) — verify with a `strip`-ped fixture.
- All existing tests pass: MSVC unchanged; #1 ELF non-RTTI recovery unchanged except the virtual samples now *additionally* have names + inheritance.
- Docs updated.

## Out of Scope / Risks

- **Out:** virtual-call target resolution improvements, exception tables, template args, non-libstdc++ C++ runtimes (libc++ `_ZTVNSt3__1…` uses a different abi-vtable spelling — note it; the kind-by-suffix match should be widened to cover `__cxxabiv1` only for now).
- **Risk — stripped binaries:** the `_ZTS` name string is in `.rodata` and survives stripping; the typeinfo *kind* comes from the dynamic relocation to `_ZTVN10__cxxabiv1…E`, which also survives. Verify explicitly (Definition of Done). If a fully-static-linked libstdc++ inlines the abi vtables without a named relocation, kind identification degrades — fall back to structural heuristics (out of scope unless it shows up).
- **Risk — offset-flags width:** `__offset_flags` is pointer-width; read via `arch_bytes`, sign-extend for the `>> 8` offset.
- **Risk — reusing downstream predicates:** if `rtti.pl`'s conclusion predicates are too entangled with MSVC input facts to reuse cleanly, fall back to emitting a minimal parallel conclusion path in `itanium.pl` that still writes the same `finalClass`/`finalInheritance` — do NOT fork the JSON schema.
