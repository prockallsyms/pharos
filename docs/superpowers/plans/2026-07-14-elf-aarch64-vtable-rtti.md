# ELF aarch64 vtable + Itanium RTTI (#3b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Recover polymorphic C++ classes (RTTI class names + inheritance) from aarch64 ELF — non-PIE exe, PIE exe, `.so`, and stripped — reusing #2's Itanium RTTI/inheritance and the x86-64 `.so` relocation-application infra.

**Architecture:** #2's RTTI parsing + inheritance rules are ISA-independent; they fire once (a) the vtable-install scanner accepts aarch64 (the installed vptr is already concrete via `adrp+add`), and (b) on PIE/.so, the vtable's own contents are materialized by extending the reloc-application loop to aarch64 reloc types. Staged: non-PIE exe → PIE+.so → stripped + real target.

**Tech Stack:** C++ (libpharos), ROSE, SWI-Prolog (oorules), CMake/ctest goldens, `g++-aarch64-linux-gnu`, container `pharos-build`.

## Global Constraints

- LOCAL commits only (no fork/PR).
- Every aarch64 change arch-conditional and INERT on x86/PE: full x86/MSVC/clang regression (`ctest -R "ooex_gcc|ooex_clang|ooex_vs"`, currently **190/190**) must stay 100% at each commit.
- Container recipe: `export MSYS_NO_PATHCONV=1`; `docker cp` needs Windows drive-letter source paths (`C:/...`); builds run DETACHED (`docker exec -d ... && touch marker`) + poll. Cross-compile with `aarch64-linux-gnu-g++`; disassemble/inspect with `aarch64-linux-gnu-objdump` (host objdump lacks aarch64). Static analysis → no QEMU.
- Reuse #2 and the x86-64 `.so` reloc infra; only add aarch64 cases. Do not rewrite RTTI/inheritance logic.
- ROSE `SgAsmElfRelocEntry::get_type()` returns the RAW ELF reloc value; aarch64 has no ROSE enum constants — use raw numbers with comments: `R_AARCH64_ABS64`=257, `R_AARCH64_GLOB_DAT`=1025, `R_AARCH64_JUMP_SLOT`=1026 (already handled), `R_AARCH64_RELATIVE`=1027.
- aarch64 architecture class: `Rose::BinaryAnalysis::Architecture::ArmAarch64`; aarch64 instruction node: `SgAsmAarch64Instruction` (`isSgAsmAarch64Instruction`).

---

## Task 1: Polymorphic aarch64 fixtures (4 variants) + baseline

**Files:** Create committed binaries under `tests/ooex_gcc_aarch64/Debug/`: `oopolyA.exe` (non-PIE), `oopolyApie.exe` (PIE), `liboopolyA.exe` (`.so`), `oopolyAstrip.exe` (stripped non-PIE) — each with `.symbols` (stripped one gets an empty/near-empty symbols file). Source is the existing `tests/src/oo/oopoly.cpp`.

**Interfaces:** Produces the four fixture binaries the later tasks generate goldens for.

- [ ] **Step 1: Cross-compile the four variants + symbols**
```bash
export MSYS_NO_PATHCONV=1
docker exec pharos-build bash -c '
  cd /root/pharos/tests/src/oo
  aarch64-linux-gnu-g++ -O0 -g -no-pie  -o /tmp/oopolyA.exe     oopoly.cpp
  aarch64-linux-gnu-g++ -O0 -g -fPIE -pie -o /tmp/oopolyApie.exe oopoly.cpp
  aarch64-linux-gnu-g++ -O0 -g -fPIC -shared -o /tmp/liboopolyA.exe oopoly.cpp
  cp /tmp/oopolyA.exe /tmp/oopolyAstrip.exe && aarch64-linux-gnu-strip /tmp/oopolyAstrip.exe
  for b in oopolyA oopolyApie liboopolyA oopolyAstrip; do
    nm --defined-only /tmp/$b.exe 2>/dev/null | awk "NF==3 && \$3!=\"\" {printf \"%s name %s None\n\", \$1, \$3}" > /tmp/$b.symbols
    printf "%s: %s | %s symbols\n" "$b" "$(file -b /tmp/$b.exe | cut -d, -f1-2)" "$(wc -l < /tmp/$b.symbols)"
  done'
```
Expected: 4 aarch64 ELF binaries; non-stripped ones have symbols, `oopolyAstrip` has ~0.

- [ ] **Step 2: Baseline — confirm current tool recovers no vtables/RTTI on the non-PIE variant**
```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --json=/tmp/b.json --prolog-facts=/tmp/b.facts /tmp/oopolyA.exe >/tmp/b.log 2>&1; echo "vftwrite=$(grep -c possibleVFTableWrite /tmp/b.facts) itaniumRTTI=$(grep -c itaniumRTTI /tmp/b.facts)"'
```
Expected: `vftwrite=0 itaniumRTTI=0` (the gap this sub-project closes).

- [ ] **Step 3: Commit the fixtures**
```bash
export MSYS_NO_PATHCONV=1
W="C:/Users/SamuelVaclavik/Desktop/Tools/pharos/.claude/worktrees/elf-x8664-plan"
for b in oopolyA oopolyApie liboopolyA oopolyAstrip; do
  docker cp pharos-build:/tmp/$b.exe "$W/tests/ooex_gcc_aarch64/Debug/$b.exe"
  docker cp pharos-build:/tmp/$b.symbols "$W/tests/ooex_gcc_aarch64/Debug/$b.symbols"
done
cd "$W"; git add tests/ooex_gcc_aarch64/Debug/oopolyA.* tests/ooex_gcc_aarch64/Debug/oopolyApie.* tests/ooex_gcc_aarch64/Debug/liboopolyA.* tests/ooex_gcc_aarch64/Debug/oopolyAstrip.*
git commit -m "test(arm): polymorphic aarch64 fixtures (non-PIE/PIE/.so/stripped) (#3b)"
```

---

## Task 2 (Stage 1): Un-gate the vtable-install scanner → non-PIE exe recovery

**Files:** Modify `libpharos/ooanalyzer.cpp` (`find_vtable_installations`, ~607). Create golden `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/oopolyA.{facts,results,json}`.

**Interfaces:** Consumes: `isSgAsmAarch64Instruction`. Produces: `possibleVFTableWrite`/`itaniumVFTableTypeInfo`/`itaniumRTTI`/`finalVFTable`/`finalInheritance` facts on aarch64.

- [ ] **Step 1: Widen the scanner's instruction gate**

At `libpharos/ooanalyzer.cpp` ~607 the scanner does:
```cpp
      // This algorithm only works for X86 instructions.
      SgAsmX86Instruction* x86insn = isSgAsmX86Instruction(insn);
      if (!x86insn) continue;
      // ... insn_is_call(x86insn) check ...
```
Change it to accept aarch64 as well. The concrete-value / is-mem / mapped-target / non-concrete-address checks above already do the real filtering; the only x86-specific use is the call-instruction exclusion. Replace with:
```cpp
      // Works for X86 and AArch64 instructions.  The value/mem/mapped checks above are the real
      // filter; the only ISA-specific need here is excluding call instructions (they write a
      // constant return address).  On AArch64 vtable installs are `str`, never a call.
      SgAsmX86Instruction* x86insn = isSgAsmX86Instruction(insn);
      SgAsmAarch64Instruction* a64insn = isSgAsmAarch64Instruction(insn);
      if (!x86insn && !a64insn) continue;
      if (x86insn && insn_is_call(x86insn)) continue;
```
Ensure `<Rose/BinaryAnalysis/InstructionSemantics/...>`/AST include for `SgAsmAarch64Instruction` is present (it is used elsewhere in the tree post-#3a; add the include if the build complains). Adjust any subsequent `x86insn`-typed use in the block to use `insn` (base) instead.

- [ ] **Step 2: Build (detached + poll)** — `docker cp` `ooanalyzer.cpp`, build target `ooanalyzer`, poll `/root/T2B_DONE`/`/root/T2B_FAIL`.

- [ ] **Step 3: Verify non-PIE recovery**
```bash
docker exec pharos-build bash -c '
G=/root/pharos; $G/build/tools/ooanalyzer/ooanalyzer --no-site-file --no-user-file --config=$G/build/tests/testconfig.yaml --json=/tmp/o.rawjson --prolog-facts=/tmp/o.facts --prolog-results=/tmp/o.results /tmp/oopolyA.exe >/tmp/o.log 2>&1
echo "vftwrite=$(grep -c possibleVFTableWrite /tmp/o.facts) itaniumRTTI=$(grep -c itaniumRTTI /tmp/o.facts)"
grep -E "finalVFTable\(|finalInheritance\(|finalClass\(" /tmp/o.results | head -20'
```
Expected: non-zero `possibleVFTableWrite` + `itaniumRTTI`; `finalVFTable` lines carrying real class names (`Shape`/`Rectangle`/`Circle`/`Triangle`) and `finalInheritance` edges to Shape. If vtables detect but RTTI names don't appear, investigate the kind-map / typeinfo read (bounded) before proceeding.

- [ ] **Step 4: x86 regression** — `ctest -R "ooex_gcc_x64|ooex_gcc_x86" -j6` = 100%.

- [ ] **Step 5: Generate golden + register + run its test**
Generate goldens for testcase `ooex_gcc_aarch64/Debug/oopolyA` (config run → sort facts/results, rawjson→json into `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/oopolyA.{facts,results,json}`), `cmake .` to register, `ctest -R "ooex_gcc_aarch64_Debug_oopolyA"` → PASS.

- [ ] **Step 6: Commit** — `git add libpharos/ooanalyzer.cpp tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/oopolyA.*` ; message `feat(arm): detect aarch64 vtable installs -> polymorphic RTTI + inheritance (non-PIE) (#3b)`.

---

## Task 3 (Stage 2): aarch64 relocation application → PIE exe + `.so`

**Files:** Modify `libpharos/descriptors.cpp` (data-reloc application block ~262-287). Create goldens for `oopolyApie` and `liboopolyA`.

**Interfaces:** Consumes: the reloc loop + `resolved_pointers_` + `memory.get_memmap()` (x86-64 `.so` infra). Produces: readable vtable/typeinfo contents on PIE/.so; concrete GOT-indirect installs on `.so`.

- [ ] **Step 1: Add aarch64 data-reloc types to the application block**

In `libpharos/descriptors.cpp`, the data-reloc block (~262-283) already resolves x86 `GLOB_DAT`/`64`/`RELATIVE` and writes the target into the memmap (and records GOT slots in `resolved_pointers_`). Add the aarch64 raw-value cases to each branch:
```cpp
                if ((rtype == SgAsmElfRelocEntry::R_X86_64_GLOB_DAT ||
                     rtype == SgAsmElfRelocEntry::R_386_GLOB_DAT ||
                     rtype == 1025 /* R_AARCH64_GLOB_DAT */) && symval != 0) {
                  resolved = base + symval;
                  resolved_pointers_[base + raddr] = resolved;
                  patch = true;
                } else if ((rtype == SgAsmElfRelocEntry::R_X86_64_64 ||
                            rtype == SgAsmElfRelocEntry::R_386_32 ||
                            rtype == 257 /* R_AARCH64_ABS64 */) && symval != 0) {
                  resolved = base + symval + rel->get_r_addend();
                  patch = true;
                } else if (rtype == SgAsmElfRelocEntry::R_X86_64_RELATIVE ||
                           rtype == SgAsmElfRelocEntry::R_386_RELATIVE ||
                           rtype == 1027 /* R_AARCH64_RELATIVE */) {
                  resolved = base + rel->get_r_addend();
                  patch = true;
                }
```
(Keep the existing `arch_bytes == 8` guard around the block; aarch64 is LP64 with RELA addends, so `get_r_addend()` is correct — same as x86-64.)

- [ ] **Step 2: Build (detached + poll)** — `docker cp descriptors.cpp`, build, poll `/root/T3B_DONE`.

- [ ] **Step 3: Verify PIE exe + `.so` recovery**
```bash
docker exec pharos-build bash -c '
G=/root/pharos; OOA=$G/build/tools/ooanalyzer/ooanalyzer
for b in oopolyApie liboopolyA; do
  $OOA --no-site-file --no-user-file --config=$G/build/tests/testconfig.yaml --json=/tmp/$b.rawjson --prolog-facts=/tmp/$b.facts --prolog-results=/tmp/$b.results /tmp/$b.exe >/tmp/$b.log 2>&1
  echo "== $b: vftwrite=$(grep -c possibleVFTableWrite /tmp/$b.facts) itaniumRTTI=$(grep -c itaniumRTTI /tmp/$b.facts)"
  grep -E "finalVFTable\(" /tmp/$b.results | head
done'
```
Expected: both recover vtables + named vftables. If `.so` shows `possibleVFTableWrite=0`, the GOT-indirect install value isn't concrete — check that the vtable GLOB_DAT slot is in `resolved_pointers_` and the `readMemory` hook fires (bounded investigation, mirror the x86-64 `.so` fix).

- [ ] **Step 4: x86 regression** — full `ctest -R "ooex_gcc_x64|ooex_gcc_x86"` = 100% (the reloc block is shared with x86 `.so`).

- [ ] **Step 5: Goldens for oopolyApie + liboopolyA** — generate, sort, register (`cmake .`), run both tests → PASS.

- [ ] **Step 6: Commit** — `git add libpharos/descriptors.cpp tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/oopolyApie.* .../liboopolyA.*` ; message `feat(arm): apply aarch64 relocations -> vtable/RTTI on PIE exe + .so (#3b)`.

---

## Task 4 (Stage 3): stripped golden + real-target smoke test + docs

**Files:** Golden for `oopolyAstrip`; notes/memory updates. No src changes expected (if a stripped-specific gap appears, fix minimally + re-run x86 regression).

- [ ] **Step 1: Verify stripped keeps class names**
```bash
docker exec pharos-build bash -c '
G=/root/pharos; $G/build/tools/ooanalyzer/ooanalyzer --no-site-file --no-user-file --config=$G/build/tests/testconfig.yaml --json=/tmp/s.rawjson --prolog-facts=/tmp/s.facts --prolog-results=/tmp/s.results /tmp/oopolyAstrip.exe >/tmp/s.log 2>&1
grep -E "finalVFTable\(" /tmp/s.results'
```
Expected: `finalVFTable` still carries RTTI class names (RTTI survives stripping); method names absent.

- [ ] **Step 2: Golden for oopolyAstrip** — generate, register, `ctest -R "ooex_gcc_aarch64_Debug_oopolyAstrip"` PASS.

- [ ] **Step 3: FULL regression (all arches + all 4 new aarch64 goldens)**
```bash
docker exec pharos-build bash -c 'cd /root/pharos/build && ctest -R "ooex_gcc|ooex_clang|ooex_vs" -j6 2>&1 | grep -iE "% tests|failed"'
```
Expected: 100% pass (was 190/190; now +4 aarch64 polymorphic tests).

- [ ] **Step 4: Real-target smoke test (observational, not a golden)**
Copy `endoscope-main` (already staged earlier at `/c/Users/SamuelVaclavik/.claude/jobs/941e0c71/tmp/endoscope-main`) into the container and run with large-file tuning; record class/name/inheritance counts:
```bash
docker exec pharos-build bash -c '/root/pharos/build/tools/ooanalyzer/ooanalyzer --no-semantics --threads=6 --per-function-timeout=20 --json=/tmp/endo.json --prolog-facts=/tmp/endo.facts /tmp/endoscope-main >/tmp/endo.log 2>&1; echo "exit=$?"; echo "classes=$(python3 -c "import json;print(len(json.load(open(\"/tmp/endo.json\"))[\"structures\"]))" 2>/dev/null); itaniumRTTI=$(grep -c itaniumRTTI /tmp/endo.facts); vftwrite=$(grep -c possibleVFTableWrite /tmp/endo.facts)"'
```
Record the result (however it comes out — this is observational). Capture any gaps as follow-ups.

- [ ] **Step 5: Commit golden + update docs/memory**
Commit `tools/ooanalyzer/tests/ooex_gcc_aarch64/Debug/oopolyAstrip.*`; append a #3b section to `docs/superpowers/plans/notes/field-hardening-2026-07-11.md` (what aarch64 now recovers per variant + the endoscope-main smoke result) and update `pharos-port-scope` memory (#3b status). Message: `test(arm): stripped aarch64 polymorphic golden + #3b docs`.

---

## Notes for the implementer
- **Golden generation** (all tasks): run ooanalyzer with `--config=$G/build/tests/testconfig.yaml --json=<out>.rawjson --prolog-facts=<out>.facts --prolog-results=<out>.results`; then `sort` facts and results into the ground path, copy rawjson to `<ground>.json`; `cmake .` in the build dir registers new `.results` goldens; the test is self-consistent by construction.
- **If RTTI/inheritance doesn't fire once vtables are detected:** the parsing/rules are reused from #2 and are ISA-independent — first confirm `itaniumVFTableTypeInfo` facts appear (vtable→typeinfo link), then `itaniumRTTI` (kind-map hit), then the Prolog names. Diagnose in that order; do a bounded fix only for a genuine aarch64-specific gap, keep x86 green.
- **Do not** touch method-symbol naming of non-polymorphic classes or ARM32 (non-goals).
