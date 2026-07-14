# ELF aarch64 Core (Sub-project #3a) — Design

**Status:** approved 2026-07-13
**Part of:** Pharos OOAnalyzer platform expansion, sub-project #3 (ARM). #3a is the first of
three cycles: **#3a core wiring → non-RTTI OO recovery** (this doc), #3b aarch64 RTTI +
inheritance (reuses the Itanium work), #3c hardening on the real target.

## Goal

Recover a simple **non-polymorphic** C++ class — constructor/destructor, one non-virtual
method, a data member, and `new`/`delete` — from a **cross-compiled aarch64 ELF executable**,
proving the instruction-semantics and ABI pipeline works end to end on aarch64.

## Non-goals (deferred to #3b / #3c)

- Virtual functions / vtable-install detection and its scan widening.
- Itanium RTTI parsing and RTTI-driven inheritance (the C++/Prolog RTTI layer already exists and
  is ISA-independent; wiring it for aarch64 is #3b).
- Shared objects (`.so`), stripped binaries, PIE-specific concerns beyond what the fixture needs.
- The real target (`endoscope-main`) — that is #3c.
- ARM32 / aarch32.

## Background / feasibility

Pharos delegates all instruction semantics to ROSE. The pinned ROSE **already provides
`DispatcherAarch64`** (a full aarch64 instruction-semantics dispatcher, compiled into
`librose.so`), which is why ROSE already disassembles aarch64 binaries. The current FATAL
(`This tool requires instruction semantics, which are not currently supported for architecture
'arm-a64'`) comes from Pharos hardcoding the **X86** dispatcher, not from missing semantics.

Therefore #3a is an **arch-abstraction** effort, not an ISA implementation: select ROSE's
existing aarch64 dispatcher and lift Pharos's X86-hardcoded ABI/register/heuristic choices.

The completed ELF x86-64 (#1) and Itanium RTTI (#2) work is ISA-independent and applies directly:
ELF/System-V loading, relocation handling (including the `.so` reloc-application fix), and the
Itanium C++ ABI + RTTI + inheritance layer.

## Architecture strategy: hybrid

Add aarch64 as the second architecture with **minimal branching consolidated behind a few small
accessors**, extending the ABI abstraction that already exists (`get_this_ptr_reg`,
`get_arch_reg`, `pointerSize`). Do **not** build a full architecture-strategy framework yet — a
fuller `ArchInfo` layer can be extracted in #3b once aarch64's real patterns (especially
calling-convention detection) are proven. This matches the surgical, incremental style of #1/#2.

## Components

### 1. Architecture + ABI detection (`libpharos/descriptors.cpp`, `descriptors.hpp`)

- Detect the aarch64 machine type (`EM_AARCH64`) when parsing the ELF header, alongside the
  existing `arch_bytes`-based ABI detection.
- Add a distinct ABI enum value `ABI::SYSV_AARCH64`. It must be distinguishable from `SYSV_64`
  (x86-64) because the two share `arch_bytes == 8` but differ in the this-pointer register.
- `get_this_ptr_reg()` / `get_this_ptr_reg_name()`: return **x0** for `SYSV_AARCH64`
  (x86-64 SysV returns `rdi`; MSVC returns `ecx`).
- Emit the detected ABI in the existing "Detected ABI:" log line.

Interface produced: `ABI::SYSV_AARCH64`; `get_this_ptr_reg()` → x0; consumers are the dispatcher
selection (§2), calling convention (§3), and fact emission (already ABI-gated).

### 2. Dispatcher selection + semantics gate (`libpharos/defuse.cpp`, `libpharos/funcs.cpp`)

- At `defuse.cpp:710` (`dispatcher = RoseDispatcherX86::instance(...)`) select the dispatcher by
  architecture: `DispatcherAarch64` for aarch64, `RoseDispatcherX86` otherwise. Introduce a small
  helper (e.g. `make_dispatcher(architecture, rops)`) so the choice lives in one place rather than
  being duplicated at each dispatcher-creation site (`defuse.cpp`, `badcode.cpp`).
- Ensure the `global_rops` / dispatcher creation path runs for aarch64 so that
  `global_rops != nullptr`. The FATAL gate at `funcs.cpp:1024` and `ir.cpp:933` fires precisely
  when `global_rops == nullptr`; populating it for aarch64 satisfies the gate with no further
  edit. Confirm both gate sites are satisfied (not just one).

Consumes: architecture / ABI from §1. Produces: a working symbolic-execution dispatcher for
aarch64 functions.

### 3. Calling convention — AAPCS64 (`libpharos/convention.cpp`)

- Define a new `CallingConvention` `__aarch64call` (word size 64) beside `__sysv64call`
  (`convention.cpp:1400`), per AAPCS64:
  - integer/pointer parameters in **x0–x7** (in order), remainder on stack;
  - `this` pointer in **x0**; return value in **x0**;
  - callee-saved (non-volatile): **x19–x28**, plus **sp**; (frame pointer x29, link register x30
    handled as the ABI specifies);
  - tag with `ABI::SYSV_AARCH64`.
- Register `__aarch64call` in the default calling-convention set for aarch64 specimens (mirroring
  how the SysV/MSVC sets are built and selected by architecture/word size).

Consumes: register dictionary (§1 / ROSE). Produces: parameter + this-pointer detection for
aarch64 methods, which is what lets OOAnalyzer recognize methods and members.

### 4. Arch-neutral register access (`libpharos/defuse.cpp`, `libpharos/convention.cpp`)

- Replace only the **analysis-gating** hardcoded x86 register-name literals on the aarch64 code
  path — principally the stack pointer (`esp`/`rsp`) and instruction pointer (`eip`/`rip`) — with
  arch-neutral accessors that resolve the role from the architecture's register dictionary
  (ROSE exposes stack-pointer and instruction-pointer registers per architecture).
- This is deliberately scoped: the ~80 x86 register literals across `libpharos` are **not** all
  touched — only those reached when analyzing an aarch64 function. x86/MSVC paths keep their
  existing literals unchanged.

### 5. badcode heuristics (`libpharos/badcode.cpp`)

- The junk-/bad-code detector is a heuristic built on x86 instruction kinds (`x86_jmp`, `x86_cmp`,
  …) and creates its own `RoseDispatcherX86`. Arch-guard it: **skip the x86 heuristic on
  aarch64** for #3a (graceful degradation — it is a quality heuristic, not correctness-critical).
  If it shares the §2 dispatcher helper, it uses the aarch64 dispatcher automatically; otherwise
  guard the x86-kind checks so they are inert on aarch64.

### 6. Prolog rules (`share/prolog/oorules`)

- Route any aarch64 this-pointer / parameter register literals through the existing `util.pl` ABI
  helpers (`thisPtrParam`, `genericThisPtrABIParam`, etc.) — the same abstraction used for the
  ecx/rdi work in #1. Pointer size is already abstracted via `pointerSize/1`.
- No new reasoning rules are expected for #3a (non-RTTI recovery reuses the existing
  layout/ctor/method rules); this component is only ABI-literal routing if any aarch64-specific
  literal appears.

### 7. Testing (`tests/src/oo`, `tools/ooanalyzer/tests`, container)

- Install the cross toolchain in the dev container: `apt-get install g++-aarch64-linux-gnu`.
- Cross-compile a **minimal non-polymorphic fixture** (a class with ctor/dtor, one non-virtual
  method, one data member, exercised via `new`/`delete`) to aarch64
  (`aarch64-linux-gnu-g++ -O0 -g -no-pie`), plus 1–2 of the simplest existing `ooex` cases that
  contain no virtual functions.
- Place the aarch64 binaries in a new fixture directory (e.g. `tests/ooex_gcc_aarch64/Debug/`,
  named `<case>.exe` per the repo convention) with `.symbols`, and generate goldens
  (`.facts` / `.results` / `.json`) the same way the existing ELF fixtures do. The
  `tools/ooanalyzer/CMakeLists.txt` golden glob picks them up automatically.
- Static analysis only — the binaries are never executed, so **no QEMU** is required.

## Data flow

ELF (aarch64) → ROSE partitioner (already decodes aarch64) → Pharos detects `EM_AARCH64` →
`ABI::SYSV_AARCH64`, this-ptr = x0 (§1) → `DispatcherAarch64` + Pharos `SymbolicRiscOperators`
drive per-function symbolic execution (§2) → AAPCS64 calling convention identifies parameters /
this-pointer (§3) → existing arch-independent OO analysis recovers classes / methods / members /
ctors / new-delete → Prolog reasoning (§6) → JSON/facts/results.

## Error handling

- Unknown/other ELF machine types keep the current behaviour (warn "unsupported architecture",
  and — for architectures ROSE has no dispatcher for — the existing FATAL still applies).
- If a latent x86 assumption in `SymbolicRiscOperators` surfaces on aarch64, fail loudly during
  the smoke test (below) rather than silently producing wrong facts.

## Definition of done

1. The minimal non-polymorphic fixture recovers its class (methods, member, ctor/dtor,
   new/delete) on aarch64, matching a committed golden.
2. **All 57 existing x86-64 + MSVC ooanalyzer/ooprolog tests still pass** — every aarch64 change
   is arch-conditional and inert on x86/PE.
3. First implementation step is a **raw symbolic-execution smoke test**: run the aarch64
   dispatcher + Pharos `SymbolicRiscOperators` over a single aarch64 function and confirm register
   /memory effects are produced (validates Risk (a) before building on it).

## Risks

- **(a) Latent x86 assumptions in `SymbolicRiscOperators`.** Pharos's rops subclass ROSE's and are
  mostly generic (operate on addresses/values), but may assume x86 registers somewhere. Mitigation:
  the smoke test above is the first implementation step.
- **(b) aarch64 method/parameter detection quality** depends on the hand-rolled AAPCS64 definition.
  Mitigation: the fixture is deliberately minimal to isolate this from vtable/RTTI concerns.
- **(c) Cross-compiled fixture layout differences** (aarch64 codegen differs from x86) may surface
  gaps in arch-neutral assumptions. Mitigation: start with the single minimal fixture; expand only
  once it passes.
