# ELF aarch64 real-world hardening (Sub-project #3c) — Design

**Status:** approved 2026-07-14 (user approved design + execute-through-to-completion, as with #3b).
**Part of:** Pharos OOAnalyzer ARM port, sub-project #3. #3a (aarch64 core) + #3b (aarch64 vtable+RTTI across variants) are DONE. #3c hardens aarch64 analysis against real-world binaries — the actual target `libsamd-*.so` / `endoscope-main`.

## Goal

Make OOAnalyzer survive and produce results on real aarch64 binaries, whose optimized code uses
instructions (NEON/SIMD) that ROSE's `DispatcherAarch64` does not implement and currently **aborts**
on. Then measure real recovery on `libsamd-core.so`, and close the known base pure-virtual vftable
gap from #3b.

## Background / spike finding

Running the current (#3a+#3b) tool on the real `libsamd-core.so` (a stripped but RTTI-rich C++
library: 91 `__cxxabiv1` RTTI relocs, 116 `_ZTS` typeinfo name strings, 1557 aarch64 relocs)
**crashes with SIGABRT**: `Rose[FATAL] IP_movi … vectorType`. ROSE's aarch64 instruction semantics
hits an unimplemented NEON/SIMD instruction (vector-form `movi`) and aborts the whole process. The
`-O0` synthetic fixtures used in #3a/#3b never exercised NEON; real optimized aarch64 code does,
pervasively.

Key facts:
- ROSE has a catchable `BaseSemantics::NotImplemented` exception, and Pharos already wraps
  `processInstruction` in `try/catch (SemanticsException)` (`defuse.cpp:422`, `:461`) — instructions
  that *throw* are already handled (the instruction/function is skipped).
- The `movi` failure **aborts** rather than throwing (SIGABRT + Sawyer `SAWYER_BACKTRACE` hint), so
  Pharos's catch never runs and the entire analysis dies.
- Sawyer exposes a settable assertion-failure handler: `Sawyer::Assert::assertFailureHandler`
  (a `void(*)(const char*, const char*, const std::string&, ...)` function pointer). Installing a
  handler that throws converts ROSE's fatal assertions into catchable C++ exceptions.

## Approach: graceful degradation (Pharos-contained, no ROSE rebuild)

Make Pharos survive ROSE's incomplete aarch64 semantics by turning fatal aborts into per-function
skips. Do NOT extend ROSE's NEON semantics (enormous; needs a multi-hour ROSE rebuild) and do NOT
maintain an opcode blocklist (whack-a-mole).

## Components

### 1. Throwing assertion handler (`libpharos`, init path)
- Install a `Sawyer::Assert::assertFailureHandler` that throws a dedicated catchable exception
  (e.g. a small `pharos::SemanticsAbortException` or reuse an existing Rose/Pharos exception type)
  carrying the assertion message. Install it once, early (e.g. in `DescriptorSet` init or main
  startup), before any analysis runs.
- Inert on x86/MSVC/clang: those runs fire no ROSE assertions, so the handler is never invoked. If
  one ever did fire, the pre-existing behavior was `abort()`, so throwing-then-catching is strictly
  no-worse (and the regression suite proves no assertion fires on the existing corpus).
- Concern: a handler that throws must be one whose exception the analysis can catch and recover
  from (below). Assertions fired *outside* an analysis try/catch (e.g. during partitioning) would
  propagate to a top-level handler — acceptable (fail that specimen cleanly rather than SIGABRT),
  but the primary target is the per-instruction path.

### 2. Broaden the per-instruction catch (`libpharos/defuse.cpp`)
- At the `processInstruction` sites (`:422`, `:461`, and any sibling emulation loops), catch the
  new assertion-exception type in addition to `SemanticsException`, handling it the same way (log,
  skip the instruction/function, continue). This converts "ROSE aborted on a NEON instruction" into
  "this function yielded no facts," so the rest of the binary still analyzes.
- Reuse the existing per-function state handling the `SemanticsException` path already relies on so
  the dispatcher/state is sane for the next function.

### 3. Real-library validation (observational)
- Re-run on `libsamd-core.so` with large-file tuning
  (`--no-semantics --threads=6 --per-function-timeout=20`). Record: does it complete without
  crashing; how many classes / RTTI names / inheritance edges recover; how many functions were
  skipped due to unhandled instructions. This is observational (real optimized code), not a golden.

### 4. Base pure-virtual vftable gap (the #3b follow-up)
- On PIE/`.so`, the base class's own (pure-virtual) vftable object is not emitted (3/4 vftables).
  Investigate `analyze_possible_vtable` rejecting the pure-virtual base vtable once its contents
  arrive via relocation (its slots may be `__cxa_pure_virtual` / relocated entries that fail the
  code-pointer validation). Fix if bounded and arch-conditional; otherwise document precisely and
  leave for later. Not a hard gate (DoD in #3b — names + inheritance — is already met).

## Testing

- **NEON-skip fixture:** a small aarch64 program with a polymorphic class whose *constructor*
  installs the vtable normally, plus a *separate* non-constructor function that uses a NEON/SIMD
  instruction (e.g. vector `movi`, via `-O2` on vectorizable code or an explicit intrinsic). Assert
  that (a) analysis completes without crashing and (b) the class still recovers (ctor vtable install
  unaffected). Commit as an aarch64 golden.
- **Regression:** full x86/MSVC/clang suite stays 100% (the handler is inert on non-crashing runs).
- **libsamd-core.so:** observational, recorded in notes (not a golden).

## Definition of done

1. `libsamd-core.so` analysis completes without SIGABRT and recovers a meaningful (recorded) number
   of its polymorphic classes.
2. The NEON-skip fixture recovers its class with a committed golden; the run does not crash.
3. Full x86/MSVC/clang regression stays green (handler inert on those).
4. Base pure-virtual vftable gap fixed (all-variant 4/4) or precisely documented if unbounded.

## Non-goals

- Extending ROSE's NEON/SIMD semantics (out of scope; graceful-skip instead).
- Recovering OO structure from functions that genuinely require the skipped semantics (accepted
  loss — those functions yield no facts).
- ARM32.

## Risks

- **(a)** Throwing from a Sawyer assertion handler unwinds through ROSE C++ that may not be fully
  exception-safe on the `movi` path → possible leak/secondary fault. Mitigation: the analysis
  already catches `SemanticsException` from the same call site and resets per-function state; sibling
  paths in ROSE already throw `NotImplemented`. Validate on `libsamd-core.so` (many, varied skips).
- **(b)** Skipping NEON-using functions loses their OO facts; if a *constructor* uses NEON its class
  vtable install is missed. In practice ctors rarely use NEON. Accepted, recorded in the validation.
- **(c)** The base-vftable fix may be deeper than bounded — then documented, not forced (non-gating).
