# misdecode v0.1: build spec for an implementing agent

Starting point: the working prototype in this directory. v0.1 restructures and hardens it.
Never weaken a verdict rule or test criterion to make a run pass.

## 1. Claim
For a declared subset of Rust types under postcard, bincode 1 (legacy defaults) and bincode 2
(`standard()`), decide whether bytes written by one schema version can be accepted by another with a
different value, and print the bytes. Exact over all modelled integer values; bounded over containers.
Not claimed: novelty of compatibility checking in general, proof about your binary, or any other codec.

## 2. Repository
Name `misdecode` (no GitHub repository of that name found by name search; unregistered on crates.io,
checked 2026-12; re-check before publishing). License MIT OR Apache-2.0: add both texts and a NOTICE
for the Apache-2.0 dora fixture. Core crate: zero dependencies, no `unsafe`.

    src/lib.rs  main.rs
    src/schema/{lex,parse,resolve}.rs     strict subset; refuse, never guess
    src/codec/{mod,postcard,bincode1,bincode2}.rs   writer shapes + reader splits, one file per codec
    src/engine/{bytes,chooser,writer,reader,search}.rs
    src/semantics/{diff,translate,replay}.rs
    src/report/{text,json}.rs
    oracle/   (publish=false; only place allowed to depend on serde or codec crates)
    tests/  fixtures/{dora,edge,history,limits}/  .github/workflows/ci.yml

## 3. CLI and API contract
    misdecode OLD.rs NEW.rs --codec postcard|bincode1|bincode2 [--type T] [--rename OLD=NEW]...
              [--strict-trailing] [--bound 0..16] [--max-paths N] [--minimize-paths N]     (exists)
    misdecode history V1.rs V2.rs V3.rs... --codec C [same flags]                            (new)
    --format text|json                                                                     (new)

`history` checks **every ordered pair**, not only neighbours (see 5). Output order is deterministic.
JSON per direction: {verdict, field, witness_hex, shortest_proven, floor, paths, bounds}.

Exit code, highest-priority match first: 64 usage or unsupported input; 70 internal error (new: today
an engine assert exits 101); 1 any SILENT; 3 any UNDECIDED; 2 any LOUD or IGNORED; 0 all COMPATIBLE.

    pub fn check(codec: Codec, writer: &Type, reader: &Type, bounds: Bounds) -> Report
    pub fn replay(codec: Codec, writer: &Type, reader: &Type, bytes: &[u8]) -> bool

## 4. Algorithm
A writer (explicit stack, expanded only when the reader needs a byte) emits byte *sets*. A recursive
reader splits those sets at each decision. All choices go through one chooser; paths are enumerated by
deterministic replay. Iterative deepening on witness length (12, 24, 32, then steps of 4 to 96, then
unbounded), branch-and-bound inside a pass.

## 5. Invariants (each needs its own test)
* I1 Product path condition: every continuing path constrains each byte independently. A codec feature
  that relates two bytes (checksums, unique or sorted keys enforced by the reader) breaks exactness:
  refuse it or handle it explicitly.
* I2 Every decoded integer is affine in the bytes after splitting sign bytes (zig-zag is compared by
  inverting it). Difference search is therefore exact, not sampled.
* I3 Aligned skip: a subtree may be skipped only at the same field path with an identical type.
* I4 Every SILENT witness is replayed concretely, with real map semantics, before it is kept. If none
  of the candidate completions replays, the result is UNDECIDED. New in v0.1: replay LOUD and IGNORED too.
* I5 COMPATIBLE, LOUD and IGNORED require an exhaustive search. Budget exhaustion is UNDECIDED.
* I6 Determinism: no clock, randomness or hash-order dependence. Budgets count paths, not seconds.
* I7 Writer shapes partition the real encoder's outputs: complete, disjoint, nothing extra.
* Minimisation: only length is minimised. Print "shortest" only if branch-and-bound finished; otherwise
  print the floor, taken only from passes that completed.

Traps, all observed while prototyping:
* Pair closure. v1 {a, x: u8}, v2 {a}, v3 {a, y: u8}: neither neighbouring pair is SILENT, v1/v3 is.
* Fake exhaustiveness. Integers are exact; containers are bounded; strings above 2 bytes are ASCII only.
  Every report prints its bounds.
* Duplicate map keys once produced a false "wrong value" at witness level (fixed, regression test).

## 6. v0.1 work, in order
1. Split modules without behaviour change: all logs' verdicts and witnesses must be byte identical.
2. Exit 70 instead of panics; replay LOUD and IGNORED witnesses.
3. `history`, JSON, per-type renames (`Type.old=new`; today renames are global).
4. Separate `--old-codec` / `--new-codec` for bincode-to-postcard migrations (writer and reader differ).
5. Then, each with oracle coverage first: tuples, arrays, `u128`, tags above 127.
Floats, borsh and custom serde impls stay refused.

## 7. Test matrix and pass criteria
| Test | Pass criterion | Prototype today |
|---|---|---|
| Exhaustive differential, 1000 pairs x 3 codecs | verdict equals brute force; shortest length equals brute-force minimum | 0 failures, 2628 lengths matched |
| Sampled differential, 400 pairs x 3, 3000 values | never under-reports; every witness audited by the real crate; UNDECIDED <= 2% | 0 failures, 19/1200 = 1.6% |
| Boundary: all <=3-byte strings; all u16/i16 retypes; writer partition | 0 failures | 0 failures |
| Mutants M1..M6 (`mutants.py`) | each caught by at least one tier | 6/6 |
| Adversarial fixtures (`run_edges.sh`) | expected verdict and exit code, asserted in tests/ (today: logged only) | logged |
| Determinism | two runs byte identical | identical on one machine |
| Performance, 1 vCPU | dora <= 10 s; sampled p99 <= 5 s | 6.5 s; 3.4 s, max 13.5 s |

Mutant and performance thresholds are regression gates, not evidence of correctness. The random tiers
alone miss M3 and M5; keep the boundary tier.

## 8. README honesty rules
State: bounds; name-based meaning of "wrong"; that a witness need not occur in real data; which bincode
config is modelled; that schemas are copies; that UNDECIDED is not a pass.
Do not write: "proves compatibility", "exhaustive" without the bounds, "first tool", "patent-free",
or that dora users were affected (no evidence).
Report the dora numbers with their distribution: synthetic records with non-empty strings. New code
reading old data: 0 of 200,000 silent. Old code reading new data: 38,943 of 200,000 silent.
The `terminal` change is in tag v1.0.0-rc.3 without the fix; v1.0.0-rc.4 has both.

## 9. Verified references
* UpFuzz, NSDI '26: https://www.usenix.org/conference/nsdi26/presentation/han
* Upgrade failures, SOSP '21: https://cs.purdue.edu/homes/yonglezh/pub/upgrade-sosp21.pdf
* EverParse, USENIX Security '19: https://www.usenix.org/conference/usenixsecurity19/presentation/delignat-lavaud
* serde-reflection: https://docs.rs/serde-reflection   * buf breaking: https://buf.build/docs/breaking
* bincode unmaintained: https://rustsec.org/advisories/RUSTSEC-2025-0141
These were checked through search results and abstracts, not full reading.

## Unverified
No legal patent review; no users yet.
(v0.2.0 adds `--old-codec` / `--new-codec` cross-codec migrations with aligned-skip disabled when codecs differ; verified on WSL2 Ubuntu 24.04 with `rustc 1.101.0`: `edges` + `regressions` 12/12, `dora` 4.48 s byte-identical, cross-codec 1,200 checks 0 failures / 8 UNDECIDED, exhaustive 3,000 checks 0 failures, boundary 0 failures, sampled 1,200 checks 0 failures / 19 UNDECIDED, mutants 6/6 caught across tiers.)
