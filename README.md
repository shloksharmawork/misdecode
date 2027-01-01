# misdecode

[![CI](https://github.com/shloksharmawork/misdecode/actions/workflows/ci.yml/badge.svg)](https://github.com/shloksharmawork/misdecode/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2021%20edition-orange)
![Core deps: 0](https://img.shields.io/badge/core%20deps-0-brightgreen)
![Unsafe: 0](https://img.shields.io/badge/unsafe-0-brightgreen)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

Find concrete wrong-value byte witnesses for Rust `postcard`, `bincode` 1, and `bincode` 2 schema changes.

![misdecode terminal demo](assets/demo.svg)

`misdecode` runs the writer and reader decoders in lockstep over byte sets (no SMT solver, zero dependencies in the core crate, zero `unsafe`). For a declared subset of Rust types, it checks **all modelled integer values** and **bounded container lengths** (`String` <= 2 bytes, `Vec` <= 2 items, maps <= 1 entry by default), then prints the exact wire bytes when one schema version accepts data written by another with a different value.

```text
$ misdecode fixtures/dora/old.rs fixtures/dora/new.rs --type DataflowRecord --codec bincode2
checked: every integer value; strings <= 2 bytes; Vec <= 2 items; maps <= 1 entry
new code reads OLD data   SILENT      accepted, wrong value   [505983 paths]
  first wrong field: daemon_ids
  witness (minimality not proven; none of <= 44 bytes exists) (48 bytes): 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 00 00 01 01 01 02 10 00 00 00 fd 00 00 00 00 01 00 00 00 fd 00 00 00 00 01 00 00 00
    writer meant: {uuid: uuid:00000000000000000000000000000000, name: None, descriptor_json: "", status: Failed{error: ""}, daemon_ids: [], node_to_daemon: {"\u{1}": "\u{10}\0"}, uv: false, generation: 0, created_at: 4294967296, updated_at: 4294967296}
    reader got  : {uuid: uuid:00000000000000000000000000000000, name: None, descriptor_json: "", status: Failed{error: "", terminal: false}, daemon_ids: [{machine_id: Some("\u{2}"), uuid: uuid:000000fd0000000001000000fd000000}], node_to_daemon: {}, uv: true, generation: 0, created_at: 0, updated_at: 0}
old code reads NEW data   SILENT      accepted, wrong value   [37 paths]
  first wrong field: generation
  shortest witness (28 bytes): 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 00 00 00 00 00 01 00 00
    writer meant: {uuid: uuid:00000000000000000000000000000000, name: None, descriptor_json: "", status: Failed{error: "", terminal: false}, daemon_ids: [], node_to_daemon: {}, uv: false, generation: 1, created_at: 0, updated_at: 0}
    reader got  : {uuid: uuid:00000000000000000000000000000000, name: None, descriptor_json: "", status: Failed{error: ""}, daemon_ids: [], node_to_daemon: {}, uv: false, generation: 0, created_at: 1, updated_at: 0}
```

Both witnesses above replay cleanly through `bincode` `2.0.1` `config::standard().with_limit::<64 MiB>()` using real `#[derive(Serialize, Deserialize)]` types (`oracle/src/bin/dora.rs`). The fixture comes from [dora-rs/dora#2473](https://github.com/dora-rs/dora/pull/2473) (merged commit `ec445918`, Apache-2.0 — see [NOTICE](NOTICE)).

## Why positional binary codecs fail silently

`postcard` and `bincode` carry no field names or schema tags on the wire. Adding a field inside an enum variant, reordering struct fields, inserting an enum variant before the end, or changing signedness can leave decoding succeeding while values shift across fields. Because `bincode` is now unmaintained ([RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141)), many Rust projects are also auditing or migrating binary formats.

Compatibility is also **not transitive**: `v1 -> v2` and `v2 -> v3` can both avoid `SILENT` corruption while `v1 -> v3` silently misreads fields (`fixtures/history/`). That is why `misdecode history` checks **every ordered pair**, not just adjacent versions.

## Build and test

Requires Rust (verified on WSL2 Ubuntu 24.04 with `rustc 1.101.0` / `cargo 1.101.0`).

```sh
cargo build --release -p misdecode
cargo test --release -p misdecode
```

The core crate has zero dependencies (`cargo tree -p misdecode` prints only `misdecode v0.2.0`) and zero `unsafe` blocks in `src/`. The `oracle/` workspace member (`publish = false`) is the only crate that depends on `serde`, `postcard`, `bincode` 1.3.3, `bincode` 2.0.1, and `uuid`.

## Usage

Compare two schema files in both directions (`new reads old` and `old reads new`):

```sh
misdecode OLD.rs NEW.rs --codec postcard|bincode1|bincode2 [options]
```

Check a cross-codec migration (for example `bincode1` → `postcard` or `bincode2` → `postcard` after `RUSTSEC-2025-0141`):

```sh
misdecode OLD.rs NEW.rs --old-codec bincode1 --new-codec postcard [options]
```

Example on `struct Msg { a: u16, b: u8 }` migrating from `bincode1` to `postcard`:

```text
codecs: OLD=bincode1 NEW=postcard
new code reads OLD data   SILENT      accepted, wrong value   [2 paths]
  first wrong field: a
  shortest witness (3 bytes): 00 01 00
    writer meant: {a: 256, b: 0}
    reader got  : {a: 0, b: 1}
old code reads NEW data   SILENT      accepted, wrong value   [3 paths]
  first wrong field: a
  shortest witness (3 bytes): 80 01 00
    writer meant: {a: 128, b: 0}
    reader got  : {a: 384, b: 0}
```

Check every ordered pair across a version history (for `i < j`, tests both `Vj reads Vi` and `Vi reads Vj`):

```sh
misdecode history V1.rs V2.rs V3.rs ... --codec postcard|bincode1|bincode2 [options]
```

Options:
- `--codec C` — codec for both schemas (`postcard`, `bincode1`, or `bincode2`).
- `--old-codec C`, `--new-codec C` — separate writer/reader codecs for two-file migration checks (aligned subtree skipping is automatically disabled when codecs differ).
- `--type T` — root struct or enum name (defaults to the first item in each file).
- `--rename OLD=NEW` — treat `NEW` as a rename of `OLD` (also supports scoped `Type.OLD=NEW`).
- `--strict-trailing` — treat unread trailing bytes as `LOUD` instead of `IGNORED`.
- `--bound N` — max `Vec` and `String` length in `0..=16` (default `2`; strings longer than `2` bytes are ASCII-only).
- `--max-paths N` — path budget per iterative-deepening pass before returning `UNDECIDED` (default `3000000`).
- `--minimize-paths N` — extra paths spent shortening a witness after finding one (default `200000`).
- `--format text|json` — human-readable text (default) or JSON with `{writer, reader, writer_codec, reader_codec, direction, verdict, field, witness_hex, witness_len, shortest_proven, floor, paths, writer_value, reader_value, bounds}` per directed check.
- `-h, --help`, `-V, --version`.

### Verdicts

| Verdict | Meaning |
|---|---|
| `SILENT` | Concrete bytes that the writer type produces are accepted by the reader with a different value (matched **by name**). |
| `LOUD` | Some writer values are rejected; no wrong value was found **within the declared bounds**. |
| `IGNORED` | Shared fields match; unread trailing bytes are dropped. |
| `COMPATIBLE` | All modelled integer values and bounded containers (`String` <= `N` bytes, `Vec` <= `N` items, maps <= `1` entry) matched. |
| `UNDECIDED` | Path budget exhausted or a candidate difference/rejection failed concrete replay. **NOT a pass.** |

Exit codes (highest priority first): `64` usage or unsupported input, `70` internal error, `1` any `SILENT`, `3` any `UNDECIDED`, `2` any `LOUD` or `IGNORED`, `0` all `COMPATIBLE`.

## Honest scope and limitations

- **Bounded containers, not unbounded proof:** integers are checked over all modelled values (via exact affine comparison after splitting sign bytes), while containers are bounded (`String` <= 2 bytes, `Vec` <= 2 items, maps <= 1 entry by default; strings above 2 bytes are ASCII-only). Do not treat `COMPATIBLE` or `LOUD` as proof of compatibility outside those bounds. For example, `fixtures/edge/bound_break.*` reports `LOUD` at default bounds and `SILENT` with `--bound 3`.
- **Name-based semantics:** "wrong value" compares fields and enum variants **by name**. Intentional renames must be declared with `--rename old=new` or `--rename Type.old=new`. Changes of meaning with the same name and type (e.g. milliseconds to seconds) are invisible.
- **A witness is not evidence of production impact:** a witness shows that bad bytes exist under the schema; it does not show that your stored data or traffic contains them.
- **Codec configs modelled:**
  - `bincode1` models legacy top-level `bincode::serialize`/`deserialize` defaults (fixed-width integers), **not** `DefaultOptions`.
  - `bincode2` models `bincode::config::standard()` (variable-width integer encoding).
  - `postcard` models varint/zig-zag defaults.
- **Schemas are copies:** `misdecode` parses standalone copied type definitions, not your crate or macro expansions. Keeping schema files in sync with your codebase is your responsibility.
- **Unmodelled features are refused (exit `64`):** floats, tuples, arrays, generics, recursion, `u128`, `usize`, enums with more than 128 variants, `borsh`, `#[cfg(...)]`, and wire-changing serde attributes such as `#[serde(skip_serializing_if = ...)]`.
- **`UNDECIDED` is not a pass:** it returns exit code `3` when no `SILENT` witness was found.
- **Minimisation:** only byte length is minimised. Output prints `shortest witness` only when branch-and-bound finished; otherwise it prints the proven `floor` from completed passes.

## The `dora-rs` fixture: synthetic distribution

In `dora-rs/dora`, the `terminal` field change appears in tag `v1.0.0-rc.3` without the `SCHEMA_VERSION` bump fix; `v1.0.0-rc.4` has both (`#2473`). There is no evidence here that any real `dora` users were affected.

To see how common corruption is under a synthetic workload (non-empty strings, `oracle/src/bin/dora.rs`, 200,000 `Failed` records per direction through `bincode` `2.0.1` `config::standard().with_limit::<64 MiB>()`):

| Direction | Correct | Error (loud) | Silently wrong |
|---|---:|---:|---:|
| New code reads old data | 0 | 200,000 | 0 (0.0%) |
| Old code reads new data (rollback) | 0 | 161,057 | 38,943 (19.5%) |

In the rollback direction, the 38,943 silent mismatches split into `16,599` `terminal=true` (`machine_id`) and `22,344` `terminal=false` (`generation`, `uv`, `node_to_daemon`, `timestamps`, and `1` `daemons_LOST`). The forward `48`-byte witness required unlucky values that never occurred in the 200,000 synthetic records.

## Verification

Measured on WSL2 Ubuntu 24.04 (`rustc 1.101.0`, `--release`, single host):

| Check | Result | Time |
|---|---|---:|
| `cargo test --release -p misdecode` (`edges` + `regressions`) | 12 passed, 0 failed | < 1 s |
| `dora` fixture (`bincode2`) | `SILENT` (48 B floor 44 B; 28 B shortest), byte-identical across runs | 4.48 s |
| Differential, cross-codec (`200` schema pairs x 6 ordered codec pairs = `1,200` checks, `1,670,670` values) | `0` failures; `912` witnesses audited; `8` `UNDECIDED` (0.7%) | 28.06 s |
| Differential, exhaustive (`1,000` schema pairs x 3 codecs = `3,000` checks, `5,458,992` values) | `0` failures; `2,628` witnesses audited and matched brute-force shortest length | 14.67 s |
| Differential, sampled (`400` schema pairs x 3 codecs = `1,200` checks, `3,600,000` values) | `0` failures; `1,113` witnesses audited; `19` `UNDECIDED` (1.6%); p99 `2,692 ms`, max `8,309 ms` | — |
| Boundary (`16,843,009` UTF-8 strings, `60` retype checks / `3,932,160` values, `1,648,515` writer-coverage values, `176,000` shape samples) | `0` failures | 15.91 s |
| Planted bugs `M1..M6` (`mutants.py` + `mutants.py boundary`) | `6/6` caught (`M1, M2, M4, M6` by random tiers; `M3, M5` only by boundary tier) | ~80 s |

All `LOUD`, `IGNORED`, and `SILENT` witnesses returned by `check()` / `check_codecs()` are concretely replayed against `decode()` before being kept (falling back to `UNDECIDED` if unconfirmed).

Run the oracle and mutant checks yourself:

```sh
cargo build --release --workspace
./target/release/oracle 200 cross
./target/release/oracle 1000 exhaustive
./target/release/oracle 0 boundary
./target/release/oracle 400 sampled
python3 mutants.py
python3 mutants.py boundary
```

## Related work

These references were checked through search results and abstracts, not full paper reading:

| Work | Difference from `misdecode` |
|---|---|
| [serde-reflection](https://docs.rs/serde-reflection) | Records serde formats under version control so diffs show changes; no silent-vs-loud verdict or byte witness |
| [buf breaking](https://buf.build/docs/breaking) | Rule-based breaking-change checks for Protobuf |
| `savefile`, `binary_compat`, `postcard-schema` | Own format only, or detects that a format changed without synthesizing wrong-value witnesses |
| [UpFuzz (NSDI '26)](https://www.usenix.org/conference/nsdi26/presentation/han) | Tests running distributed-system upgrades (Cassandra, HBase, HDFS) |
| [Upgrade failures (SOSP '21)](https://cs.purdue.edu/homes/yonglezh/pub/upgrade-sosp21.pdf) | Empirical study plus static checkers (DUPChecker) for cross-version format incompatibilities |
| [EverParse (USENIX Security '19)](https://www.usenix.org/conference/usenixsecurity19/presentation/delignat-lavaud) | Generates verified parsers/serializers for one format specification rather than comparing two versions |

## Preliminary patent notes (not legal advice)

A preliminary search found the following related patents/records; this is **not** a freedom-to-operate opinion or legal advice:

| Patent | Note |
|---|---|
| [US6298353B1](https://patents.google.com/patent/US6298353B1/en) | Java class serialization compatibility (listed expired) |
| [US7386836B2](https://patents.google.com/patent/US7386836B2/en) | Concurrent object versions (listed expired) |
| [EP1559031A2](https://patents.google.com/patent/EP1559031A2/en) | Schema evolution (listed withdrawn) |
| [US10922024B1](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10922024) | Amazon: runtime rule picking highest serialization version supported by reader node (excerpt checked; status not verified) |
| [US10120777B1](https://patents.justia.com/patent/10120777) | Oracle: remedial operations while serializing objects (excerpt checked; status not verified) |
| [US7870163B2](https://patents.google.com/patent/US7870163) | Oracle: XML schema evolution in a relational database (listed active; excerpt checked) |

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option. See [NOTICE](NOTICE) for third-party fixture attribution (`dora-rs/dora`, Apache-2.0).
