use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_misdecode")).args(args).output().expect("run misdecode")
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn temp_file(label: &str, content: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("misdecode_test_{}_{}_{}.rs", std::process::id(), id, label));
    fs::write(&path, content).expect("write temp schema");
    path
}

#[test]
fn edge_fixtures_match_expected_verdicts_and_exits() {
    let cases: &[(&str, &[&str], i32, &[&str])] = &[
        (
            "variant_insert",
            &["--codec", "postcard"],
            1,
            &["SILENT", "01 00"],
        ),
        (
            "field_swap",
            &["--codec", "bincode1"],
            1,
            &["SILENT", "first wrong field: dst", "01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"],
        ),
        (
            "variant_append",
            &["--codec", "postcard"],
            2,
            &["COMPATIBLE", "LOUD", "02 00"],
        ),
        (
            "signedness",
            &["--codec", "postcard"],
            1,
            &["SILENT", "first wrong field: n", "shortest witness (1 bytes): 01"],
        ),
        (
            "rename",
            &["--codec", "postcard"],
            1,
            &["SILENT", "first wrong field: source", "01"],
        ),
        (
            "rename",
            &["--codec", "postcard", "--rename", "src=source"],
            0,
            &["COMPATIBLE"],
        ),
        (
            "bound_break",
            &["--codec", "postcard"],
            1,
            &["LOUD", "SILENT", "01 00 00 00"],
        ),
        (
            "bound_break",
            &["--codec", "postcard", "--bound", "3"],
            1,
            &["first wrong field: a", "03 00 00 00", "first wrong field: s"],
        ),
    ];

    for &(name, flags, expected_code, needles) in cases {
        let old = format!("fixtures/edge/{name}.old.rs");
        let new = format!("fixtures/edge/{name}.new.rs");
        let mut args = vec![old.as_str(), new.as_str()];
        args.extend_from_slice(flags);
        let out = bin(&args);
        let stdout = text(&out);
        assert_eq!(out.status.code(), Some(expected_code), "{name} {flags:?}: stdout={stdout} stderr={}", err_text(&out));
        for needle in needles {
            assert!(stdout.contains(needle), "{name} {flags:?}: missing {needle:?} in:\n{stdout}");
        }
    }

    let out = bin(&["fixtures/edge/skip_attr.old.rs", "fixtures/edge/skip_attr.new.rs", "--codec", "postcard"]);
    assert_eq!(out.status.code(), Some(64));
    assert!(err_text(&out).contains("skip_serializing_if"));
}

#[test]
fn history_subcommand_checks_every_ordered_pair() {
    let out = bin(&[
        "history",
        "fixtures/history/v1.rs",
        "fixtures/history/v2.rs",
        "fixtures/history/v3.rs",
        "--codec",
        "postcard",
    ]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(1), "stderr={}", err_text(&out));
    assert!(stdout.contains("fixtures/history/v1.rs <-> fixtures/history/v2.rs"));
    assert!(stdout.contains("fixtures/history/v2.rs <-> fixtures/history/v3.rs"));
    assert!(stdout.contains("fixtures/history/v1.rs <-> fixtures/history/v3.rs"));
    assert!(stdout.contains("IGNORED"));
    assert!(stdout.contains("LOUD"));
    assert!(stdout.contains("SILENT"));
    assert!(stdout.contains("00 01"));

    let jout = bin(&[
        "history",
        "fixtures/history/v1.rs",
        "fixtures/history/v2.rs",
        "fixtures/history/v3.rs",
        "--codec",
        "postcard",
        "--format",
        "json",
    ]);
    let json = text(&jout);
    assert_eq!(jout.status.code(), Some(1));
    assert!(json.starts_with("{\"mode\":\"history\",\"codec\":\"postcard\""));
    assert_eq!(json.matches("\"verdict\":").count(), 6);
    assert_eq!(json.matches("\"verdict\":\"SILENT\"").count(), 2);
}

#[test]
fn json_output_contains_spec_fields_and_escapes_strings() {
    let out = bin(&[
        "fixtures/edge/variant_insert.old.rs",
        "fixtures/edge/variant_insert.new.rs",
        "--codec",
        "postcard",
        "--format",
        "json",
    ]);
    let json = text(&out);
    assert_eq!(out.status.code(), Some(1));
    for key in [
        "\"mode\":\"pair\"",
        "\"verdict\":\"SILENT\"",
        "\"field\":\"(the value itself)\"",
        "\"witness_hex\":\"01 00\"",
        "\"shortest_proven\":true",
        "\"floor\":",
        "\"paths\":",
        "\"bounds\":{",
    ] {
        assert!(json.contains(key), "missing {key} in {json}");
    }
}

#[test]
fn scoped_type_rename_does_not_mask_other_types() {
    let old_p = temp_file("scoped_old", "struct Outer { a: A, b: B }\nstruct A { src: u8 }\nstruct B { src: u8 }\n");
    let new_p = temp_file("scoped_new", "struct Outer { a: A, b: B }\nstruct A { source: u8 }\nstruct B { source: u8 }\n");

    let partial = bin(&[
        old_p.to_str().unwrap(),
        new_p.to_str().unwrap(),
        "--type",
        "Outer",
        "--codec",
        "postcard",
        "--rename",
        "A.src=source",
    ]);
    assert_eq!(partial.status.code(), Some(1));
    assert!(text(&partial).contains("first wrong field: b.source"));

    let both = bin(&[
        old_p.to_str().unwrap(),
        new_p.to_str().unwrap(),
        "--type",
        "Outer",
        "--codec",
        "postcard",
        "--rename",
        "A.src=source",
        "--rename",
        "B.src=source",
    ]);
    assert_eq!(both.status.code(), Some(0));
    assert!(text(&both).contains("COMPATIBLE"));

    let _ = fs::remove_file(old_p);
    let _ = fs::remove_file(new_p);
}

#[test]
fn undecided_exit_code_and_help_version() {
    let old_p = temp_file("und_old", "struct S { a: Vec<String>, b: Option<u64>, c: u64 }");
    let new_p = temp_file("und_new", "struct S { a: Vec<String>, b: Option<u64>, c: u64 }");
    // Tiny path budget on identical schemas triggers UNDECIDED (exit 3), never COMPATIBLE (exit 0).
    let out = bin(&[
        old_p.to_str().unwrap(),
        new_p.to_str().unwrap(),
        "--codec",
        "bincode2",
        "--max-paths",
        "0",
    ]);
    assert_eq!(out.status.code(), Some(3), "stdout={} stderr={}", text(&out), err_text(&out));
    assert!(text(&out).contains("UNDECIDED"));
    let _ = fs::remove_file(old_p);
    let _ = fs::remove_file(new_p);

    let dora_budget = bin(&[
        "fixtures/dora/old.rs",
        "fixtures/dora/new.rs",
        "--type",
        "DataflowRecord",
        "--codec",
        "bincode2",
        "--max-paths",
        "1000",
    ]);
    assert_eq!(dora_budget.status.code(), Some(1));
    assert!(text(&dora_budget).contains("UNDECIDED"));
    assert!(text(&dora_budget).contains("SILENT"));

    assert_eq!(bin(&["--help"]).status.code(), Some(0));
    let ver = bin(&["--version"]);
    assert_eq!(ver.status.code(), Some(0));
    assert!(text(&ver).contains("0.2.0"));
}

#[test]
fn cross_codec_migration_checks_work_and_validate_flags() {
    // Identical struct migrated from bincode1 (fixed u16=2B) to postcard (varint u16=1B for small values).
    let s1 = temp_file("xc_old", "struct Msg { a: u16, b: u8 }");
    let s2 = temp_file("xc_new", "struct Msg { a: u16, b: u8 }");

    let out = bin(&[
        s1.to_str().unwrap(),
        s2.to_str().unwrap(),
        "--old-codec",
        "bincode1",
        "--new-codec",
        "postcard",
    ]);
    let stdout = text(&out);
    assert_eq!(out.status.code(), Some(1), "stdout={stdout} stderr={}", err_text(&out));
    assert!(stdout.contains("codecs: OLD=bincode1 NEW=postcard"));
    assert!(stdout.contains("SILENT"));
    // bincode1 {a: 1, b: 0} = [01, 00, 00] -> postcard reads {a: 1, b: 0} (Wait: {a: 0, b: 1} = [00, 00, 01] -> postcard reads {a: 0, b: 0}!)
    // bincode1 {a: 256, b: 0} = 00 01 00 -> postcard reads {a: 0, b: 1}
    // postcard {a: 128, b: 0} = 80 01 00 -> bincode1 reads {a: 384, b: 0}
    assert!(stdout.contains("00 01 00"), "unexpected forward witness in:\n{stdout}");
    assert!(stdout.contains("80 01 00"), "unexpected rollback witness in:\n{stdout}");

    let jout = bin(&[
        s1.to_str().unwrap(),
        s2.to_str().unwrap(),
        "--old-codec",
        "bincode1",
        "--new-codec",
        "bincode2",
        "--format",
        "json",
    ]);
    let json = text(&jout);
    assert_eq!(jout.status.code(), Some(1), "json={json}");
    assert!(json.contains("\"old_codec\":\"bincode1\""));
    assert!(json.contains("\"new_codec\":\"bincode2\""));
    assert!(json.contains("\"writer_codec\":\"bincode1\",\"reader_codec\":\"bincode2\""));
    assert!(json.contains("\"writer_codec\":\"bincode2\",\"reader_codec\":\"bincode1\""));

    // Invalid codec flag combinations must exit 64.
    assert_eq!(bin(&[s1.to_str().unwrap(), s2.to_str().unwrap(), "--old-codec", "bincode1"]).status.code(), Some(64));
    assert_eq!(bin(&[s1.to_str().unwrap(), s2.to_str().unwrap(), "--codec", "postcard", "--old-codec", "bincode1", "--new-codec", "postcard"]).status.code(), Some(64));
    assert_eq!(bin(&["history", s1.to_str().unwrap(), s2.to_str().unwrap(), "--old-codec", "bincode1", "--new-codec", "postcard"]).status.code(), Some(64));

    let _ = fs::remove_file(s1);
    let _ = fs::remove_file(s2);
}

#[test]
fn cli_usage_errors_exit_64() {
    assert_eq!(bin(&[]).status.code(), Some(64));
    assert_eq!(bin(&["history", "fixtures/history/v1.rs", "--codec", "postcard"]).status.code(), Some(64));
    assert_eq!(bin(&["fixtures/edge/rename.old.rs", "fixtures/edge/rename.new.rs", "--codec", "postcard", "--rename", "A.B.c=d"]).status.code(), Some(64));
    assert_eq!(bin(&["fixtures/edge/rename.old.rs", "fixtures/edge/rename.new.rs", "--codec", "postcard", "--format", "yaml"]).status.code(), Some(64));
}

#[test]
fn deterministic_output_across_runs() {
    let args = &["fixtures/edge/bound_break.old.rs", "fixtures/edge/bound_break.new.rs", "--codec", "postcard", "--bound", "3"];
    let a = bin(args);
    let b = bin(args);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.status.code(), b.status.code());
}
