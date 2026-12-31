use misdecode::engine::{check, decode, show, Bounds, Codec, Report, Verdict, Witness};
use misdecode::schema::{self, Schema, Type};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::exit;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
usage:
  misdecode OLD.rs NEW.rs --codec postcard|bincode1|bincode2 [options]
  misdecode history V1.rs V2.rs [V3.rs ...] --codec postcard|bincode1|bincode2 [options]

options:
  --type T              root struct/enum name (defaults to first item in each file)
  --rename OLD=NEW      treat NEW as a rename of OLD (also accepts Type.OLD=NEW)
  --strict-trailing     classify unread trailing bytes as LOUD instead of IGNORED
  --bound N             max Vec/String length in 0..=16 (default 2; ASCII-only above 2)
  --max-paths N         max paths per deepening pass before UNDECIDED (default 3000000)
  --minimize-paths N    extra paths spent shortening a witness (default 200000)
  --format text|json    output format (default text)
  -h, --help            show this help and exit
  -V, --version         show version and exit

exit codes (highest priority first):
  64  usage or unsupported input
  70  internal error
   1  any SILENT
   3  any UNDECIDED
   2  any LOUD or IGNORED
   0  all COMPATIBLE";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Text,
    Json,
}

struct CheckEntry {
    writer_file: String,
    reader_file: String,
    direction: String,
    verdict: Verdict,
    field: Option<String>,
    witness_hex: Option<String>,
    witness_len: Option<usize>,
    shortest_proven: bool,
    floor: usize,
    paths: u64,
    writer_value: Option<String>,
    reader_value: Option<String>,
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(64)
}

fn codec_name(c: Codec) -> &'static str {
    match c {
        Codec::Postcard => "postcard",
        Codec::Bincode1 => "bincode1",
        Codec::Bincode2 => "bincode2",
    }
}

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Silent => "SILENT",
        Verdict::Loud => "LOUD",
        Verdict::Ignored => "IGNORED",
        Verdict::Compatible => "COMPATIBLE",
        Verdict::Undecided => "UNDECIDED",
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(v: &Option<String>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn json_bounds(b: Bounds) -> String {
    format!(
        "{{\"integers\":\"exact\",\"str_bytes\":{},\"str_ascii_only_above\":2,\"vec\":{},\"map\":{},\"max_paths\":{},\"minimize_paths\":{},\"strict_trailing\":{}}}",
        b.str_bytes, b.vec, b.map, b.paths, b.minimize, b.strict_trailing
    )
}

fn priority(v: Verdict) -> i32 {
    match v {
        Verdict::Compatible => 0,
        Verdict::Ignored | Verdict::Loud => 2,
        Verdict::Undecided => 3,
        Verdict::Silent => 4,
    }
}

fn exit_code(worst: i32) -> i32 {
    if worst == 4 { 1 } else { worst }
}

fn decode_summary(codec: Codec, t: &Type, bytes: &[u8]) -> String {
    match decode(codec, t, bytes) {
        Ok((v, buf, _)) => show(&v, t, &buf),
        Err(e) => format!("<error: {e}>"),
    }
}

fn print_bounds_header(b: Bounds) {
    println!(
        "checked: every integer value; strings <= {} bytes{}; Vec <= {} items; maps <= {} entry",
        b.str_bytes,
        if b.str_bytes > 2 { " (ASCII only above 2)" } else { "" },
        b.vec,
        b.map
    );
}

fn run_one(
    codec: Codec,
    b: Bounds,
    writer_file: &str,
    reader_file: &str,
    direction: String,
    w: &Type,
    r: &Type,
    fmt: Format,
) -> CheckEntry {
    let rep: Report = check(codec, w, r, b);
    let witness: Option<&Witness> = match rep.verdict {
        Verdict::Silent => Some(rep.silent.as_ref().expect("silent witness")),
        Verdict::Loud => Some(rep.loud.as_ref().expect("loud witness")),
        Verdict::Ignored => Some(rep.ignored.as_ref().expect("ignored witness")),
        _ => None,
    };
    let field = if rep.verdict == Verdict::Silent {
        let f = witness.expect("silent witness").note.trim_start_matches('.');
        Some(if f.is_empty() { "(the value itself)".to_string() } else { f.to_string() })
    } else {
        None
    };
    let (writer_value, reader_value) = match witness {
        Some(x) => (Some(decode_summary(codec, w, &x.bytes)), Some(decode_summary(codec, r, &x.bytes))),
        None => (None, None),
    };
    let entry = CheckEntry {
        writer_file: writer_file.to_string(),
        reader_file: reader_file.to_string(),
        direction,
        verdict: rep.verdict,
        field,
        witness_hex: witness.map(|x| hex_bytes(&x.bytes)),
        witness_len: witness.map(|x| x.bytes.len()),
        shortest_proven: rep.complete,
        floor: rep.floor,
        paths: rep.paths,
        writer_value,
        reader_value,
    };
    if fmt == Format::Text {
        let head = match rep.verdict {
            Verdict::Silent => "SILENT      accepted, wrong value",
            Verdict::Loud => "LOUD        rejects some values; no wrong value within bounds",
            Verdict::Ignored => "IGNORED     known fields correct; extra bytes dropped",
            Verdict::Compatible => "COMPATIBLE  within bounds",
            Verdict::Undecided => "UNDECIDED   budget exhausted or unconfirmed difference: NOT a pass",
        };
        println!("{:<26}{head}   [{} paths]", entry.direction, entry.paths);
        let print = |label: &str, x: &Witness| {
            println!("  {label} ({} bytes): {}", x.bytes.len(), hex_bytes(&x.bytes));
            println!("    writer meant: {}", decode_summary(codec, w, &x.bytes));
            println!("    reader got  : {}", decode_summary(codec, r, &x.bytes));
        };
        match rep.verdict {
            Verdict::Silent => {
                let x = rep.silent.as_ref().expect("silent witness");
                println!("  first wrong field: {}", entry.field.as_deref().unwrap_or("(the value itself)"));
                let label = if rep.complete {
                    "shortest witness".to_string()
                } else {
                    format!("witness (minimality not proven; none of <= {} bytes exists)", rep.floor)
                };
                print(&label, x);
            }
            Verdict::Loud => print("shortest rejected input", rep.loud.as_ref().expect("loud witness")),
            Verdict::Ignored => print("shortest example", rep.ignored.as_ref().expect("ignored witness")),
            _ => {}
        }
    }
    entry
}

fn print_json(mode: &str, codec: Codec, b: Bounds, versions: &[String], entries: &[CheckEntry]) {
    let bounds = json_bounds(b);
    let mut out = String::new();
    out.push_str(&format!(
        "{{\"mode\":{},\"codec\":{},\"bounds\":{bounds}",
        json_escape(mode),
        json_escape(codec_name(codec))
    ));
    if mode == "history" {
        let vs: Vec<String> = versions.iter().map(|v| json_escape(v)).collect();
        out.push_str(&format!(",\"versions\":[{}]", vs.join(",")));
    }
    out.push_str(",\"checks\":[");
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let wlen = match e.witness_len {
            Some(n) => n.to_string(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "{{\"writer\":{},\"reader\":{},\"direction\":{},\"verdict\":{},\"field\":{},\"witness_hex\":{},\"witness_len\":{wlen},\"shortest_proven\":{},\"floor\":{},\"paths\":{},\"writer_value\":{},\"reader_value\":{},\"bounds\":{bounds}}}",
            json_escape(&e.writer_file),
            json_escape(&e.reader_file),
            json_escape(&e.direction),
            json_escape(verdict_name(e.verdict)),
            json_opt_str(&e.field),
            json_opt_str(&e.witness_hex),
            e.shortest_proven,
            e.floor,
            e.paths,
            json_opt_str(&e.writer_value),
            json_opt_str(&e.reader_value),
        ));
    }
    out.push_str("]}");
    println!("{out}");
}

fn parse_schema_file(f: &str) -> Schema {
    let src = std::fs::read_to_string(f).unwrap_or_else(|e| die(&format!("{f}: {e}")));
    schema::parse(&src).unwrap_or_else(|e| die(&format!("{f}: {e}")))
}

fn resolve_type(f: &str, s: &Schema, root: Option<&str>) -> Type {
    s.root(root).unwrap_or_else(|e| die(&format!("{f}: {e}")))
}

fn run() -> i32 {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        die(USAGE);
    }
    let history_mode = if args[0] == "history" {
        args.remove(0);
        true
    } else {
        false
    };

    let (mut files, mut root, mut codec, mut renames, mut b, mut fmt) =
        (Vec::new(), None, None, Vec::new(), Bounds::default(), Format::Text);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| die("missing flag value"));
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            "-V" | "--version" => {
                println!("misdecode {VERSION}");
                return 0;
            }
            "--type" => root = Some(val()),
            "--codec" => {
                codec = Some(match val().as_str() {
                    "postcard" => Codec::Postcard,
                    "bincode1" => Codec::Bincode1,
                    "bincode2" => Codec::Bincode2,
                    c => die(&format!("unknown codec {c}")),
                })
            }
            "--rename" => {
                let v = val();
                let (o, n) = v.split_once('=').unwrap_or_else(|| die("--rename OLD=NEW or Type.OLD=NEW"));
                if o.is_empty() || n.is_empty() || n.contains('.') {
                    die(&format!("invalid rename `{v}` (expected OLD=NEW or Type.OLD=NEW)"));
                }
                if let Some((ty, field)) = o.split_once('.') {
                    if ty.is_empty() || field.is_empty() || field.contains('.') {
                        die(&format!("invalid scoped rename `{v}` (expected Type.OLD=NEW)"));
                    }
                }
                renames.push((o.to_string(), n.to_string()));
            }
            "--format" => {
                fmt = match val().as_str() {
                    "text" => Format::Text,
                    "json" => Format::Json,
                    other => die(&format!("unknown format {other} (expected text or json)")),
                };
            }
            "--strict-trailing" => b.strict_trailing = true,
            "--bound" => {
                let n: usize = val().parse().ok().filter(|n| *n <= 16).unwrap_or_else(|| die("--bound takes 0..=16"));
                (b.vec, b.str_bytes) = (n, n);
            }
            "--max-paths" => b.paths = val().parse().unwrap_or_else(|_| die("bad --max-paths")),
            "--minimize-paths" => b.minimize = val().parse().unwrap_or_else(|_| die("bad --minimize-paths")),
            _ if a.starts_with('-') => die(&format!("unknown flag {a}")),
            _ => files.push(a),
        }
    }

    if history_mode {
        if files.len() < 2 {
            die("usage: misdecode history V1.rs V2.rs [V3.rs ...] --codec postcard|bincode1|bincode2 [options]");
        }
    } else if files.len() != 2 {
        die("usage: misdecode OLD.rs NEW.rs --codec postcard|bincode1|bincode2 [--type T] [--rename OLD=NEW] [--strict-trailing] [--bound N] [--max-paths N] [--minimize-paths N] [--format text|json]");
    }
    let codec = codec.unwrap_or_else(|| die("--codec is required"));

    let mut entries = Vec::new();
    let mut worst = 0;

    if !history_mode {
        let old_schema = parse_schema_file(&files[0]);
        let mut new_schema = parse_schema_file(&files[1]);
        new_schema.apply_renames(&renames).unwrap_or_else(|e| die(&format!("{}: {e}", files[1])));
        let old = resolve_type(&files[0], &old_schema, root.as_deref());
        let new = resolve_type(&files[1], &new_schema, root.as_deref());
        if fmt == Format::Text {
            print_bounds_header(b);
        }
        for (title, wf, rf, w, r) in [
            ("new code reads OLD data", &files[0], &files[1], &old, &new),
            ("old code reads NEW data", &files[1], &files[0], &new, &old),
        ] {
            let e = run_one(codec, b, wf, rf, title.to_string(), w, r, fmt);
            worst = worst.max(priority(e.verdict));
            entries.push(e);
        }
        if fmt == Format::Json {
            print_json("pair", codec, b, &files, &entries);
        }
    } else {
        let mut orig_types = Vec::with_capacity(files.len());
        let mut renamed_types = Vec::with_capacity(files.len());
        for f in &files {
            let s = parse_schema_file(f);
            let t_orig = resolve_type(f, &s, root.as_deref());
            let t_ren = if renames.is_empty() {
                t_orig.clone()
            } else {
                let mut s2 = parse_schema_file(f);
                s2.apply_renames(&renames).unwrap_or_else(|e| die(&format!("{f}: {e}")));
                resolve_type(f, &s2, root.as_deref())
            };
            orig_types.push(t_orig);
            renamed_types.push(t_ren);
        }
        if fmt == Format::Text {
            print_bounds_header(b);
        }
        for i in 0..files.len() {
            for j in (i + 1)..files.len() {
                if fmt == Format::Text {
                    println!("== pair {} <-> {}", files[i], files[j]);
                }
                let w_old = &orig_types[i];
                let r_new = &renamed_types[j];
                for (title, wf, rf, w, r) in [
                    (format!("{} reads {}", files[j], files[i]), &files[i], &files[j], w_old, r_new),
                    (format!("{} reads {}", files[i], files[j]), &files[j], &files[i], r_new, w_old),
                ] {
                    let e = run_one(codec, b, wf, rf, title, w, r, fmt);
                    worst = worst.max(priority(e.verdict));
                    entries.push(e);
                }
            }
        }
        if fmt == Format::Json {
            print_json("history", codec, b, &files, &entries);
        }
    }

    exit_code(worst)
}

fn main() {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(code) => exit(code),
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic".to_string()
            };
            eprintln!("internal error: {msg}");
            exit(70);
        }
    }
}
