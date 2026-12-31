use misdecode::engine::{check, replay, Bounds, Codec, Verdict};
use misdecode::schema::{parse, Type};

fn ty(src: &str) -> Type {
    parse(src).unwrap().root(None).unwrap()
}
fn run(c: Codec, w: &str, r: &str) -> Verdict {
    check(c, &ty(w), &ty(r), Bounds::default()).verdict
}

#[test]
fn duplicate_map_keys_are_not_a_wrong_value() {
    let w = ty("struct M { a: u8, m: BTreeMap<u8, u8>, z: u8 }");
    let r = ty("struct M { m: BTreeMap<u8, u8> }");
    assert!(!replay(Codec::Postcard, &w, &r, &[2, 1, 1, 1, 1]));
    assert!(replay(Codec::Postcard, &w, &r, &[1, 0, 1]));
}

/// Adjacent pairs show no wrong value, yet v3 silently misreads v1: history needs every pair.
#[test]
fn compatibility_is_not_transitive() {
    let v1 = "struct R { a: u32, x: u8 }";
    let v2 = "struct R { a: u32 }";
    let v3 = "struct R { a: u32, y: u8 }";
    assert_eq!(run(Codec::Postcard, v1, v2), Verdict::Ignored);
    assert_eq!(run(Codec::Postcard, v2, v3), Verdict::Loud);
    assert_eq!(run(Codec::Postcard, v1, v3), Verdict::Silent);
}

#[test]
fn known_classes() {
    let v1 = "enum C { A, B }";
    assert_eq!(run(Codec::Postcard, v1, "enum C { A, X, B }"), Verdict::Silent);
    assert_eq!(run(Codec::Postcard, v1, "enum C { A, B, X }"), Verdict::Compatible);
    assert_eq!(run(Codec::Postcard, "enum C { A, B, X }", v1), Verdict::Loud);
    assert_eq!(run(Codec::Postcard, "struct S { n: u32 }", "struct S { n: i32 }"), Verdict::Silent);
}

#[test]
fn unmodelled_wire_attributes_are_refused() {
    assert!(parse(r#"struct M { #[serde(skip_serializing_if = "Option::is_none")] a: Option<u8> }"#).is_err());
    assert!(parse("struct M { a: f64 }").unwrap().root(None).is_err());
    let many: String = (0..129).map(|i| format!("V{i},")).collect();
    assert!(parse(&format!("enum E {{ {many} }}")).unwrap().root(None).is_err());
}
