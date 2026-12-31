//! Ask the real codec crate about specific bytes:
//! confirm CODEC OLD.rs NEW.rs TYPE new-reads-old|old-reads-new "hex bytes"
use misdecode::engine::{replay, Codec};
use misdecode::schema;
use oracle::{decode, encode, judge};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let c = match a[0].as_str() {
        "postcard" => Codec::Postcard,
        "bincode1" => Codec::Bincode1,
        _ => Codec::Bincode2,
    };
    let load = |f: &str| {
        let s = schema::parse(&std::fs::read_to_string(f).unwrap()).unwrap();
        s.root((a[3] != "-").then_some(a[3].as_str())).unwrap()
    };
    let (old, new) = (load(&a[1]), load(&a[2]));
    let (w, r) = if a[4] == "new-reads-old" { (old, new) } else { (new, old) };
    let b: Vec<u8> = a[5].split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect();
    let (v, _) = decode(c, &w, &b).expect("writer type decodes");
    assert_eq!(encode(c, &v, &w), b, "not a real encoder output");
    println!("real codec: {:?} | analyzer replay says wrong value: {}", judge(c, &b, &v, &w, &r), replay(c, &w, &r, &b));
}
