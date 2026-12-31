//! Re-check witnesses with real serde-derive types and the exact call dora used
//! (`bincode::serde::decode_from_slice(..).0`), then ask what realistic data does.
use bincode2::serde::{decode_from_slice, encode_to_vec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
struct DaemonId {
    machine_id: Option<String>,
    uuid: Uuid,
}
macro_rules! schema {
    ($m:ident, { $($failed:tt)* }) => {
        mod $m {
            use super::*;
            #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
            pub enum Status { Pending, Running, Recovering, Stopping, Succeeded, Failed { $($failed)* } }
            #[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
            pub struct Record {
                pub uuid: Uuid,
                pub name: Option<String>,
                pub descriptor_json: String,
                pub status: Status,
                pub daemon_ids: Vec<DaemonId>,
                #[serde(default)]
                pub node_to_daemon: BTreeMap<String, String>,
                #[serde(default)]
                pub uv: bool,
                pub generation: u64,
                pub created_at: u64,
                pub updated_at: u64,
            }
        }
    };
}
schema!(old, { error: String });
schema!(new, { error: String, #[serde(default)] terminal: bool });

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|h| u8::from_str_radix(h, 16).unwrap()).collect()
}
fn dec<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<(T, usize), String> {
    // identical to dora's `decode` helper: 64 MiB allocation limit, trailing bytes ignored
    decode_from_slice(b, bincode2::config::standard().with_limit::<{ 64 * 1024 * 1024 }>()).map_err(|e| e.to_string())
}
fn enc<T: Serialize>(t: &T) -> Vec<u8> {
    encode_to_vec(t, bincode2::config::standard()).unwrap()
}

/// shared fields, as text; `terminal` is compared separately
macro_rules! shared {
    ($r:expr, $err:expr) => {
        format!("{:?}", ($r.uuid, &$r.name, &$r.descriptor_json, $err, &$r.daemon_ids, &$r.node_to_daemon, $r.uv, $r.generation, $r.created_at, $r.updated_at))
    };
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    println!("== witness replay (real derive types, bincode 2.0.1 standard())");
    // direction 1: new code reads an old record
    let b = hex(&a[0]);
    let (o, n): (old::Record, usize) = dec(&b).expect("old type decodes its own record");
    assert_eq!((n, enc(&o)), (b.len(), b.clone()), "witness must be a real encoder output");
    println!("old wrote : {o:?}");
    match dec::<new::Record>(&b) {
        Ok((r, used)) => println!("new read  : Ok, {used}/{} bytes\n            {r:?}", b.len()),
        Err(e) => println!("new read  : Err({e})"),
    }
    // direction 2: old code reads a new record (rollback)
    let b = hex(&a[1]);
    let (w, n): (new::Record, usize) = dec(&b).expect("new type decodes its own record");
    assert_eq!((n, enc(&w)), (b.len(), b.clone()));
    println!("new wrote : {w:?}");
    match dec::<old::Record>(&b) {
        Ok((r, used)) => println!("old read  : Ok, {used}/{} bytes\n            {r:?}", b.len()),
        Err(e) => println!("old read  : Err({e})"),
    }

    println!("\n== what does realistic data do? 200000 Failed records per direction");
    let mut rng = oracle::Rng(1);
    // strings are never empty: an empty machine_id or node name is not realistic
    let word = move |r: &mut oracle::Rng, max: usize| -> String { (0..1 + r.below(max)).map(|_| (b'a' + r.below(26) as u8) as char).collect() };
    let uuid4 = |r: &mut oracle::Rng| {
        let mut u = [0u8; 16];
        u.copy_from_slice(&[r.next().to_le_bytes(), r.next().to_le_bytes()].concat());
        uuid::Builder::from_random_bytes(u).into_uuid()
    };
    let (mut t1, mut t2) = ([0u32; 3], [0u32; 3]); // [correct, error, silent]
    let mut kinds: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..200_000 {
        let daemons: Vec<DaemonId> = (0..rng.below(3)).map(|_| DaemonId { machine_id: (rng.below(2) == 0).then(|| word(&mut rng, 12)), uuid: uuid4(&mut rng) }).collect();
        let map: BTreeMap<String, String> = (0..rng.below(3)).map(|_| (word(&mut rng, 10), word(&mut rng, 10))).collect();
        let t = 1_790_000_000_000u64 + rng.below(1_000_000_000) as u64;
        let o = old::Record {
            uuid: uuid4(&mut rng), name: (rng.below(2) == 0).then(|| word(&mut rng, 16)), descriptor_json: word(&mut rng, 200),
            status: old::Status::Failed { error: word(&mut rng, 60) }, daemon_ids: daemons, node_to_daemon: map, uv: rng.below(2) == 0,
            generation: rng.below(5) as u64, created_at: t, updated_at: t + rng.below(100_000) as u64,
        };
        let old::Status::Failed { error } = &o.status else { unreachable!() };
        match dec::<new::Record>(&enc(&o)) {
            Err(_) => t1[1] += 1,
            Ok((r, _)) => {
                let ok = matches!(&r.status, new::Status::Failed { error: e, terminal: false } if shared!(r, e) == shared!(o, error));
                if !ok && t1[2] == 0 {
                    println!("example (new reads old): wrote gen={} created={} daemons={} map={} uv={} | read {:?} gen={} created={} daemons={} map={} uv={}",
                        o.generation, o.created_at, o.daemon_ids.len(), o.node_to_daemon.len(), o.uv,
                        match &r.status { new::Status::Failed { terminal, .. } => format!("terminal={terminal}"), s => format!("{s:?}") },
                        r.generation, r.created_at, r.daemon_ids.len(), r.node_to_daemon.len(), r.uv);
                }
                t1[if ok { 0 } else { 2 }] += 1;
            }
        }
        let w = new::Record {
            uuid: o.uuid, name: o.name.clone(), descriptor_json: o.descriptor_json.clone(),
            status: new::Status::Failed { error: error.clone(), terminal: rng.below(2) == 0 }, daemon_ids: o.daemon_ids.clone(),
            node_to_daemon: o.node_to_daemon.clone(), uv: o.uv, generation: o.generation, created_at: o.created_at, updated_at: o.updated_at,
        };
        match dec::<old::Record>(&enc(&w)) {
            Err(_) => t2[1] += 1,
            Ok((r, _)) => {
                let ok = matches!(&r.status, old::Status::Failed { error: e } if shared!(r, e) == shared!(w, error));
                if !ok && t2[2] == 0 {
                    println!("example (old reads new): wrote gen={} created={} daemons={} map={} uv={} | read gen={} created={} daemons={} map={} uv={}",
                        w.generation, w.created_at, w.daemon_ids.len(), w.node_to_daemon.len(), w.uv,
                        r.generation, r.created_at, r.daemon_ids.len(), r.node_to_daemon.len(), r.uv);
                    for (name, x, y) in [
                        ("daemon_ids", format!("{:?}", w.daemon_ids), format!("{:?}", r.daemon_ids)),
                        ("node_to_daemon", format!("{:?}", w.node_to_daemon), format!("{:?}", r.node_to_daemon)),
                        ("updated_at", w.updated_at.to_string(), r.updated_at.to_string()),
                    ] {
                        if x != y {
                            println!("  differs: {name}\n    wrote {x}\n    read  {y}");
                        }
                    }
                }
                if !ok {
                    let terminal = matches!(w.status, new::Status::Failed { terminal: true, .. });
                    let mut d = Vec::new();
                    if r.daemon_ids != w.daemon_ids { d.push(if r.daemon_ids.len() != w.daemon_ids.len() { "daemons_LOST" } else { "machine_id" }); }
                    if r.node_to_daemon != w.node_to_daemon { d.push("node_to_daemon"); }
                    if r.uv != w.uv { d.push("uv"); }
                    if r.generation != w.generation { d.push("generation"); }
                    if (r.created_at, r.updated_at) != (w.created_at, w.updated_at) { d.push("timestamps"); }
                    *kinds.entry(format!("terminal={terminal:<5} wrong: {}", d.join("+"))).or_insert(0) += 1;
                }
                t2[if ok { 0 } else { 2 }] += 1;
            }
        }
    }
    println!("new reads old : correct={} error={} silent_wrong={}", t1[0], t1[1], t1[2]);
    println!("old reads new : correct={} error={} silent_wrong={}", t2[0], t2[1], t2[2]);
    for (k, n) in &kinds {
        println!("   {n:>6}  {k}");
    }
}
