//! Differential: analyzer verdicts vs. the real codec crates on random schema pairs.
use misdecode::engine::{check, check_codecs, Bounds, Codec, Verdict, Witness};
use misdecode::schema::{Field, Type, Variant};
use oracle::*;
use std::collections::BTreeMap;

struct Gen {
    r: Rng,
    n: usize,
    small: bool,
}
impl Gen {
    fn name(&mut self) -> String {
        self.n += 1;
        format!("f{}", self.n)
    }
    fn leaf(&mut self) -> Type {
        if self.small {
            // finite spaces only, so the oracle can enumerate every value
            let k = if self.r.below(12) == 0 { 5 } else { 4 };
            return [Type::Bool, Type::Bool, Type::Uint(8), Type::Int(8), Type::Str][self.r.below(k)].clone();
        }
        let all = [
            Type::Bool, Type::Uint(8), Type::Uint(16), Type::Uint(32), Type::Uint(64), Type::Int(8), Type::Int(16),
            Type::Int(32), Type::Int(64), Type::Str, Type::Uuid,
        ];
        all[self.r.below(all.len())].clone()
    }
    fn ty(&mut self, depth: usize) -> Type {
        if depth == 0 || self.r.below(3) == 0 {
            return self.leaf();
        }
        match self.r.below(if self.small { 4 } else { 5 }) {
            0 => Type::Option(Box::new(self.ty(depth - 1))),
            1 => Type::Vec(Box::new(self.ty(depth - 1))),
            2 => self.strukt(depth - 1),
            3 => {
                let n = 2 + self.r.below(2);
                Type::Enum((0..n).map(|_| self.variant(depth - 1)).collect())
            }
            _ => Type::Map(Box::new(Type::Str), Box::new(self.ty(depth - 1))),
        }
    }
    fn field(&mut self, depth: usize) -> Field {
        let name = self.name();
        Field { name, ty: self.ty(depth) }
    }
    fn strukt(&mut self, depth: usize) -> Type {
        let n = 1 + self.r.below(3);
        Type::Struct((0..n).map(|_| self.field(depth)).collect())
    }
    fn variant(&mut self, depth: usize) -> Variant {
        let n = self.r.below(3);
        let name = self.name();
        Variant { name, fields: (0..n).map(|_| self.field(depth)).collect() }
    }
    fn mutate_fields(&mut self, f: &mut Vec<Field>) {
        let k = self.r.below(6);
        let len = f.len();
        match k {
            0 => {
                let x = self.field(1);
                f.insert(self.r.below(len + 1), x);
            }
            1 if len > 1 => {
                f.remove(self.r.below(len));
            }
            2 if len > 1 => f.swap(self.r.below(len), self.r.below(len)),
            _ if len > 0 => {
                let i = self.r.below(len);
                self.mutate(&mut f[i].ty);
            }
            _ => {
                let x = self.field(1);
                f.push(x);
            }
        }
    }
    fn mutate(&mut self, t: &mut Type) {
        if self.r.below(8) == 0 {
            *t = self.ty(1);
            return;
        }
        match t {
            Type::Struct(f) => self.mutate_fields(f),
            Type::Enum(vs) => {
                let len = vs.len();
                match self.r.below(5) {
                    0 => {
                        let v = self.variant(1);
                        vs.insert(self.r.below(len + 1), v);
                    }
                    1 if len > 1 => {
                        vs.remove(self.r.below(len));
                    }
                    2 if len > 1 => vs.swap(self.r.below(len), self.r.below(len)),
                    _ => {
                        let i = self.r.below(len);
                        self.mutate_fields(&mut vs[i].fields);
                    }
                }
            }
            Type::Vec(a) => self.mutate(a),
            Type::Map(_, v) => self.mutate(v),
            Type::Option(a) => {
                if self.r.below(3) == 0 {
                    *t = (**a).clone();
                } else {
                    self.mutate(a);
                }
            }
            leaf => {
                *leaf = if self.r.below(3) == 0 { Type::Option(Box::new(leaf.clone())) } else { self.leaf() };
            }
        }
    }
}

/// A witness must be something the real writer can produce, and behave as claimed.
fn audit(c: Codec, x: &Witness, want: Outcome, w: &Type, r: &Type) -> Result<(), String> {
    audit_codecs(c, c, x, want, w, r)
}

fn audit_codecs(wc: Codec, rc: Codec, x: &Witness, want: Outcome, w: &Type, r: &Type) -> Result<(), String> {
    let (v, used) = decode(wc, w, &x.bytes).map_err(|e| format!("real writer type cannot decode witness: {e}"))?;
    if used != x.bytes.len() || encode(wc, &v, w) != x.bytes {
        return Err(format!("witness {:02x?} is not a real encoder output", x.bytes));
    }
    let got = match decode(rc, r, &x.bytes) {
        Err(_) => Outcome::Loud,
        Ok((rv, rused)) => {
            if translate(&v, w, r).as_ref() != Some(&rv) {
                Outcome::Silent
            } else if rused < x.bytes.len() {
                Outcome::Ignored
            } else {
                Outcome::Fine
            }
        }
    };
    if got != want {
        return Err(format!("witness claimed {want:?}, real codec ({wc:?}->{rc:?}) says {got:?}: {:02x?}", x.bytes));
    }
    Ok(())
}

fn cross(pairs: u64) -> Vec<String> {
    let codecs = [Codec::Postcard, Codec::Bincode1, Codec::Bincode2];
    let mut ordered = Vec::new();
    for &wc in &codecs {
        for &rc in &codecs {
            if wc != rc {
                ordered.push((wc, rc));
            }
        }
    }
    let mut fail = Vec::new();
    let mut hist: BTreeMap<String, u64> = BTreeMap::new();
    let (mut values, mut witnesses) = (0u64, 0u64);
    for (small, limit) in [(true, pairs / 2), (false, pairs - pairs / 2)] {
        let (mut done, mut seed) = (0u64, 0u64);
        while done < limit {
            seed += 1;
            let mut g = Gen { r: Rng(seed * 6151 + if small { 11 } else { 29 }), n: 0, small };
            let w = g.strukt(2);
            let mut r = w.clone();
            if g.r.below(2) == 0 {
                g.mutate(&mut r);
            }
            let space = if small { all_values(&w, 30_000) } else { None };
            if small && (space.is_none() || all_values(&r, 1_000_000).is_none()) {
                continue;
            }
            done += 1;
            let vals: Vec<V> = match &space {
                Some(v) => v.clone(),
                None => (0..1500).map(|_| random_value(&w, &mut g.r)).collect(),
            };
            for &(wc, rc) in &ordered {
                let b = Bounds { paths: 200_000, minimize: 60_000, ..Bounds::default() };
                let rep = check_codecs(wc, rc, &w, &r, b);
                *hist.entry(format!("{:?}", rep.verdict)).or_insert(0) += 1;
                let mut worst = Outcome::Fine;
                let mut shortest = [usize::MAX; 4];
                for v in &vals {
                    let bytes = encode(wc, v, &w);
                    let o = match decode(rc, &r, &bytes) {
                        Err(_) => Outcome::Loud,
                        Ok((rv, rused)) => {
                            if translate(v, &w, &r).as_ref() != Some(&rv) {
                                Outcome::Silent
                            } else if rused < bytes.len() {
                                Outcome::Ignored
                            } else {
                                Outcome::Fine
                            }
                        }
                    };
                    worst = worst.max(o);
                    shortest[o as usize] = shortest[o as usize].min(bytes.len());
                }
                values += vals.len() as u64;
                let claimed = match rep.verdict {
                    Verdict::Compatible => Some(Outcome::Fine),
                    Verdict::Ignored => Some(Outcome::Ignored),
                    Verdict::Loud => Some(Outcome::Loud),
                    Verdict::Silent => Some(Outcome::Silent),
                    Verdict::Undecided => None,
                };
                let Some(claimed) = claimed else { continue };
                if (small && claimed != worst) || (!small && worst > claimed) {
                    fail.push(format!("cross(small={small}) seed={seed} {wc:?}->{rc:?}: analyzer={claimed:?} oracle={worst:?}\n   W={w:?}\n   R={r:?}"));
                    continue;
                }
                for (slot, want) in [(&rep.silent, Outcome::Silent), (&rep.loud, Outcome::Loud), (&rep.ignored, Outcome::Ignored)] {
                    if want != claimed {
                        continue;
                    }
                    let x = slot.as_ref().expect("witness for verdict");
                    witnesses += 1;
                    if let Err(e) = audit_codecs(wc, rc, x, want, &w, &r) {
                        fail.push(format!("cross(small={small}) seed={seed} {wc:?}->{rc:?}: {e}"));
                    }
                    if small && rep.complete && x.bytes.len() != shortest[want as usize] {
                        fail.push(format!("cross(small={small}) seed={seed} {wc:?}->{rc:?}: witness len {} != min {}", x.bytes.len(), shortest[want as usize]));
                    }
                }
            }
        }
    }
    println!("tier=cross      schema_pairs={pairs} checks={} values_through_real_codecs={values}", pairs * 6);
    println!("   verdicts={hist:?}");
    println!("   witnesses_audited={witnesses}");
    fail
}

/// Targets what random schemas miss: full 16-bit value spaces and raw UTF-8 acceptance.
fn boundary() -> Vec<String> {
    let mut fail = Vec::new();
    // (a) the reader's UTF-8 handling against the real codec on every string of <= 3 raw bytes
    let mut n = 0u64;
    for len in 0..=3u32 {
        for x in 0..(1u32 << (8 * len)) {
            let mut b = vec![len as u8];
            b.extend_from_slice(&x.to_le_bytes()[..len as usize]);
            let ours = misdecode::engine::decode(Codec::Postcard, &Type::Str, &b).is_ok();
            if ours != decode(Codec::Postcard, &Type::Str, &b).is_ok() {
                fail.push(format!("utf8 {b:02x?}: analyzer accepts={ours}"));
                if fail.len() > 20 {
                    return fail;
                }
            }
            n += 1;
        }
    }
    println!("tier=boundary   utf8_byte_strings={n}");
    // (b) retype a 16-bit field and enumerate all 65,536 writer values
    let f = |n: &str, ty: Type| Field { name: n.into(), ty };
    let s = |t: Type| Type::Struct(vec![f("x", t)]);
    let u8_ = || Type::Uint(8);
    let readers = [
        s(u8_()), s(Type::Uint(16)), s(Type::Int(16)), s(Type::Uint(32)), s(Type::Int(32)), s(Type::Bool),
        s(Type::Option(Box::new(u8_()))), s(Type::Option(Box::new(Type::Uint(16)))), s(Type::Vec(Box::new(u8_()))),
        Type::Struct(vec![f("x", u8_()), f("y", u8_())]),
    ];
    let (mut checks, mut values) = (0, 0u64);
    for wt in [Type::Uint(16), Type::Int(16)] {
        let w = s(wt);
        let vals: Vec<V> = match &w {
            Type::Struct(fs) if fs[0].ty == Type::Int(16) => (-32768..32768).map(|i| V::Struct(vec![V::Num(i)])).collect(),
            _ => (0..65536).map(|i| V::Struct(vec![V::Num(i)])).collect(),
        };
        for r in &readers {
            for c in [Codec::Postcard, Codec::Bincode1, Codec::Bincode2] {
                let rep = check(c, &w, r, Bounds::default());
                let (mut worst, mut best) = (Outcome::Fine, [usize::MAX; 4]);
                for v in &vals {
                    let bytes = encode(c, v, &w);
                    let o = judge(c, &bytes, v, &w, r);
                    worst = worst.max(o);
                    best[o as usize] = best[o as usize].min(bytes.len());
                }
                checks += 1;
                values += vals.len() as u64;
                let (claimed, x) = match rep.verdict {
                    Verdict::Compatible => (Some(Outcome::Fine), None),
                    Verdict::Ignored => (Some(Outcome::Ignored), rep.ignored.as_ref()),
                    Verdict::Loud => (Some(Outcome::Loud), rep.loud.as_ref()),
                    Verdict::Silent => (Some(Outcome::Silent), rep.silent.as_ref()),
                    Verdict::Undecided => (None, None),
                };
                if claimed != Some(worst) {
                    fail.push(format!("{c:?} W={w:?} R={r:?}: analyzer={claimed:?} oracle={worst:?}"));
                } else if let Some(x) = x {
                    if let Err(e) = audit(c, x, worst, &w, r) {
                        fail.push(format!("{c:?} R={r:?}: {e}"));
                    } else if rep.complete && x.bytes.len() != best[worst as usize] {
                        fail.push(format!("{c:?} R={r:?}: witness not shortest"));
                    }
                }
            }
        }
    }
    println!("   retype_checks={checks} values_through_real_codecs={values}");
    // (c) writer shapes partition the real encoder's outputs (complete, disjoint, not too wide)
    let mut rng = Rng(42);
    let (mut covered, mut sampled) = (0u64, 0u64);
    for t in [Type::Uint(16), Type::Int(16), Type::Uint(32), Type::Int(32), Type::Uint(64), Type::Int(64), Type::Str] {
        for c in [Codec::Postcard, Codec::Bincode1, Codec::Bincode2] {
            let shapes = misdecode::engine::writer_shapes(c, &t);
            let vals: Vec<V> = match &t {
                Type::Uint(16) => (0..65536).map(V::Num).collect(),
                Type::Int(16) => (-32768..32768).map(V::Num).collect(),
                Type::Str => all_values(&t, 100_000).expect("strings <= 2 bytes"),
                _ => (0..100_000).map(|_| random_value(&t, &mut rng)).collect(),
            };
            for v in &vals {
                let b = encode(c, v, &t);
                let hits = shapes.iter().filter(|s| s.len() == b.len() && s.iter().zip(&b).all(|(set, x)| set.contains(x))).count();
                if hits != 1 {
                    fail.push(format!("{c:?} {t:?} {v:?} -> {b:02x?} matched {hits} shapes"));
                    break;
                }
                covered += 1;
            }
            for s in &shapes {
                for _ in 0..2000 {
                    let b: Vec<u8> = s.iter().map(|set| set[rng.below(set.len())]).collect();
                    if decode(c, &t, &b).map(|(v, n)| n == b.len() && encode(c, &v, &t) == b) != Ok(true) {
                        fail.push(format!("{c:?} {t:?}: shape admits non-canonical {b:02x?}"));
                        break;
                    }
                    sampled += 1;
                }
            }
        }
    }
    println!("   writer_coverage_values={covered} shape_samples_reencoded={sampled}");
    fail
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.get(1).map(String::as_str) == Some("boundary") {
        let fail = boundary();
        println!("FAILURES: {}", fail.len());
        fail.iter().take(6).for_each(|f| println!("{f}"));
        std::process::exit(!fail.is_empty() as i32);
    }
    if args.get(1).map(String::as_str) == Some("cross") {
        let pairs: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(100);
        let fail = cross(pairs);
        println!("FAILURES: {}", fail.len());
        fail.iter().take(6).for_each(|f| println!("{f}"));
        std::process::exit(!fail.is_empty() as i32);
    }
    let pairs: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(150);
    let codecs = [Codec::Postcard, Codec::Bincode1, Codec::Bincode2];
    let mut fail = Vec::new();
    let only = args.get(1).cloned();
    for (tier, small) in [("exhaustive", true), ("sampled", false)] {
        if only.as_deref().map_or(false, |o| o != tier) {
            continue;
        }
        let mut slow: Vec<u128> = Vec::new();
        let mut hist: BTreeMap<String, u64> = BTreeMap::new();
        let (mut done, mut skipped, mut values, mut witnesses, mut min_checked, mut floor_checked) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        let mut seed = 0u64;
        while done < pairs {
            seed += 1;
            let mut g = Gen { r: Rng(seed * 7919 + small as u64), n: 0, small };
            let w = g.strukt(2);
            let mut r = w.clone();
            for _ in 0..1 + g.r.below(2) {
                g.mutate(&mut r);
            }
            let space = if small { all_values(&w, 60_000) } else { None };
            if small && (space.is_none() || all_values(&r, 1_000_000).is_none()) {
                skipped += 1;
                continue;
            }
            done += 1;
            for c in codecs {
                let b = Bounds { paths: 300_000, minimize: 100_000, ..Bounds::default() };
                let t0 = std::time::Instant::now();
                let rep = check(c, &w, &r, b);
                slow.push(t0.elapsed().as_millis());
                *hist.entry(format!("{:?}", rep.verdict)).or_insert(0) += 1;
                // brute force with the real codec
                let vals: Vec<V> = match &space {
                    Some(v) => v.clone(),
                    None => (0..3000).map(|_| random_value(&w, &mut g.r)).collect(),
                };
                let mut worst = Outcome::Fine;
                let mut shortest = [usize::MAX; 4];
                for v in &vals {
                    let bytes = encode(c, v, &w);
                    let o = judge(c, &bytes, v, &w, &r);
                    worst = worst.max(o);
                    shortest[o as usize] = shortest[o as usize].min(bytes.len());
                }
                values += vals.len() as u64;
                let claimed = match rep.verdict {
                    Verdict::Compatible => Some(Outcome::Fine),
                    Verdict::Ignored => Some(Outcome::Ignored),
                    Verdict::Loud => Some(Outcome::Loud),
                    Verdict::Silent => Some(Outcome::Silent),
                    Verdict::Undecided => None,
                };
                let mut bad = |m: String| fail.push(format!("{tier} seed={seed} {c:?}: {m}\n   W={w:?}\n   R={r:?}"));
                let Some(claimed) = claimed else { continue };
                // exact tier: verdicts must be equal. sampled tier: sampling can only under-report.
                if (small && claimed != worst) || (!small && worst > claimed) {
                    bad(format!("analyzer={claimed:?} oracle={worst:?}"));
                    continue;
                }
                for (slot, want) in [(&rep.silent, Outcome::Silent), (&rep.loud, Outcome::Loud), (&rep.ignored, Outcome::Ignored)] {
                    if want != claimed {
                        continue;
                    }
                    let x = slot.as_ref().expect("witness for verdict");
                    witnesses += 1;
                    if let Err(e) = audit(c, x, want, &w, &r) {
                        bad(e);
                    }
                    if small {
                        let best = shortest[want as usize];
                        if rep.complete {
                            min_checked += 1;
                            if x.bytes.len() != best {
                                bad(format!("witness len {} but brute-force minimum {best}", x.bytes.len()));
                            }
                        } else {
                            floor_checked += 1;
                            if !(rep.floor < best && best <= x.bytes.len()) {
                                bad(format!("floor {} / witness {} vs true minimum {best}", rep.floor, x.bytes.len()));
                            }
                        }
                    }
                }
            }
        }
        println!("tier={tier:<10} schema_pairs={done} checks={} generator_skips={skipped} values_through_real_codecs={values}", done * 3);
        println!("   verdicts={hist:?}");
        slow.sort();
        eprintln!("   analyzer ms per check: median={} p99={} max={}", slow[slow.len() / 2], slow[slow.len() * 99 / 100], slow.last().unwrap());
        println!("   witnesses_audited={witnesses} minimality_checked={min_checked} floor_checked={floor_checked}");
    }
    println!("FAILURES: {}", fail.len());
    for f in fail.iter().take(6) {
        println!("{f}");
    }
    std::process::exit(!fail.is_empty() as i32);
}
