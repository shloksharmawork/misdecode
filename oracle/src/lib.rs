//! Independent oracle: real codec crates + its own definition of "intended value".
//! Shares only the `Type` AST with the analyzer.
use misdecode::engine::Codec;
use misdecode::schema::Type;
use serde::de::{DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, Serializer};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum V {
    Bool(bool),
    Num(i128),
    Str(String),
    Uuid([u8; 16]),
    Opt(Option<Box<V>>),
    Seq(Vec<V>),
    Map(BTreeMap<V, V>),
    Struct(Vec<V>),
    Enum(usize, Vec<V>),
}

fn leak(s: &str) -> &'static str {
    use std::sync::Mutex;
    static POOL: Mutex<BTreeMap<String, &'static str>> = Mutex::new(BTreeMap::new());
    POOL.lock().unwrap().entry(s.to_string()).or_insert_with(|| Box::leak(s.to_string().into_boxed_str()))
}
fn leak_list(v: Vec<&'static str>) -> &'static [&'static str] {
    use std::sync::Mutex;
    static POOL: Mutex<BTreeMap<Vec<&'static str>, &'static [&'static str]>> = Mutex::new(BTreeMap::new());
    POOL.lock().unwrap().entry(v.clone()).or_insert_with(|| Box::leak(v.into_boxed_slice()))
}

pub struct Ser<'a>(pub &'a V, pub &'a Type);
impl Serialize for Ser<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match (self.0, self.1) {
            (V::Bool(b), _) => s.serialize_bool(*b),
            (V::Num(n), Type::Uint(8)) => s.serialize_u8(*n as u8),
            (V::Num(n), Type::Uint(16)) => s.serialize_u16(*n as u16),
            (V::Num(n), Type::Uint(32)) => s.serialize_u32(*n as u32),
            (V::Num(n), Type::Uint(_)) => s.serialize_u64(*n as u64),
            (V::Num(n), Type::Int(8)) => s.serialize_i8(*n as i8),
            (V::Num(n), Type::Int(16)) => s.serialize_i16(*n as i16),
            (V::Num(n), Type::Int(32)) => s.serialize_i32(*n as i32),
            (V::Num(n), Type::Int(_)) => s.serialize_i64(*n as i64),
            (V::Str(x), _) => s.serialize_str(x),
            (V::Uuid(u), _) => uuid::Uuid::from_bytes(*u).serialize(s),
            (V::Opt(None), _) => s.serialize_none(),
            (V::Opt(Some(x)), Type::Option(t)) => s.serialize_some(&Ser(x, t)),
            (V::Seq(xs), Type::Vec(t)) => {
                let mut q = s.serialize_seq(Some(xs.len()))?;
                for x in xs {
                    q.serialize_element(&Ser(x, t))?;
                }
                q.end()
            }
            (V::Map(m), Type::Map(k, v)) => {
                let mut q = s.serialize_map(Some(m.len()))?;
                for (a, b) in m {
                    q.serialize_entry(&Ser(a, k), &Ser(b, v))?;
                }
                q.end()
            }
            (V::Struct(xs), Type::Struct(fs)) => {
                let mut q = s.serialize_struct("S", fs.len())?;
                for (x, f) in xs.iter().zip(fs) {
                    q.serialize_field(leak(&f.name), &Ser(x, &f.ty))?;
                }
                q.end()
            }
            (V::Enum(i, xs), Type::Enum(vs)) => {
                let v = &vs[*i];
                if v.fields.is_empty() {
                    s.serialize_unit_variant("E", *i as u32, leak(&v.name))
                } else {
                    let mut q = s.serialize_struct_variant("E", *i as u32, leak(&v.name), v.fields.len())?;
                    for (x, f) in xs.iter().zip(&v.fields) {
                        q.serialize_field(leak(&f.name), &Ser(x, &f.ty))?;
                    }
                    q.end()
                }
            }
            _ => unreachable!("value/type mismatch"),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Seed<'a>(pub &'a Type);
struct Vis<'a>(&'a Type);

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = V;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<V, D::Error> {
        let n = |x: i128| V::Num(x);
        match self.0 {
            Type::Bool => bool::deserialize(d).map(V::Bool),
            Type::Uint(8) => u8::deserialize(d).map(|x| n(x as i128)),
            Type::Uint(16) => u16::deserialize(d).map(|x| n(x as i128)),
            Type::Uint(32) => u32::deserialize(d).map(|x| n(x as i128)),
            Type::Uint(_) => u64::deserialize(d).map(|x| n(x as i128)),
            Type::Int(8) => i8::deserialize(d).map(|x| n(x as i128)),
            Type::Int(16) => i16::deserialize(d).map(|x| n(x as i128)),
            Type::Int(32) => i32::deserialize(d).map(|x| n(x as i128)),
            Type::Int(_) => i64::deserialize(d).map(|x| n(x as i128)),
            Type::Str => String::deserialize(d).map(V::Str),
            Type::Uuid => uuid::Uuid::deserialize(d).map(|u| V::Uuid(u.into_bytes())),
            Type::Option(_) => d.deserialize_option(Vis(self.0)),
            Type::Vec(_) => d.deserialize_seq(Vis(self.0)),
            Type::Map(..) => d.deserialize_map(Vis(self.0)),
            Type::Struct(fs) => d.deserialize_struct("S", leak_list(fs.iter().map(|f| leak(&f.name)).collect()), Vis(self.0)),
            Type::Enum(vs) => d.deserialize_enum("E", leak_list(vs.iter().map(|v| leak(&v.name)).collect()), Vis(self.0)),
        }
    }
}

struct Idx;
impl<'de> DeserializeSeed<'de> for Idx {
    type Value = u64;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<u64, D::Error> {
        d.deserialize_identifier(self)
    }
}
impl<'de> Visitor<'de> for Idx {
    type Value = u64;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("variant index")
    }
    fn visit_u32<E>(self, v: u32) -> Result<u64, E> {
        Ok(v as u64)
    }
    fn visit_u64<E>(self, v: u64) -> Result<u64, E> {
        Ok(v)
    }
}

fn fields<'de, A: SeqAccess<'de>>(fs: &[misdecode::schema::Field], mut a: A) -> Result<Vec<V>, A::Error> {
    fs.iter()
        .map(|f| a.next_element_seed(Seed(&f.ty))?.ok_or_else(|| serde::de::Error::custom("missing field")))
        .collect()
}

impl<'de> Visitor<'de> for Vis<'_> {
    type Value = V;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a value")
    }
    fn visit_none<E>(self) -> Result<V, E> {
        Ok(V::Opt(None))
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<V, D::Error> {
        let Type::Option(t) = self.0 else { unreachable!() };
        Ok(V::Opt(Some(Box::new(Seed(t).deserialize(d)?))))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<V, A::Error> {
        match self.0 {
            Type::Vec(t) => {
                let mut out = Vec::new();
                while let Some(x) = a.next_element_seed(Seed(t))? {
                    out.push(x);
                }
                Ok(V::Seq(out))
            }
            Type::Struct(fs) => Ok(V::Struct(fields(fs, a)?)),
            _ => unreachable!(),
        }
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<V, A::Error> {
        let Type::Map(k, v) = self.0 else { unreachable!() };
        let mut out = BTreeMap::new();
        while let Some(x) = a.next_key_seed(Seed(k))? {
            out.insert(x, a.next_value_seed(Seed(v))?);
        }
        Ok(V::Map(out))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, a: A) -> Result<V, A::Error> {
        let Type::Enum(vs) = self.0 else { unreachable!() };
        let (i, va) = a.variant_seed(Idx)?;
        let v = vs.get(i as usize).ok_or_else(|| serde::de::Error::custom("bad variant"))?;
        if v.fields.is_empty() {
            va.unit_variant()?;
            return Ok(V::Enum(i as usize, vec![]));
        }
        struct F<'a>(&'a [misdecode::schema::Field]);
        impl<'de> Visitor<'de> for F<'_> {
            type Value = Vec<V>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("variant fields")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, a: A) -> Result<Vec<V>, A::Error> {
                fields(self.0, a)
            }
        }
        let names = leak_list(v.fields.iter().map(|f| leak(&f.name)).collect());
        Ok(V::Enum(i as usize, va.struct_variant(names, F(&v.fields))?))
    }
}

pub fn encode(c: Codec, v: &V, t: &Type) -> Vec<u8> {
    let s = Ser(v, t);
    match c {
        Codec::Postcard => postcard::to_stdvec(&s).expect("postcard encode"),
        Codec::Bincode1 => bincode1::serialize(&s).expect("bincode1 encode"),
        Codec::Bincode2 => bincode2::serde::encode_to_vec(&s, bincode2::config::standard()).expect("bincode2 encode"),
    }
}

/// (value, bytes consumed) using the crate's default entry point behaviour.
pub fn decode(c: Codec, t: &Type, b: &[u8]) -> Result<(V, usize), String> {
    match c {
        Codec::Postcard => {
            let mut d = postcard::Deserializer::from_bytes(b);
            let v = Seed(t).deserialize(&mut d).map_err(|e| e.to_string())?;
            let rest = d.finalize().map_err(|e| e.to_string())?;
            Ok((v, b.len() - rest.len()))
        }
        Codec::Bincode1 => {
            use bincode1::Options;
            let mut rest = b;
            let opts = bincode1::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes().with_limit(1 << 20);
            let v = opts.deserialize_from_seed(Seed(t), &mut rest).map_err(|e| e.to_string())?;
            Ok((v, b.len() - rest.len()))
        }
        Codec::Bincode2 => {
            let cfg = bincode2::config::standard().with_limit::<{ 1 << 20 }>();
            bincode2::serde::seed_decode_from_slice(Seed(t), b, cfg).map_err(|e| e.to_string())
        }
    }
}

fn default(t: &Type) -> Option<V> {
    Some(match t {
        Type::Bool => V::Bool(false),
        Type::Uint(_) | Type::Int(_) => V::Num(0),
        Type::Str => V::Str(String::new()),
        Type::Uuid => V::Uuid([0; 16]),
        Type::Option(_) => V::Opt(None),
        Type::Vec(_) => V::Seq(vec![]),
        Type::Map(..) => V::Map(BTreeMap::new()),
        Type::Struct(fs) => V::Struct(fs.iter().map(|f| default(&f.ty)).collect::<Option<_>>()?),
        Type::Enum(_) => return None,
    })
}

/// What a correct reader of type `r` should see for writer value `v`; None = no faithful reading.
pub fn translate(v: &V, w: &Type, r: &Type) -> Option<V> {
    if let Type::Option(ri) = r {
        return Some(match (v, w) {
            (V::Opt(None), Type::Option(_)) => V::Opt(None),
            (V::Opt(Some(x)), Type::Option(wi)) => V::Opt(Some(Box::new(translate(x, wi, ri)?))),
            _ => V::Opt(Some(Box::new(translate(v, w, ri)?))),
        });
    }
    if let (V::Opt(o), Type::Option(wi)) = (v, w) {
        return translate(o.as_deref()?, wi, r);
    }
    let fields = |xs: &[V], wf: &[misdecode::schema::Field], rf: &[misdecode::schema::Field]| -> Option<Vec<V>> {
        rf.iter()
            .map(|f| match wf.iter().position(|g| g.name == f.name) {
                Some(i) => translate(&xs[i], &wf[i].ty, &f.ty),
                None => default(&f.ty),
            })
            .collect()
    };
    Some(match (v, w, r) {
        (V::Bool(b), _, Type::Bool) => V::Bool(*b),
        (V::Num(n), _, Type::Uint(bits)) if *n >= 0 && *n < 1i128 << bits => V::Num(*n),
        (V::Num(n), _, Type::Int(bits)) if *n >= -(1i128 << (bits - 1)) && *n < 1i128 << (bits - 1) => V::Num(*n),
        (V::Str(s), _, Type::Str) => V::Str(s.clone()),
        (V::Uuid(u), _, Type::Uuid) => V::Uuid(*u),
        (V::Seq(xs), Type::Vec(a), Type::Vec(b)) => V::Seq(xs.iter().map(|x| translate(x, a, b)).collect::<Option<_>>()?),
        (V::Map(m), Type::Map(wk, wv), Type::Map(rk, rv)) => {
            V::Map(m.iter().map(|(k, x)| Some((translate(k, wk, rk)?, translate(x, wv, rv)?))).collect::<Option<_>>()?)
        }
        (V::Struct(xs), Type::Struct(wf), Type::Struct(rf)) => V::Struct(fields(xs, wf, rf)?),
        (V::Enum(i, xs), Type::Enum(wv), Type::Enum(rv)) => {
            let j = rv.iter().position(|g| g.name == wv[*i].name)?;
            V::Enum(j, fields(xs, &wv[*i].fields, &rv[j].fields)?)
        }
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Outcome {
    Fine,
    Ignored,
    Loud,
    Silent,
}

pub fn judge(c: Codec, bytes: &[u8], v: &V, w: &Type, r: &Type) -> Outcome {
    match decode(c, r, bytes) {
        Err(_) => Outcome::Loud,
        Ok((got, used)) => {
            if translate(v, w, r).as_ref() != Some(&got) {
                Outcome::Silent
            } else if used < bytes.len() {
                Outcome::Ignored
            } else {
                Outcome::Fine
            }
        }
    }
}

// ------------------------------------------------------------ value spaces
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

pub fn random_value(t: &Type, r: &mut Rng) -> V {
    let edge = |r: &mut Rng| -> u64 {
        const E: [u64; 18] = [0, 1, 2, 63, 64, 127, 128, 250, 251, 255, 256, 16383, 16384, 65535, 65536, u32::MAX as u64, 1 << 32, u64::MAX];
        match r.below(4) {
            0 => r.next(),
            1 => r.next() % 300,
            _ => E[r.below(E.len())],
        }
    };
    match t {
        Type::Bool => V::Bool(r.below(2) == 1),
        Type::Uint(b) => V::Num((edge(r) & (u64::MAX >> (64 - *b as u32))) as i128),
        Type::Int(b) => {
            let raw = edge(r) & (u64::MAX >> (64 - *b as u32));
            let shift = 64 - *b as u32;
            let x = ((raw << shift) as i64) >> shift;
            V::Num(if r.below(2) == 0 { x as i128 } else { (!x) as i128 })
        }
        Type::Str => {
            const S: [&str; 10] = ["", "\0", "\u{1}", "a", "~", "ab", "\u{1}\u{2}", "é", "\u{7f}\u{0}", "\u{80}"];
            V::Str(S[r.below(S.len())].to_string())
        }
        Type::Uuid => {
            let mut u = [0u8; 16];
            match r.below(3) {
                0 => {}
                1 => u.iter_mut().for_each(|b| *b = r.below(3) as u8),
                _ => u.iter_mut().for_each(|b| *b = r.next() as u8),
            }
            V::Uuid(u)
        }
        Type::Option(t) => V::Opt((r.below(2) == 1).then(|| Box::new(random_value(t, r)))),
        Type::Vec(t) => V::Seq((0..r.below(3)).map(|_| random_value(t, r)).collect()),
        Type::Map(k, v) => V::Map((0..r.below(2)).map(|_| (random_value(k, r), random_value(v, r))).collect()),
        Type::Struct(fs) => V::Struct(fs.iter().map(|f| random_value(&f.ty, r)).collect()),
        Type::Enum(vs) => {
            let i = r.below(vs.len());
            V::Enum(i, vs[i].fields.iter().map(|f| random_value(&f.ty, r)).collect())
        }
    }
}

/// Every value of `t` within the analyzer's bounds, or None if there are more than `cap`.
pub fn all_values(t: &Type, cap: usize) -> Option<Vec<V>> {
    fn product(ts: &[&Type], cap: usize) -> Option<Vec<Vec<V>>> {
        let mut out = vec![vec![]];
        for t in ts {
            let vals = all_values(t, cap)?;
            if out.len().checked_mul(vals.len())? > cap {
                return None;
            }
            out = out.iter().flat_map(|p: &Vec<V>| vals.iter().map(move |v| [p.clone(), vec![v.clone()]].concat())).collect();
        }
        Some(out)
    }
    let out: Vec<V> = match t {
        Type::Bool => vec![V::Bool(false), V::Bool(true)],
        Type::Uint(8) => (0..256).map(V::Num).collect(),
        Type::Int(8) => (-128..128).map(V::Num).collect(),
        Type::Str => {
            let ascii: Vec<String> = (0u8..128).map(|b| (b as char).to_string()).collect();
            let mut s = vec![String::new()];
            s.extend(ascii.clone());
            s.extend((0x80u32..0x800).map(|c| char::from_u32(c).unwrap().to_string()));
            for a in &ascii {
                for b in &ascii {
                    s.push(format!("{a}{b}"));
                }
            }
            s.into_iter().map(V::Str).collect()
        }
        Type::Option(t) => {
            let mut o = vec![V::Opt(None)];
            o.extend(all_values(t, cap)?.into_iter().map(|v| V::Opt(Some(Box::new(v)))));
            o
        }
        Type::Vec(t) => {
            let mut o = vec![V::Seq(vec![])];
            for n in 1..=2usize {
                o.extend(product(&vec![&**t; n], cap)?.into_iter().map(V::Seq));
            }
            o
        }
        Type::Struct(fs) => product(&fs.iter().map(|f| &f.ty).collect::<Vec<_>>(), cap)?.into_iter().map(V::Struct).collect(),
        Type::Enum(vs) => {
            let mut o = vec![];
            for (i, v) in vs.iter().enumerate() {
                o.extend(product(&v.fields.iter().map(|f| &f.ty).collect::<Vec<_>>(), cap)?.into_iter().map(|x| V::Enum(i, x)));
            }
            o
        }
        _ => return None,
    };
    (out.len() <= cap).then_some(out)
}
