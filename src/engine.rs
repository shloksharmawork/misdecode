//! Lockstep symbolic decoding.
//!
//! A lazy writer (explicit stack) emits *sets* of possible bytes; a recursive reader
//! consumes them and splits those sets at each decision. Invariant I1: on every path
//! the path condition is a Cartesian product of per-byte sets. Invariant I2: after
//! splitting sign bytes, every decoded integer is affine in the bytes (or zig-zag of
//! an affine form). Together they make "can these two values differ?" exact.
//! Invariant I3 (aligned skip): dec_T(enc_T(v) ++ s) = (v, s), so when reader and
//! writer stand at the same path with an identical type the subtree is skipped.
use crate::schema::{Field, Type};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Codec {
    Postcard,
    Bincode1,
    Bincode2,
}

impl Codec {
    fn len(self, n: u64) -> Vec<u8> {
        match self {
            Codec::Bincode1 => n.to_le_bytes().to_vec(),
            _ => {
                assert!(n < 128);
                vec![n as u8]
            }
        }
    }
    fn tag(self, i: usize) -> Vec<u8> {
        match self {
            Codec::Bincode1 => (i as u32).to_le_bytes().to_vec(),
            _ => {
                assert!(i < 128);
                vec![i as u8]
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Bounds {
    pub vec: usize,
    pub str_bytes: usize,
    pub map: usize,
    /// maximum decode paths per deepening pass before giving up (UNDECIDED)
    pub paths: u64,
    pub strict_trailing: bool,
    /// extra paths spent shortening a witness once one is found
    pub minimize: u64,
}
impl Default for Bounds {
    fn default() -> Self {
        Bounds { vec: 2, str_bytes: 2, map: 1, paths: 3_000_000, strict_trailing: false, minimize: 200_000 }
    }
}

// ---------------------------------------------------------------- byte sets
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Set([u64; 4]);
impl Set {
    const FULL: Set = Set([u64::MAX; 4]);
    fn range(lo: u8, hi: u8) -> Set {
        let mut s = [0u64; 4];
        for b in lo..=hi {
            s[b as usize >> 6] |= 1 << (b & 63);
        }
        Set(s)
    }
    fn one(b: u8) -> Set {
        Set::range(b, b)
    }
    fn has(&self, b: u8) -> bool {
        self.0[b as usize >> 6] >> (b & 63) & 1 == 1
    }
    fn or(&self, o: &Set) -> Set {
        Set(std::array::from_fn(|i| self.0[i] | o.0[i]))
    }
    fn and(&self, o: &Set) -> Set {
        Set(std::array::from_fn(|i| self.0[i] & o.0[i]))
    }
    fn minus(&self, o: &Set) -> Set {
        Set(std::array::from_fn(|i| self.0[i] & !o.0[i]))
    }
    fn empty(&self) -> bool {
        self.0 == [0; 4]
    }
    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
    fn min(&self) -> u8 {
        (0..=255u8).find(|&b| self.has(b)).expect("non-empty")
    }
    fn max(&self) -> u8 {
        (0..=255u8).rev().find(|&b| self.has(b)).expect("non-empty")
    }
    fn second(&self) -> Option<u8> {
        (0..=255u8).filter(|&b| self.has(b)).nth(1)
    }
}

// ---------------------------------------------------------------- values
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sem {
    Unsigned,
    Signed(u32),
    ZigZag,
}
#[derive(Clone, Debug)]
pub struct Num {
    pos: Vec<usize>,
    leb: bool,
    sem: Sem,
}
#[derive(Clone, Debug)]
pub enum Val {
    Bool(bool),
    Num(Num),
    Str(Vec<usize>),
    Uuid(Vec<usize>),
    None,
    Some(Box<Val>),
    Seq(Vec<Val>),
    Map(Vec<(Val, Val)>),
    Struct(Vec<Val>),
    Enum(usize, Vec<Val>),
    /// identical on both sides by invariant I3
    Skipped,
}

#[derive(Clone, PartialEq, Debug)]
enum Seg<'a> {
    Field(&'a str),
    Variant(&'a str),
    Index(usize),
    Inner,
    Key(usize),
    Value(usize),
}

#[derive(Debug)]
enum Stop {
    Reject(&'static str),
    Cut,
}

struct Item<'a> {
    id: usize,
    ty: &'a Type,
    path: Vec<Seg<'a>>,
}
#[derive(Clone)]
enum Node {
    Pending,
    Leaf(Val),
    Some(usize),
    Seq(Vec<usize>),
    Map(Vec<(usize, usize)>),
    Struct(Vec<usize>),
    Enum(usize, Vec<usize>),
}

#[derive(Default)]
struct Chooser {
    trail: Vec<(usize, usize)>,
    depth: usize,
}
impl Chooser {
    fn choose(&mut self, n: usize) -> usize {
        assert!(n > 0);
        if n == 1 {
            return 0;
        }
        if self.depth == self.trail.len() {
            self.trail.push((0, n));
        }
        assert_eq!(self.trail[self.depth].1, n, "non-deterministic replay");
        self.depth += 1;
        self.trail[self.depth - 1].0
    }
    fn advance(&mut self) -> bool {
        while let Some((c, n)) = self.trail.pop() {
            if c + 1 < n {
                self.trail.push((c + 1, n));
                return true;
            }
        }
        false
    }
}

struct Run<'a, 'c> {
    wcodec: Codec,
    rcodec: Codec,
    b: Bounds,
    cap: usize,
    ch: &'c mut Chooser,
    buf: Vec<Set>,
    pos: usize,
    stack: Vec<Item<'a>>,
    arena: Vec<Node>,
    /// sum of min_len over `stack`
    owed: usize,
}

pub fn min_encoding(c: Codec, t: &Type) -> Vec<u8> {
    match t {
        Type::Bool | Type::Option(_) => vec![0],
        Type::Uint(w) | Type::Int(w) => vec![0; if c == Codec::Bincode1 { *w as usize / 8 } else { 1 }],
        Type::Str | Type::Vec(_) | Type::Map(..) => c.len(0),
        Type::Uuid => {
            let mut v = c.len(16);
            v.extend([0; 16]);
            v
        }
        Type::Struct(f) => f.iter().flat_map(|f| min_encoding(c, &f.ty)).collect(),
        Type::Enum(vs) => {
            let (i, body) = vs
                .iter()
                .enumerate()
                .map(|(i, v)| (i, v.fields.iter().flat_map(|f| min_encoding(c, &f.ty)).collect::<Vec<_>>()))
                .min_by_key(|(_, b)| b.len())
                .expect("non-empty enum");
            let mut out = c.tag(i);
            out.extend(body);
            out
        }
    }
}

fn min_len(c: Codec, t: &Type) -> usize {
    let prefix = if c == Codec::Bincode1 { 8 } else { 1 };
    match t {
        Type::Bool | Type::Option(_) => 1,
        Type::Uint(w) | Type::Int(w) => if c == Codec::Bincode1 { *w as usize / 8 } else { 1 },
        Type::Str | Type::Vec(_) | Type::Map(..) => prefix,
        Type::Uuid => prefix + 16,
        Type::Struct(f) => f.iter().map(|f| min_len(c, &f.ty)).sum(),
        Type::Enum(vs) => {
            let tag = if c == Codec::Bincode1 { 4 } else { 1 };
            tag + vs.iter().map(|v| v.fields.iter().map(|f| min_len(c, &f.ty)).sum::<usize>()).min().unwrap_or(0)
        }
    }
}

fn child<'a>(p: &[Seg<'a>], s: Seg<'a>) -> Vec<Seg<'a>> {
    let mut v = p.to_vec();
    v.push(s);
    v
}

impl<'a, 'c> Run<'a, 'c> {
    fn push(&mut self, sets: &[Set]) -> Vec<usize> {
        let s = self.buf.len();
        self.buf.extend_from_slice(sets);
        (s..self.buf.len()).collect()
    }
    fn push_const(&mut self, bytes: &[u8]) -> Vec<usize> {
        let v: Vec<Set> = bytes.iter().map(|&b| Set::one(b)).collect();
        self.push(&v)
    }
    fn alloc(&mut self) -> usize {
        self.arena.push(Node::Pending);
        self.arena.len() - 1
    }

    // ------------------------------------------------------------ writer
    /// Canonical encodings of an unsigned `bits`-wide integer as products of byte sets.
    fn write_uint(&mut self, bits: u8, sem: Sem) -> Val {
        let w = bits as usize / 8;
        if bits == 8 {
            let pos = self.push(&[Set::FULL]);
            return Val::Num(Num { pos, leb: false, sem });
        }
        match self.wcodec {
            Codec::Bincode1 => {
                let pos = self.push(&vec![Set::FULL; w]);
                Val::Num(Num { pos, leb: false, sem })
            }
            Codec::Postcard => {
                let max = (bits as usize + 6) / 7;
                let k = 1 + self.ch.choose(max);
                let last_max: u8 = if k == max { (1u8 << (bits as usize - 7 * (max - 1))) - 1 } else { 0x7f };
                let mut sets = vec![Set::range(0x80, 0xff); k - 1];
                sets.push(Set::range(if k == 1 { 0 } else { 1 }, last_max));
                let pos = self.push(&sets);
                Val::Num(Num { pos, leb: true, sem })
            }
            Codec::Bincode2 => {
                // shape = (payload width, index of highest payload byte known non-zero)
                let mut shapes: Vec<(usize, usize)> = vec![(0, 0), (2, 0), (2, 1)];
                if bits >= 32 {
                    shapes.extend([(4, 2), (4, 3)]);
                }
                if bits >= 64 {
                    shapes.extend([(8, 4), (8, 5), (8, 6), (8, 7)]);
                }
                let (pw, hi) = shapes[self.ch.choose(shapes.len())];
                if pw == 0 {
                    let pos = self.push(&[Set::range(0, 250)]);
                    return Val::Num(Num { pos, leb: false, sem });
                }
                self.push_const(&[match pw {
                    2 => 251,
                    4 => 252,
                    _ => 253,
                }]);
                let mut sets = vec![Set::FULL; pw];
                if pw == 2 && hi == 0 {
                    sets[0] = Set::range(251, 255);
                    sets[1] = Set::one(0);
                } else {
                    sets[hi] = Set::range(1, 255);
                    for s in sets.iter_mut().skip(hi + 1) {
                        *s = Set::one(0);
                    }
                }
                let pos = self.push(&sets);
                Val::Num(Num { pos, leb: false, sem })
            }
        }
    }

    fn write_str(&mut self) -> Val {
        let n = self.ch.choose(self.b.str_bytes + 1);
        let l = self.wcodec.len(n as u64);
        self.push_const(&l);
        // all valid UTF-8 strings of exactly n bytes, n <= 2
        let ascii = Set::range(0, 0x7f);
        let sets = match n {
            0 => vec![],
            1 => vec![ascii],
            2 => {
                if self.ch.choose(2) == 0 {
                    vec![ascii, ascii]
                } else {
                    vec![Set::range(0xc2, 0xdf), Set::range(0x80, 0xbf)]
                }
            }
            _ => vec![ascii; n], // documented under-approximation beyond 2 bytes
        };
        Val::Str(self.push(&sets))
    }

    fn step(&mut self) -> Result<bool, Stop> {
        let Some(it) = self.stack.pop() else { return Ok(false) };
        let ty: &'a Type = it.ty;
        self.owed -= min_len(self.wcodec, ty);
        let mut kids: Vec<Item<'a>> = Vec::new();
        let node = match ty {
            Type::Bool => {
                let v = self.ch.choose(2) == 1;
                self.push_const(&[v as u8]);
                Node::Leaf(Val::Bool(v))
            }
            Type::Uint(w) => Node::Leaf(self.write_uint(*w, Sem::Unsigned)),
            Type::Int(8) => Node::Leaf(self.write_uint(8, Sem::Signed(8))),
            Type::Int(w) => {
                let sem = if self.wcodec == Codec::Bincode1 { Sem::Signed(*w as u32) } else { Sem::ZigZag };
                Node::Leaf(self.write_uint(*w, sem))
            }
            Type::Str => Node::Leaf(self.write_str()),
            Type::Uuid => {
                let l = self.wcodec.len(16);
                self.push_const(&l);
                Node::Leaf(Val::Uuid(self.push(&[Set::FULL; 16])))
            }
            Type::Option(inner) => {
                let some = self.ch.choose(2) == 1;
                self.push_const(&[some as u8]);
                if some {
                    let id = self.alloc();
                    kids.push(Item { id, ty: inner, path: child(&it.path, Seg::Inner) });
                    Node::Some(id)
                } else {
                    Node::Leaf(Val::None)
                }
            }
            Type::Vec(inner) => {
                let n = self.ch.choose(self.b.vec + 1);
                let l = self.wcodec.len(n as u64);
                self.push_const(&l);
                let ids: Vec<usize> = (0..n)
                    .map(|i| {
                        let id = self.alloc();
                        kids.push(Item { id, ty: inner, path: child(&it.path, Seg::Index(i)) });
                        id
                    })
                    .collect();
                Node::Seq(ids)
            }
            Type::Map(k, v) => {
                let n = self.ch.choose(self.b.map + 1);
                let l = self.wcodec.len(n as u64);
                self.push_const(&l);
                let mut ids = Vec::new();
                for i in 0..n {
                    let (a, b) = (self.alloc(), self.alloc());
                    kids.push(Item { id: a, ty: k, path: child(&it.path, Seg::Key(i)) });
                    kids.push(Item { id: b, ty: v, path: child(&it.path, Seg::Value(i)) });
                    ids.push((a, b));
                }
                Node::Map(ids)
            }
            Type::Struct(fs) => Node::Struct(
                fs.iter()
                    .map(|f| {
                        let id = self.alloc();
                        kids.push(Item { id, ty: &f.ty, path: child(&it.path, Seg::Field(&f.name)) });
                        id
                    })
                    .collect(),
            ),
            Type::Enum(vs) => {
                let i = self.ch.choose(vs.len());
                let tag = self.wcodec.tag(i);
                self.push_const(&tag);
                let base = child(&it.path, Seg::Variant(&vs[i].name));
                Node::Enum(
                    i,
                    vs[i]
                        .fields
                        .iter()
                        .map(|f| {
                            let id = self.alloc();
                            kids.push(Item { id, ty: &f.ty, path: child(&base, Seg::Field(&f.name)) });
                            id
                        })
                        .collect(),
                )
            }
        };
        self.arena[it.id] = node;
        kids.reverse();
        self.owed += kids.iter().map(|k| min_len(self.wcodec, k.ty)).sum::<usize>();
        self.stack.extend(kids);
        if self.lower_bound() > self.cap {
            return Err(Stop::Cut);
        }
        Ok(true)
    }
    fn lower_bound(&self) -> usize {
        self.buf.len() + self.owed
    }

    // ------------------------------------------------------------ reader
    fn byte(&mut self) -> Result<usize, Stop> {
        while self.buf.len() <= self.pos {
            if !self.step()? {
                return Err(Stop::Reject("unexpected end of input"));
            }
        }
        self.pos += 1;
        Ok(self.pos - 1)
    }
    /// Branch on which cell of the partition byte `p` falls into; the remainder rejects.
    fn split(&mut self, p: usize, cells: &[Set], why: &'static str) -> Result<usize, Stop> {
        let mut live: Vec<(usize, Set)> = Vec::new();
        let mut rest = self.buf[p];
        for (i, c) in cells.iter().enumerate() {
            let s = self.buf[p].and(c);
            if !s.empty() {
                live.push((i, s));
            }
            rest = rest.minus(c);
        }
        if !rest.empty() {
            live.push((usize::MAX, rest));
        }
        let (i, s) = live[self.ch.choose(live.len())];
        self.buf[p] = s;
        if i == usize::MAX {
            Err(Stop::Reject(why))
        } else {
            Ok(i)
        }
    }
    fn read_fixed(&mut self, w: usize, sem: Sem) -> Result<Num, Stop> {
        let pos = (0..w).map(|_| self.byte()).collect::<Result<_, _>>()?;
        Ok(Num { pos, leb: false, sem })
    }
    fn read_uint(&mut self, bits: u8) -> Result<Num, Stop> {
        if bits == 8 || self.rcodec == Codec::Bincode1 {
            return self.read_fixed(bits as usize / 8, Sem::Unsigned);
        }
        if self.rcodec == Codec::Bincode2 {
            let p = self.byte()?;
            let mut cells = vec![Set::range(0, 250), Set::one(251)];
            if bits >= 32 {
                cells.push(Set::one(252));
            }
            if bits >= 64 {
                cells.push(Set::one(253));
            }
            return match self.split(p, &cells, "bad integer marker")? {
                0 => Ok(Num { pos: vec![p], leb: false, sem: Sem::Unsigned }),
                i => self.read_fixed(1 << i, Sem::Unsigned),
            };
        }
        let max = (bits as usize + 6) / 7;
        let mut pos = Vec::new();
        for i in 0..max {
            let p = self.byte()?;
            pos.push(p);
            let last = i + 1 == max;
            let term = if last { Set::range(0, (1u8 << (bits as usize - 7 * (max - 1))) - 1) } else { Set::range(0, 0x7f) };
            let cells = if last { vec![term] } else { vec![term, Set::range(0x80, 0xff)] };
            if self.split(p, &cells, "varint overflow")? == 0 {
                break;
            }
        }
        Ok(Num { pos, leb: true, sem: Sem::Unsigned })
    }

    /// Enumerate the concrete values an integer can take in 0..=max (tags, lengths).
    fn concretize(&mut self, n: &Num, max: u64) -> Result<u64, Stop> {
        let k = n.pos.len();
        let mut fits: Vec<u64> = Vec::new();
        assert!(max <= 1 << 16, "length bound exceeded");
        let width = if n.leb { 7 * k } else { 8 * k };
        let byte_of = |buf: &[Set], v: u64, i: usize| -> u8 {
            if n.leb {
                let cont = if buf[n.pos[i]].min() >= 0x80 { 0x80 } else { 0 };
                ((v >> (7 * i)) & 0x7f) as u8 | cont
            } else if i < 8 {
                (v >> (8 * i)) as u8
            } else {
                0
            }
        };
        for v in 0..=max {
            if (width >= 64 || v >> width == 0) && (0..k).all(|i| self.buf[n.pos[i]].has(byte_of(&self.buf, v, i))) {
                fits.push(v);
            }
        }
        let biggest: u128 = n
            .pos
            .iter()
            .enumerate()
            .map(|(i, &p)| {
                let b = self.buf[p].max() as u128;
                if n.leb {
                    (b & 0x7f) << (7 * i)
                } else {
                    b << (8 * i)
                }
            })
            .sum();
        let over = biggest > max as u128;
        let c = self.ch.choose(fits.len() + over as usize);
        if c == fits.len() {
            for &p in &n.pos {
                self.buf[p] = Set::one(self.buf[p].max());
            }
            return Err(Stop::Reject("tag or length out of range"));
        }
        let v = fits[c];
        let bytes: Vec<u8> = (0..k).map(|i| byte_of(&self.buf, v, i)).collect();
        for (&p, b) in n.pos.iter().zip(bytes) {
            self.buf[p] = Set::one(b);
        }
        Ok(v)
    }

    fn read_len(&mut self) -> Result<usize, Stop> {
        let n = self.read_uint(64)?;
        let forced = n.pos.iter().all(|&p| self.buf[p].count() == 1);
        if forced {
            let v = eval(&n, |p| self.buf[p].min());
            return usize::try_from(v).map_err(|_| Stop::Reject("length overflow"));
        }
        // the length is free: finish the writer so "remaining bytes" is known
        while self.step()? {}
        let rem = (self.buf.len() - self.pos) as u64;
        Ok(self.concretize(&n, rem)? as usize)
    }

    fn read_str(&mut self) -> Result<Val, Stop> {
        let n = self.read_len()?;
        let mut pos = Vec::new();
        let cont = Set::range(0x80, 0xbf);
        // (continuation bytes still owed, allowed set for the next one)
        let (mut owed, mut next) = (0usize, cont);
        for i in 0..n {
            let p = self.byte()?;
            pos.push(p);
            if owed > 0 {
                self.split(p, &[next], "invalid UTF-8")?;
                owed -= 1;
                next = cont;
                continue;
            }
            // one cell per successor state; E1-EC and EE-EF share a state, so merge them
            let lead: [(Set, usize, Set); 8] = [
                (Set::range(0x00, 0x7f), 0, cont),
                (Set::range(0xc2, 0xdf), 1, cont),
                (Set::one(0xe0), 2, Set::range(0xa0, 0xbf)),
                (Set::range(0xe1, 0xec).or(&Set::range(0xee, 0xef)), 2, cont),
                (Set::one(0xed), 2, Set::range(0x80, 0x9f)),
                (Set::one(0xf0), 3, Set::range(0x90, 0xbf)),
                (Set::range(0xf1, 0xf3), 3, cont),
                (Set::one(0xf4), 3, Set::range(0x80, 0x8f)),
            ];
            // a lead byte whose sequence cannot fit in the string can only reject
            let cells: Vec<Set> = lead.iter().filter(|l| l.1 <= n - 1 - i).map(|l| l.0).collect();
            let fit: Vec<usize> = (0..8).filter(|&j| lead[j].1 <= n - 1 - i).collect();
            let j = fit[self.split(p, &cells, "invalid UTF-8")?];
            (owed, next) = (lead[j].1, lead[j].2);
        }
        if owed > 0 {
            return Err(Stop::Reject("invalid UTF-8"));
        }
        Ok(Val::Str(pos))
    }

    fn read(&mut self, ty: &'a Type, path: &[Seg<'a>]) -> Result<Val, Stop> {
        // aligned skip (I3): sound only when writer and reader share the same codec.
        if self.wcodec == self.rcodec {
            while self.pos == self.buf.len() {
                match self.stack.last() {
                    Some(i) if matches!(i.ty, Type::Struct(_)) && i.path.len() < path.len() && path.starts_with(&i.path) => {
                        self.step()?;
                    }
                    _ => break,
                }
            }
            if self.pos == self.buf.len() && self.stack.last().map_or(false, |i| i.path == path && i.ty == ty) {
                let it = self.stack.pop().expect("checked");
                self.owed -= min_len(self.wcodec, ty);
                let enc = min_encoding(self.wcodec, ty);
                self.push_const(&enc);
                self.pos = self.buf.len();
                self.arena[it.id] = Node::Leaf(Val::Skipped);
                if self.lower_bound() > self.cap {
                    return Err(Stop::Cut);
                }
                return Ok(Val::Skipped);
            }
        }
        Ok(match ty {
            Type::Bool => {
                let p = self.byte()?;
                Val::Bool(self.split(p, &[Set::one(0), Set::one(1)], "invalid bool")? == 1)
            }
            Type::Uint(w) => Val::Num(self.read_uint(*w)?),
            Type::Int(8) => Val::Num(self.read_fixed(1, Sem::Signed(8))?),
            Type::Int(w) => {
                if self.rcodec == Codec::Bincode1 {
                    Val::Num(self.read_fixed(*w as usize / 8, Sem::Signed(*w as u32))?)
                } else {
                    let mut n = self.read_uint(*w)?;
                    n.sem = Sem::ZigZag;
                    Val::Num(n)
                }
            }
            Type::Str => self.read_str()?,
            Type::Uuid => {
                if self.read_len()? != 16 {
                    return Err(Stop::Reject("uuid length is not 16"));
                }
                Val::Uuid((0..16).map(|_| self.byte()).collect::<Result<_, _>>()?)
            }
            Type::Option(inner) => {
                let p = self.byte()?;
                if self.split(p, &[Set::one(0), Set::one(1)], "invalid Option tag")? == 0 {
                    Val::None
                } else {
                    Val::Some(Box::new(self.read(inner, &child(path, Seg::Inner))?))
                }
            }
            Type::Vec(inner) => {
                let n = self.read_len()?;
                let mut out = Vec::new();
                for i in 0..n {
                    out.push(self.read(inner, &child(path, Seg::Index(i)))?);
                }
                Val::Seq(out)
            }
            Type::Map(k, v) => {
                let n = self.read_len()?;
                let mut out = Vec::new();
                for i in 0..n {
                    let a = self.read(k, &child(path, Seg::Key(i)))?;
                    out.push((a, self.read(v, &child(path, Seg::Value(i)))?));
                }
                Val::Map(out)
            }
            Type::Struct(fs) => Val::Struct(self.read_fields(fs, path)?),
            Type::Enum(vs) => {
                let n = if self.rcodec == Codec::Bincode1 { self.read_fixed(4, Sem::Unsigned)? } else { self.read_uint(32)? };
                let i = self.concretize(&n, vs.len() as u64 - 1)? as usize;
                Val::Enum(i, self.read_fields(&vs[i].fields, &child(path, Seg::Variant(&vs[i].name)))?)
            }
        })
    }
    fn read_fields(&mut self, fs: &'a [Field], path: &[Seg<'a>]) -> Result<Vec<Val>, Stop> {
        fs.iter().map(|f| self.read(&f.ty, &child(path, Seg::Field(&f.name)))).collect()
    }

    fn build(&self, id: usize) -> Val {
        let go = |i: &usize| self.build(*i);
        match &self.arena[id] {
            Node::Pending => unreachable!("writer not finished"),
            Node::Leaf(v) => v.clone(),
            Node::Some(i) => Val::Some(Box::new(go(i))),
            Node::Seq(v) => Val::Seq(v.iter().map(go).collect()),
            Node::Map(v) => Val::Map(v.iter().map(|(a, b)| (go(a), go(b))).collect()),
            Node::Struct(v) => Val::Struct(v.iter().map(go).collect()),
            Node::Enum(i, v) => Val::Enum(*i, v.iter().map(go).collect()),
        }
    }
}

// ---------------------------------------------------------------- exact difference
fn eval(n: &Num, byte: impl Fn(usize) -> u8) -> i128 {
    let u: i128 = n
        .pos
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            let b = byte(p) as i128;
            if n.leb {
                (b & 0x7f) << (7 * i)
            } else {
                b << (8 * i)
            }
        })
        .sum();
    match n.sem {
        Sem::Unsigned => u,
        Sem::Signed(bits) => {
            if u >= 1i128 << (bits - 1) {
                u - (1i128 << bits)
            } else {
                u
            }
        }
        Sem::ZigZag => (u >> 1) ^ -(u & 1),
    }
}

#[derive(Clone, Default)]
struct Affine {
    c: i128,
    k: BTreeMap<usize, i128>,
}
impl Affine {
    fn add(&mut self, o: &Affine, s: i128) {
        self.c += s * o.c;
        for (p, v) in &o.k {
            *self.k.entry(*p).or_insert(0) += s * v;
        }
    }
}
/// Affine form over the box `sets` (sign bytes already split).
fn affine(n: &Num, sets: &[Set]) -> Affine {
    let mut a = Affine::default();
    for (i, &p) in n.pos.iter().enumerate() {
        let w = 1i128 << (if n.leb { 7 * i } else { 8 * i });
        let cont = if n.leb && sets[p].min() >= 0x80 { 0x80 } else { 0 };
        a.c -= w * cont;
        if sets[p].count() == 1 {
            a.c += w * sets[p].min() as i128;
        } else {
            *a.k.entry(p).or_insert(0) += w;
        }
    }
    if let (Sem::Signed(bits), Some(&top)) = (n.sem, n.pos.last()) {
        if sets[top].min() >= 0x80 {
            a.c -= 1i128 << bits;
        }
    }
    a
}

/// A point of the box where the affine form is non-zero, if any.
fn nonzero_point(d: &Affine, sets: &[Set]) -> Option<Vec<(usize, u8)>> {
    let base: Vec<(usize, u8)> = d.k.keys().map(|&p| (p, sets[p].min())).collect();
    if d.c + base.iter().map(|&(p, b)| d.k[&p] * b as i128).sum::<i128>() != 0 {
        return Some(base);
    }
    let p = *d.k.iter().find(|(&p, &v)| v != 0 && sets[p].count() > 1)?.0;
    let mut out = base;
    for e in &mut out {
        if e.0 == p {
            e.1 = sets[p].second().expect("count > 1");
        }
    }
    Some(out)
}

/// Exact: Some(assignment) iff some bytes in the box make the two integers differ.
fn num_differ(a: &Num, b: &Num, buf: &[Set]) -> Option<Vec<(usize, u8)>> {
    let mut signs: Vec<usize> = [a, b]
        .iter()
        .filter(|n| matches!(n.sem, Sem::Signed(_)))
        .filter_map(|n| n.pos.last().copied())
        .filter(|&p| buf[p].min() < 0x80 && buf[p].max() >= 0x80)
        .collect();
    signs.dedup();
    for mask in 0..(1usize << signs.len()) {
        let mut sets = std::borrow::Cow::Borrowed(buf);
        for (i, &p) in signs.iter().enumerate() {
            let half = if mask >> i & 1 == 1 { Set::range(0x80, 0xff) } else { Set::range(0, 0x7f) };
            sets.to_mut()[p] = sets[p].and(&half);
        }
        // (left form, right form) such that equality of values <=> left == right
        let (mut l, r) = match (a.sem == Sem::ZigZag, b.sem == Sem::ZigZag) {
            (false, false) | (true, true) => (affine(a, &sets), affine(b, &sets)),
            (za, _) => {
                let (z, o) = if za { (a, b) } else { (b, a) };
                let v = affine(o, &sets);
                let negative = matches!(o.sem, Sem::Signed(_)) && o.pos.last().map_or(false, |&t| sets[t].min() >= 0x80);
                let mut enc = Affine::default();
                if negative {
                    enc.add(&v, -2);
                    enc.c -= 1;
                } else {
                    enc.add(&v, 2);
                }
                (affine(z, &sets), enc)
            }
        };
        l.add(&r, -1);
        if let Some(mut pt) = nonzero_point(&l, &sets) {
            // pin sign bytes into the chosen half
            for &p in &signs {
                if !pt.iter().any(|e| e.0 == p) {
                    pt.push((p, sets[p].min()));
                }
            }
            return Some(pt);
        }
    }
    None
}

#[derive(Debug)]
pub struct Diff {
    pub path: String,
    pin: Vec<(usize, u8)>,
}
fn diff(path: &str, pin: Vec<(usize, u8)>) -> Option<Diff> {
    Some(Diff { path: path.to_string(), pin })
}

fn bytes_differ(path: &str, a: &[usize], b: &[usize], buf: &[Set]) -> Option<Diff> {
    if a.len() != b.len() {
        return diff(path, vec![]);
    }
    for (&p, &q) in a.iter().zip(b) {
        let (s, t) = (buf[p], buf[q]);
        if p == q || (s.count() == 1 && t == s) {
            continue;
        }
        return if s.min() != t.min() {
            diff(path, vec![(p, s.min()), (q, t.min())])
        } else if let Some(x) = s.second() {
            diff(path, vec![(p, x), (q, t.min())])
        } else {
            diff(path, vec![(p, s.min()), (q, t.second().expect("not both singleton-equal"))])
        };
    }
    None
}

/// Reader value of a field the writer does not have: only Default is faithful.
fn not_default(p: &str, v: &Val, t: &Type, buf: &[Set]) -> Option<Diff> {
    match (v, t) {
        (Val::Bool(false), _) | (Val::None, _) => None,
        (Val::Num(n), _) => {
            let zero = Num { pos: vec![], leb: false, sem: Sem::Unsigned };
            num_differ(n, &zero, buf).and_then(|pin| diff(p, pin))
        }
        (Val::Str(s), _) if s.is_empty() => None,
        (Val::Seq(s), _) if s.is_empty() => None,
        (Val::Map(s), _) if s.is_empty() => None,
        (Val::Uuid(u), _) => u.iter().find_map(|&q| {
            if buf[q] == Set::one(0) {
                None
            } else {
                let b = if buf[q].min() != 0 { buf[q].min() } else { buf[q].second().expect("not {0}") };
                diff(p, vec![(q, b)])
            }
        }),
        (Val::Struct(vs), Type::Struct(fs)) => {
            vs.iter().zip(fs).find_map(|(v, f)| not_default(&format!("{p}.{}", f.name), v, &f.ty, buf))
        }
        _ => diff(p, vec![]),
    }
}

/// Does reader value `r` fail to be the faithful translation of writer value `w`?
pub fn compare(p: &str, w: &Val, wt: &Type, r: &Val, rt: &Type, buf: &[Set]) -> Option<Diff> {
    if matches!(w, Val::Skipped) || matches!(r, Val::Skipped) {
        assert!(matches!(w, Val::Skipped) && matches!(r, Val::Skipped), "skip must pair up at {p}");
        return None;
    }
    let fields = |w: &[Val], wf: &[Field], r: &[Val], rf: &[Field], p: &str| {
        r.iter().zip(rf).find_map(|(rv, f)| {
            let q = format!("{p}.{}", f.name);
            match wf.iter().position(|x| x.name == f.name) {
                Some(i) => compare(&q, &w[i], &wf[i].ty, rv, &f.ty, buf),
                None => not_default(&q, rv, &f.ty, buf),
            }
        })
    };
    match (w, wt, r, rt) {
        (_, Type::Option(wi), _, Type::Option(ri)) => match (w, r) {
            (Val::None, Val::None) => None,
            (Val::Some(a), Val::Some(b)) => compare(p, a, wi, b, ri, buf),
            _ => diff(p, vec![]),
        },
        (_, _, _, Type::Option(ri)) => match r {
            Val::Some(b) => compare(p, w, wt, b, ri, buf),
            _ => diff(p, vec![]),
        },
        (_, Type::Option(wi), _, _) => match w {
            Val::Some(a) => compare(p, a, wi, r, rt, buf),
            _ => diff(p, vec![]),
        },
        (Val::Bool(a), _, Val::Bool(b), _) => (a != b).then(|| diff(p, vec![])).flatten(),
        (Val::Num(a), _, Val::Num(b), _) => num_differ(a, b, buf).and_then(|pin| diff(p, pin)),
        (Val::Str(a), _, Val::Str(b), _) | (Val::Uuid(a), _, Val::Uuid(b), _) => bytes_differ(p, a, b, buf),
        (Val::Seq(a), Type::Vec(at), Val::Seq(b), Type::Vec(bt)) => {
            if a.len() != b.len() {
                return diff(p, vec![]);
            }
            a.iter().zip(b).enumerate().find_map(|(i, (x, y))| compare(&format!("{p}[{i}]"), x, at, y, bt, buf))
        }
        (Val::Map(a), Type::Map(ak, av), Val::Map(b), Type::Map(bk, bv)) => {
            if a.len() != b.len() {
                return diff(p, vec![]);
            }
            a.iter().zip(b).enumerate().find_map(|(i, ((k, v), (l, u)))| {
                compare(&format!("{p}.key{i}"), k, ak, l, bk, buf).or_else(|| compare(&format!("{p}.val{i}"), v, av, u, bv, buf))
            })
        }
        (Val::Struct(a), Type::Struct(af), Val::Struct(b), Type::Struct(bf)) => fields(a, af, b, bf, p),
        (Val::Enum(i, a), Type::Enum(av), Val::Enum(j, b), Type::Enum(bv)) => {
            let (x, y) = (&av[*i], &bv[*j]);
            if x.name != y.name {
                return diff(p, vec![]);
            }
            fields(a, &x.fields, b, &y.fields, &format!("{p}.{}", x.name))
        }
        _ => diff(p, vec![]),
    }
}

// ---------------------------------------------------------------- concrete decode / show
/// Decode concrete bytes with the same reader (all sets singletons, so no branching).
pub fn decode(codec: Codec, t: &Type, bytes: &[u8]) -> Result<(Val, Vec<Set>, usize), &'static str> {
    let mut ch = Chooser::default();
    let b = Bounds::default();
    let mut run = Run { wcodec: codec, rcodec: codec, b, cap: usize::MAX, ch: &mut ch, buf: vec![], pos: 0, stack: vec![], arena: vec![], owed: 0 };
    run.push_const(bytes);
    match run.read(t, &[]) {
        Ok(v) => Ok((v, run.buf, run.pos)),
        Err(Stop::Reject(r)) => Err(r),
        Err(Stop::Cut) => unreachable!(),
    }
}

pub fn show(v: &Val, t: &Type, buf: &[Set]) -> String {
    let text = |p: &[usize]| String::from_utf8_lossy(&p.iter().map(|&i| buf[i].min()).collect::<Vec<_>>()).into_owned();
    match (v, t) {
        (Val::Bool(b), _) => b.to_string(),
        (Val::Num(n), _) => eval(n, |p| buf[p].min()).to_string(),
        (Val::Str(p), _) => format!("{:?}", text(p)),
        (Val::Uuid(p), _) => format!("uuid:{}", p.iter().map(|&i| format!("{:02x}", buf[i].min())).collect::<String>()),
        (Val::None, _) => "None".into(),
        (Val::Some(a), Type::Option(i)) => format!("Some({})", show(a, i, buf)),
        (Val::Seq(a), Type::Vec(i)) => format!("[{}]", a.iter().map(|x| show(x, i, buf)).collect::<Vec<_>>().join(", ")),
        (Val::Map(a), Type::Map(k, u)) => {
            format!("{{{}}}", a.iter().map(|(x, y)| format!("{}: {}", show(x, k, buf), show(y, u, buf))).collect::<Vec<_>>().join(", "))
        }
        (Val::Struct(a), Type::Struct(f)) => {
            format!("{{{}}}", a.iter().zip(f).map(|(x, f)| format!("{}: {}", f.name, show(x, &f.ty, buf))).collect::<Vec<_>>().join(", "))
        }
        (Val::Enum(i, a), Type::Enum(vs)) => {
            let x = &vs[*i];
            if a.is_empty() {
                x.name.clone()
            } else {
                format!(
                    "{}{{{}}}",
                    x.name,
                    a.iter().zip(&x.fields).map(|(v, f)| format!("{}: {}", f.name, show(v, &f.ty, buf))).collect::<Vec<_>>().join(", ")
                )
            }
        }
        _ => "?".into(),
    }
}

/// Every encoding shape the symbolic writer can emit for `t` (for coverage tests).
/// A shape is one byte set per position, listed as the permitted values.
pub fn writer_shapes(codec: Codec, t: &Type) -> Vec<Vec<Vec<u8>>> {
    let (mut ch, mut out) = (Chooser::default(), Vec::new());
    loop {
        ch.depth = 0;
        let owed = min_len(codec, t);
        let mut run = Run { wcodec: codec, rcodec: codec, b: Bounds::default(), cap: usize::MAX, ch: &mut ch, buf: vec![], pos: 0, stack: vec![], arena: vec![], owed };
        let id = run.alloc();
        run.stack.push(Item { id, ty: t, path: vec![] });
        while run.step().expect("uncapped writer") {}
        out.push(run.buf.iter().map(|s| (0..=255u8).filter(|&b| s.has(b)).collect()).collect());
        if !ch.advance() {
            return out;
        }
    }
}

// ---------------------------------------------------------------- search
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Compatible,
    Ignored,
    Loud,
    Silent,
    Undecided,
}

#[derive(Debug, Clone)]
pub struct Witness {
    pub bytes: Vec<u8>,
    pub note: String,
}

#[derive(Debug)]
pub struct Report {
    pub verdict: Verdict,
    pub silent: Option<Witness>,
    pub loud: Option<Witness>,
    pub ignored: Option<Witness>,
    pub paths: u64,
    pub complete: bool,
    /// proven: no wrong-value input of this many bytes or fewer (within bounds)
    pub floor: usize,
}

fn keep(slot: &mut Option<Witness>, bytes: Vec<u8>, note: impl FnOnce() -> String) {
    if slot.as_ref().map_or(true, |w| (bytes.len(), &bytes) < (w.bytes.len(), &w.bytes)) {
        *slot = Some(Witness { bytes, note: note() });
    }
}

pub fn check(codec: Codec, writer: &Type, reader: &Type, b: Bounds) -> Report {
    check_codecs(codec, codec, writer, reader, b)
}

pub fn check_codecs(wcodec: Codec, rcodec: Codec, writer: &Type, reader: &Type, b: Bounds) -> Report {
    let (mut total, mut floor) = (0u64, 0usize);
    // iterative deepening on witness length, then branch-and-bound inside the cap
    for cap0 in [12usize, 24, 32].into_iter().chain((36..=96).step_by(4)).chain([usize::MAX]) {
        let mut rep = Report { verdict: Verdict::Compatible, silent: None, loud: None, ignored: None, paths: 0, complete: true, floor: 0 };
        let mut ch = Chooser::default();
        let (mut runs, mut cap) = (0u64, cap0);
        let (mut found_at, mut any_cut) = (None, false);
        // a candidate difference that did not survive concrete replay: never a pass
        let mut unconfirmed = false;
        loop {
            if runs >= b.paths || found_at.map_or(false, |f| runs - f >= b.minimize) {
                rep.complete = false;
                break;
            }
            runs += 1;
            ch.depth = 0;
            let mut run = Run { wcodec, rcodec, b, cap, ch: &mut ch, buf: vec![], pos: 0, stack: vec![], arena: vec![], owed: min_len(wcodec, writer) };
            let root = run.alloc();
            run.stack.push(Item { id: root, ty: writer, path: vec![] });
            let outcome = run.read(reader, &[]).and_then(|v| {
                while run.step()? {}
                Ok(v)
            });
            match outcome {
                Err(Stop::Cut) => any_cut = true,
                Err(Stop::Reject(why)) => {
                    let rest: Vec<&Type> = run.stack.iter().rev().map(|i| i.ty).collect();
                    for t in rest {
                        let e = min_encoding(wcodec, t);
                        run.push_const(&e);
                    }
                    if rep.loud.as_ref().map_or(true, |w| run.buf.len() <= w.bytes.len()) {
                        let confirmed = [false, true].iter().find_map(|&high| {
                            let c: Vec<u8> = run.buf.iter().map(|s| if high { s.max() } else { s.min() }).collect();
                            replay_loud(wcodec, rcodec, writer, reader, &c, false).then_some(c)
                        });
                        match confirmed {
                            Some(bytes) => keep(&mut rep.loud, bytes, || why.to_string()),
                            None => unconfirmed = true,
                        }
                    }
                }
                Ok(rv) => {
                    let wv = run.build(root);
                    let trailing = run.pos < run.buf.len();
                    let bytes: Vec<u8> = run.buf.iter().map(|s| s.min()).collect();
                    if trailing && b.strict_trailing {
                        if rep.loud.as_ref().map_or(true, |w| bytes.len() <= w.bytes.len()) {
                            let confirmed = [false, true].iter().find_map(|&high| {
                                let c: Vec<u8> = run.buf.iter().map(|s| if high { s.max() } else { s.min() }).collect();
                                replay_loud(wcodec, rcodec, writer, reader, &c, true).then_some(c)
                            });
                            match confirmed {
                                Some(c) => keep(&mut rep.loud, c, || "trailing bytes".to_string()),
                                None => unconfirmed = true,
                            }
                        }
                    } else if let Some(d) = compare("", &wv, writer, &rv, reader, &run.buf) {
                        // try the all-minimum completion, then the all-maximum one
                        let confirmed = [false, true].iter().find_map(|&high| {
                            let mut c: Vec<u8> = run.buf.iter().map(|s| if high { s.max() } else { s.min() }).collect();
                            for &(p, x) in &d.pin {
                                c[p] = x;
                            }
                            replay_codecs(wcodec, rcodec, writer, reader, &c).then_some(c)
                        });
                        match confirmed {
                            Some(c) => {
                                keep(&mut rep.silent, c, || d.path.clone());
                                found_at.get_or_insert(runs);
                                cap = cap.min(rep.silent.as_ref().expect("just set").bytes.len() - 1);
                            }
                            None => unconfirmed = true,
                        }
                    } else if trailing {
                        if rep.ignored.as_ref().map_or(true, |w| run.buf.len() <= w.bytes.len()) {
                            let confirmed = [false, true].iter().find_map(|&high| {
                                let c: Vec<u8> = run.buf.iter().map(|s| if high { s.max() } else { s.min() }).collect();
                                replay_ignored(wcodec, rcodec, writer, reader, &c).then_some(c)
                            });
                            match confirmed {
                                Some(c) => {
                                    let n = run.buf.len() - run.pos;
                                    keep(&mut rep.ignored, c, || format!("{n} byte(s) left unread"));
                                }
                                None => unconfirmed = true,
                            }
                        }
                    }
                }
            }
            if !ch.advance() {
                break;
            }
        }
        total += runs;
        if std::env::var_os("MISDECODE_TRACE").is_some() {
            eprintln!("cap={cap0} runs={runs} complete={} silent={:?}", rep.complete, rep.silent.as_ref().map(|w| w.bytes.len()));
        }
        // a pass in which no path hit the cap was already exhaustive
        if unconfirmed && rep.silent.is_none() {
            rep.complete = false;
        }
        let last = rep.silent.is_some() || cap0 == usize::MAX || !any_cut || !rep.complete;
        if !last {
            floor = cap0;
        }
        if last {
            rep.paths = total;
            rep.floor = floor;
            rep.verdict = if rep.silent.is_some() {
                Verdict::Silent
            } else if !rep.complete {
                Verdict::Undecided
            } else if rep.loud.is_some() {
                Verdict::Loud
            } else if rep.ignored.is_some() {
                Verdict::Ignored
            } else {
                Verdict::Compatible
            };
            return rep;
        }
    }
    unreachable!()
}

/// BTreeMap/HashMap semantics on a *concrete* value: a repeated key keeps the last entry.
fn dedup_maps(v: &mut Val, t: &Type, buf: &[Set]) {
    match (v, t) {
        (Val::Some(a), Type::Option(i)) => dedup_maps(a, i, buf),
        (Val::Seq(a), Type::Vec(i)) => a.iter_mut().for_each(|x| dedup_maps(x, i, buf)),
        (Val::Struct(a), Type::Struct(f)) => a.iter_mut().zip(f).for_each(|(x, f)| dedup_maps(x, &f.ty, buf)),
        (Val::Enum(i, a), Type::Enum(vs)) => a.iter_mut().zip(&vs[*i].fields).for_each(|(x, f)| dedup_maps(x, &f.ty, buf)),
        (Val::Map(m), Type::Map(kt, vt)) => {
            let mut out: Vec<(Val, Val)> = Vec::new();
            for (mut k, mut x) in std::mem::take(m) {
                dedup_maps(&mut k, kt, buf);
                dedup_maps(&mut x, vt, buf);
                match out.iter_mut().find(|e| compare("", &e.0, kt, &k, kt, buf).is_none()) {
                    Some(e) => e.1 = x,
                    None => out.push((k, x)),
                }
            }
            *m = out;
        }
        _ => {}
    }
}

/// The writer type consumes the bytes exactly and the reader accepts a different value.
pub fn replay(codec: Codec, writer: &Type, reader: &Type, bytes: &[u8]) -> bool {
    replay_codecs(codec, codec, writer, reader, bytes)
}

pub fn replay_codecs(wcodec: Codec, rcodec: Codec, writer: &Type, reader: &Type, bytes: &[u8]) -> bool {
    let (Ok((wv, buf, wn)), Ok((mut rv, _, _))) = (decode(wcodec, writer, bytes), decode(rcodec, reader, bytes)) else {
        return false;
    };
    // both decodes index the same concrete bytes, so `buf` serves both values
    dedup_maps(&mut rv, reader, &buf);
    wn == bytes.len() && compare("", &wv, writer, &rv, reader, &buf).is_some()
}

fn replay_loud(wcodec: Codec, rcodec: Codec, writer: &Type, reader: &Type, bytes: &[u8], strict_trailing: bool) -> bool {
    let Ok((_, _, wn)) = decode(wcodec, writer, bytes) else {
        return false;
    };
    if wn != bytes.len() {
        return false;
    }
    match decode(rcodec, reader, bytes) {
        Err(_) => true,
        Ok((_, _, rn)) => strict_trailing && rn < bytes.len(),
    }
}

fn replay_ignored(wcodec: Codec, rcodec: Codec, writer: &Type, reader: &Type, bytes: &[u8]) -> bool {
    let (Ok((wv, buf, wn)), Ok((mut rv, _, rn))) = (decode(wcodec, writer, bytes), decode(rcodec, reader, bytes)) else {
        return false;
    };
    dedup_maps(&mut rv, reader, &buf);
    wn == bytes.len() && rn < bytes.len() && compare("", &wv, writer, &rv, reader, &buf).is_none()
}
