//! Parser for a strict subset of Rust type definitions. Anything that could change
//! the wire format and is not modelled is an error, never silently ignored.
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Bool,
    Uint(u8),
    Int(u8),
    Str,
    Uuid,
    Option(Box<Type>),
    Vec(Box<Type>),
    Map(Box<Type>, Box<Type>),
    Struct(Vec<Field>),
    Enum(Vec<Variant>),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: Type,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub name: String,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone)]
enum Raw {
    Named(String, Vec<Raw>),
}
#[derive(Debug)]
enum Item {
    Struct(Vec<(String, Raw)>),
    Newtype(Raw),
    Enum(Vec<(String, Vec<(String, Raw)>)>),
}

/// serde attributes that cannot change positional wire bytes.
const HARMLESS_SERDE: &[&str] = &["default", "rename", "rename_all", "deny_unknown_fields"];

fn tokenize(src: &str) -> Result<Vec<String>, String> {
    let c: Vec<char> = src.chars().collect();
    let (mut i, mut out) = (0, Vec::new());
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
        } else if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if c[i] == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else if c[i] == '#' && c.get(i + 1) == Some(&'[') {
            let start = i;
            let mut depth = 0;
            i += 1;
            while i < c.len() {
                if c[i] == '[' {
                    depth += 1;
                }
                if c[i] == ']' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            i += 1;
            out.push(c[start..i.min(c.len())].iter().collect());
        } else if c[i].is_alphanumeric() || c[i] == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(c[start..i].iter().collect());
        } else if "{}()<>,:;=".contains(c[i]) {
            out.push(c[i].to_string());
            i += 1;
        } else {
            return Err(format!("unsupported character {:?}", c[i]));
        }
    }
    Ok(out)
}

struct P {
    t: Vec<String>,
    i: usize,
}
impl P {
    fn peek(&self) -> &str {
        self.t.get(self.i).map(|s| s.as_str()).unwrap_or("")
    }
    fn next(&mut self) -> String {
        let s = self.peek().to_string();
        self.i += 1;
        s
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.peek() == s {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(format!("expected `{s}`, found `{}`", self.peek()))
        }
    }
    fn attrs_and_vis(&mut self) -> Result<(), String> {
        loop {
            if self.peek().starts_with("#[") {
                let a: String = self.next().chars().filter(|c| !c.is_whitespace()).collect();
                if let Some(body) = a.strip_prefix("#[serde(").and_then(|s| s.strip_suffix(")]")) {
                    for part in body.split(',').filter(|p| !p.is_empty()) {
                        let key = part.split(['=', '(']).next().unwrap_or("");
                        if !HARMLESS_SERDE.contains(&key) {
                            return Err(format!("refusing: #[serde({part})] changes the wire format and is not modelled"));
                        }
                    }
                } else if a.starts_with("#[cfg") {
                    return Err(format!("refusing: {a} (conditional fields are not modelled)"));
                }
            } else if self.eat("pub") {
                if self.eat("(") {
                    while !self.eat(")") {
                        self.i += 1;
                    }
                }
            } else {
                return Ok(());
            }
        }
    }
    fn ty(&mut self) -> Result<Raw, String> {
        let mut name = self.next();
        while self.eat(":") {
            self.expect(":")?;
            name = self.next();
        }
        if !name.chars().next().map_or(false, |c| c.is_alphabetic()) {
            return Err(format!("unsupported type syntax near `{name}`"));
        }
        let mut args = Vec::new();
        if self.eat("<") {
            loop {
                args.push(self.ty()?);
                if !self.eat(",") {
                    break;
                }
            }
            self.expect(">")?;
        }
        Ok(Raw::Named(name, args))
    }
    fn named_fields(&mut self) -> Result<Vec<(String, Raw)>, String> {
        let mut f = Vec::new();
        loop {
            self.attrs_and_vis()?;
            if self.eat("}") {
                return Ok(f);
            }
            let n = self.next();
            self.expect(":")?;
            f.push((n, self.ty()?));
            self.eat(",");
        }
    }
    fn tuple_fields(&mut self) -> Result<Vec<(String, Raw)>, String> {
        let mut f = Vec::new();
        loop {
            self.attrs_and_vis()?;
            if self.eat(")") {
                return Ok(f);
            }
            f.push((f.len().to_string(), self.ty()?));
            self.eat(",");
        }
    }
}

pub struct Schema {
    items: BTreeMap<String, Item>,
    first: String,
}

pub fn parse(src: &str) -> Result<Schema, String> {
    let mut p = P { t: tokenize(src)?, i: 0 };
    let (mut items, mut first) = (BTreeMap::new(), String::new());
    loop {
        p.attrs_and_vis()?;
        let kw = p.next();
        if kw.is_empty() {
            break;
        }
        if kw == "use" {
            while !p.eat(";") && !p.peek().is_empty() {
                p.i += 1;
            }
            continue;
        }
        if kw != "struct" && kw != "enum" {
            return Err(format!("unsupported item `{kw}`"));
        }
        let name = p.next();
        if p.peek() == "<" {
            return Err(format!("generic type `{name}` is not supported"));
        }
        let item = if kw == "struct" {
            if p.eat("(") {
                let mut f = p.tuple_fields()?;
                p.expect(";")?;
                if f.len() != 1 {
                    return Err(format!("tuple struct `{name}` must have exactly one field"));
                }
                Item::Newtype(f.remove(0).1)
            } else {
                p.expect("{")?;
                Item::Struct(p.named_fields()?)
            }
        } else {
            p.expect("{")?;
            let mut vs = Vec::new();
            loop {
                p.attrs_and_vis()?;
                if p.eat("}") {
                    break;
                }
                let vn = p.next();
                let f = if p.eat("(") {
                    p.tuple_fields()?
                } else if p.eat("{") {
                    p.named_fields()?
                } else {
                    Vec::new()
                };
                if p.eat("=") {
                    p.next();
                }
                p.eat(",");
                vs.push((vn, f));
            }
            Item::Enum(vs)
        };
        if first.is_empty() {
            first = name.clone();
        }
        if items.insert(name.clone(), item).is_some() {
            return Err(format!("duplicate type `{name}`"));
        }
    }
    Ok(Schema { items, first })
}

impl Schema {
    /// Apply renames (`old=new` globally, or `Type.old=new` scoped to a named struct/enum)
    /// by rewriting new field/variant names back to old names before type resolution.
    pub fn apply_renames(&mut self, renames: &[(String, String)]) -> Result<(), String> {
        for (old, new) in renames {
            if old.is_empty() || new.is_empty() || new.contains('.') {
                return Err(format!("invalid rename `{old}={new}` (expected OLD=NEW or Type.OLD=NEW)"));
            }
            if let Some((ty_name, old_name)) = old.split_once('.') {
                if ty_name.is_empty() || old_name.is_empty() || old_name.contains('.') {
                    return Err(format!("invalid scoped rename `{old}={new}` (expected Type.OLD=NEW)"));
                }
                if let Some(item) = self.items.get_mut(ty_name) {
                    rename_in_item(item, old_name, new);
                }
            } else {
                for item in self.items.values_mut() {
                    rename_in_item(item, old, new);
                }
            }
        }
        Ok(())
    }
    pub fn root(&self, name: Option<&str>) -> Result<Type, String> {
        self.named(name.unwrap_or(&self.first), &mut Vec::new())
    }
    fn resolve(&self, r: &Raw, stack: &mut Vec<String>) -> Result<Type, String> {
        let Raw::Named(n, a) = r;
        let arity = |k: usize| if a.len() == k { Ok(()) } else { Err(format!("`{n}` takes {k} type argument(s)")) };
        let prim = match n.as_str() {
            "bool" => Some(Type::Bool),
            "u8" => Some(Type::Uint(8)),
            "u16" => Some(Type::Uint(16)),
            "u32" => Some(Type::Uint(32)),
            "u64" => Some(Type::Uint(64)),
            "i8" => Some(Type::Int(8)),
            "i16" => Some(Type::Int(16)),
            "i32" => Some(Type::Int(32)),
            "i64" => Some(Type::Int(64)),
            "String" => Some(Type::Str),
            "Uuid" => Some(Type::Uuid),
            _ => None,
        };
        if let Some(t) = prim {
            arity(0)?;
            return Ok(t);
        }
        Ok(match n.as_str() {
            "Option" => {
                arity(1)?;
                Type::Option(Box::new(self.resolve(&a[0], stack)?))
            }
            "Vec" => {
                arity(1)?;
                Type::Vec(Box::new(self.resolve(&a[0], stack)?))
            }
            "BTreeMap" | "HashMap" => {
                arity(2)?;
                Type::Map(Box::new(self.resolve(&a[0], stack)?), Box::new(self.resolve(&a[1], stack)?))
            }
            _ => {
                arity(0)?;
                self.named(n, stack)?
            }
        })
    }
    fn named(&self, n: &str, stack: &mut Vec<String>) -> Result<Type, String> {
        if stack.iter().any(|s| s == n) {
            return Err(format!("recursive type `{n}` is not supported"));
        }
        let item = self.items.get(n).ok_or_else(|| format!("unknown or unsupported type `{n}`"))?;
        stack.push(n.to_string());
        let fields = |s: &Schema, f: &[(String, Raw)], st: &mut Vec<String>| -> Result<Vec<Field>, String> {
            f.iter().map(|(n, r)| Ok(Field { name: n.clone(), ty: s.resolve(r, st)? })).collect()
        };
        let t = match item {
            Item::Newtype(r) => self.resolve(r, stack)?,
            Item::Struct(f) => {
                if f.is_empty() {
                    return Err(format!("zero-sized struct `{n}` is not supported"));
                }
                Type::Struct(fields(self, f, stack)?)
            }
            Item::Enum(vs) => {
                if vs.is_empty() {
                    return Err(format!("empty enum `{n}`"));
                }
                if vs.len() > 128 {
                    return Err(format!("enum `{n}` has more than 128 variants (multi-byte tags are not modelled)"));
                }
                let mut out = Vec::new();
                for (vn, f) in vs {
                    out.push(Variant { name: vn.clone(), fields: fields(self, f, stack)? });
                }
                Type::Enum(out)
            }
        };
        stack.pop();
        Ok(t)
    }
}

fn rename_in_item(item: &mut Item, old: &str, new: &str) {
    match item {
        Item::Newtype(_) => {}
        Item::Struct(fields) => {
            for (name, _) in fields.iter_mut() {
                if name == new {
                    *name = old.to_string();
                }
            }
        }
        Item::Enum(variants) => {
            for (vname, fields) in variants.iter_mut() {
                if vname == new {
                    *vname = old.to_string();
                }
                for (fname, _) in fields.iter_mut() {
                    if fname == new {
                        *fname = old.to_string();
                    }
                }
            }
        }
    }
}

/// Rewrite new names back to old names so a declared rename is not reported.
pub fn apply_renames(t: &mut Type, r: &[(String, String)]) {
    let back = |n: &mut String| {
        if let Some((o, _)) = r.iter().find(|(_, new)| new == n) {
            *n = o.clone();
        }
    };
    match t {
        Type::Option(a) | Type::Vec(a) => apply_renames(a, r),
        Type::Map(a, b) => {
            apply_renames(a, r);
            apply_renames(b, r);
        }
        Type::Struct(f) => f.iter_mut().for_each(|f| {
            back(&mut f.name);
            apply_renames(&mut f.ty, r)
        }),
        Type::Enum(vs) => vs.iter_mut().for_each(|v| {
            back(&mut v.name);
            v.fields.iter_mut().for_each(|f| {
                back(&mut f.name);
                apply_renames(&mut f.ty, r)
            })
        }),
        _ => {}
    }
}
