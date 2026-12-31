#!/usr/bin/env python3
"""Plant one bug at a time in src/engine.rs and require the differential to notice."""
import subprocess, os, shutil
SRC = "src/engine.rs"
CARGO = os.environ.get("CARGO", "cargo")
good = open(SRC).read()
MUTANTS = [
    ("M1 aligned skip ignores the field path", "|i| i.path == path && i.ty == ty)", "|i| i.ty == ty)"),
    ("M2 no sign-byte case split", "    signs.dedup();\n", "    signs.clear();\n"),
    ("M3 UTF-8 lead pruning off by one", "lead[j].1 <= n - 1 - i).collect();", "lead[j].1 < n - i && (j == 0 || lead[j].1 < n - 1 - i)).collect();"),
    ("M4 tag/length enumeration skips max", "        for v in 0..=max {\n", "        for v in 0..max {\n"),
    ("M5 writer omits one bincode2 u16 shape", "vec![(0, 0), (2, 0), (2, 1)]", "vec![(0, 0), (2, 0)]"),
    ("M6 variant names not compared", "if x.name != y.name {", "if x.name != y.name && x.name.is_empty() {"),
]
import sys
TIERS = [("boundary", "0")] if "boundary" in sys.argv else [("exhaustive", "200"), ("sampled", "40")]
if "boundary" in sys.argv:
    MUTANTS = [m for m in MUTANTS if m[0][:2] in ("M3", "M5")]
env = dict(os.environ)
try:
    for name, a, b in MUTANTS:
        if name.startswith("M3"):
            # keep cells and index list consistent: mutate both filters
            a1 = "lead.iter().filter(|l| l.1 <= n - 1 - i)"; b1 = "lead.iter().filter(|l| l.1 == 0 || l.1 < n - 1 - i)"
            a2 = "(0..8).filter(|&j| lead[j].1 <= n - 1 - i)"; b2 = "(0..8).filter(|&j| lead[j].1 == 0 || lead[j].1 < n - 1 - i)"
            assert good.count(a1) == 1 and good.count(a2) == 1, name
            src = good.replace(a1, b1).replace(a2, b2)
        else:
            assert good.count(a) == 1, name
            src = good.replace(a, b)
        open(SRC, "w").write(src)
        p = subprocess.run([CARGO, "build", "--release", "--workspace"], env=env, capture_output=True, text=True)
        if p.returncode:
            print(f"{name}: DID NOT COMPILE\n{p.stderr[-800:]}"); continue
        results = []
        for tier, n in TIERS:
            try:
                q = subprocess.run(["./target/release/oracle", n, tier], capture_output=True, text=True, timeout=110)
                line = [l for l in q.stdout.splitlines() if l.startswith("FAILURES")]
                if line:
                    results.append(f"{tier}: {line[0]}")
                else:
                    msg = [l for l in q.stderr.splitlines() if "panicked" in l or "skip must" in l]
                    results.append(f"{tier}: PANIC {msg[:1]}" if q.returncode else f"{tier}: no output")
            except subprocess.TimeoutExpired:
                results.append(f"{tier}: timeout")
        caught = any(("FAILURES: 0" not in r and ("FAILURES" in r or "PANIC" in r)) for r in results)
        print(f"{name:<42} {'CAUGHT ' if caught else 'SURVIVED'} {results}", flush=True)
finally:
    open(SRC, "w").write(good)
    subprocess.run([CARGO, "build", "--release", "--workspace"], env=env, capture_output=True)
