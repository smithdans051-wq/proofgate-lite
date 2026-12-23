#!/usr/bin/env python3
"""Runs guard_bash against every labelled command in bash_corpus.jsonl."""
import json, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "hooks"))
import _pg, guard_bash

cfg = _pg.load_config(os.getcwd())
rows = [json.loads(l) for l in open(os.path.join(HERE, "bash_corpus.jsonl"), encoding="utf-8") if l.strip()]
t = time.time(); wrong = []
for r in rows:
    got, why = guard_bash.decide(r["cmd"], cfg); got = got or "allow"
    if got != r["expect"]:
        wrong.append((r["cmd"], r["expect"], got, why))
dt = time.time() - t
print(f"{len(rows) - len(wrong)}/{len(rows)} commands classified as labelled in {dt*1000:.0f} ms")
for c, e, g, w in wrong:
    print(f"  MISMATCH {c!r}: expected {e}, got {g} ({w})")
sys.exit(1 if wrong else 0)
