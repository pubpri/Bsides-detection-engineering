#!/usr/bin/env python3
"""Validate the osquery pack against osquery's real Windows table schema.

Builds an in-memory SQLite database whose tables and columns mirror the osquery
schema (parsed from the osquery specs), then prepares every query in the pack.
SQLite's parser rejects any unknown table, unknown column, or bad syntax, which
is exactly what we want to catch before the workshop. (osquery adds some
constraint requirements SQLite does not model; those are noted in the handbook.)
"""
import json, os, sqlite3, sys, re

HERE = os.path.dirname(os.path.abspath(__file__))
schema = json.load(open(os.path.join(HERE, "osq_schema.json")))
pack = json.load(open(os.path.join(HERE, "bsideslab.conf")))

db = sqlite3.connect(":memory:")
for table, cols in schema.items():
    if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', table):
        continue
    quoted = ", ".join(f'"{c}"' for c in cols)
    try:
        db.execute(f'CREATE TABLE "{table}" ({quoted})')
    except sqlite3.OperationalError:
        pass

fail = 0
for name, spec in pack["schedule"].items():
    q = spec["query"]
    try:
        db.execute("EXPLAIN " + q)      # prepare only; never run
        print(f"OK   {name}")
    except sqlite3.Error as e:
        fail += 1
        print(f"FAIL {name}: {e}")

print(f"\n{len(pack['schedule'])} queries, {fail} invalid")
sys.exit(1 if fail else 0)
