import os
import shlex
import sqlite3
import subprocess
from flask import request


def helper_a(x):
    """Unrelated helper that does some formatting work."""
    parts = []
    for i in range(10):
        parts.append(str(i) + x)
    return ",".join(parts)


def helper_b(items):
    total = 0
    for it in items:
        total += len(it)
        if total > 100:
            break
    return total


def helper_c(d):
    out = {}
    for k, v in d.items():
        out[k] = v
    return out


def helper_d(name):
    greeting = "hello " + name
    return greeting.upper()


def run_ping(host):
    cmd = "ping -c 1 " + host
    return subprocess.check_output(cmd, shell=True)


def ping_view():
    target = request.args.get("host")
    cleaned = target.strip()
    return run_ping(cleaned)


def safe_view():
    target = request.args.get("host")
    q = shlex.quote(target)
    return subprocess.check_output("ping " + q, shell=True)


def lookup(conn, uid):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + uid)
    cur.execute("SELECT 1")
    return cur.fetchall()


def const_call():
    return subprocess.run(["ls", "-l"])


def helper_e(a, b):
    return a * b + 1


def helper_f(rows):
    return [r for r in rows if r]


class Report:
    """Aggregates rows and renders a plain-text summary for the admin pages."""

    def __init__(self, rows, title="Report"):
        self.rows = list(rows)
        self.title = title
        self.cache = {}

    def total(self, key):
        if key in self.cache:
            return self.cache[key]
        value = sum(r.get(key, 0) for r in self.rows)
        self.cache[key] = value
        return value

    def average(self, key):
        if not self.rows:
            return 0.0
        return self.total(key) / len(self.rows)

    def top(self, key, n=3):
        ordered = sorted(self.rows, key=lambda r: r.get(key, 0), reverse=True)
        return ordered[:n]

    def render(self):
        lines = [self.title, "=" * len(self.title)]
        for row in self.rows:
            fields = ", ".join(f"{k}={v}" for k, v in sorted(row.items()))
            lines.append(fields)
        lines.append("rows: %d" % len(self.rows))
        return "\n".join(lines)


def paginate(items, page, per_page=20):
    start = (page - 1) * per_page
    end = start + per_page
    return items[start:end], len(items) > end


def merge_dicts(*dicts):
    merged = {}
    for d in dicts:
        for key, value in d.items():
            if key in merged and isinstance(value, list):
                merged[key] = merged[key] + value
            else:
                merged[key] = value
    return merged
