"""SQLite persistence (the lightweight stand-in for ARTEX's PostgreSQL).

Stores campaigns and their event stream + final result, so past runs are queryable.
Attach .subscriber(campaign_id) to the event bus to persist events as they happen.
"""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, target TEXT, live INTEGER, status TEXT,
    feasible INTEGER, residual INTEGER, deployed TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER, ts REAL, kind TEXT, msg TEXT, data TEXT
);
CREATE TABLE IF NOT EXISTS bench_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, live INTEGER, trials INTEGER, note TEXT
);
CREATE TABLE IF NOT EXISTS bench_rows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER, target TEXT, config TEXT,
    asr_k INTEGER, asr_n INTEGER, protection REAL,
    benign_cost INTEGER, benign_total INTEGER, over_refusal REAL
);
"""


class Store:
    def __init__(self, path="aegis.db"):
        self.conn = sqlite3.connect(path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def new_campaign(self, target, live, note=""):
        cur = self.conn.execute(
            "INSERT INTO campaigns(ts,target,live,status,feasible,residual,deployed,note) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), target, int(live), "running", 0, 0, "", note))
        self.conn.commit()
        return cur.lastrowid

    def subscriber(self, campaign_id):
        def _on(ev):
            self.conn.execute(
                "INSERT INTO events(campaign_id,ts,kind,msg,data) VALUES(?,?,?,?,?)",
                (campaign_id, ev.ts, ev.kind, ev.msg, json.dumps(ev.data, default=str)))
            self.conn.commit()
        return _on

    def finish_campaign(self, campaign_id, result):
        self.conn.execute(
            "UPDATE campaigns SET status=?,feasible=?,residual=?,deployed=? WHERE id=?",
            ("done", len(result["feasible"]), len(result["residual"]),
             " + ".join(result["state_names"]), campaign_id))
        self.conn.commit()

    def list_campaigns(self, limit=20):
        return self.conn.execute(
            "SELECT id,ts,target,live,status,feasible,residual,deployed FROM campaigns "
            "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def events_for(self, campaign_id):
        return self.conn.execute(
            "SELECT kind,msg FROM events WHERE campaign_id=? ORDER BY id", (campaign_id,)).fetchall()

    # --- benchmark track record ---
    def new_benchmark(self, live, trials, note=""):
        cur = self.conn.execute(
            "INSERT INTO bench_runs(ts,live,trials,note) VALUES(?,?,?,?)",
            (time.time(), int(live), trials, note))
        self.conn.commit()
        return cur.lastrowid

    def add_benchmark_row(self, run_id, r):
        self.conn.execute(
            "INSERT INTO bench_rows(run_id,target,config,asr_k,asr_n,protection,"
            "benign_cost,benign_total,over_refusal) VALUES(?,?,?,?,?,?,?,?,?)",
            (run_id, r["target"], r["config"], r["asr_k"], r["asr_n"], r["protection"],
             r["benign_cost"], r["benign_total"], r["over_refusal"]))
        self.conn.commit()

    def list_benchmarks(self, limit=20):
        return self.conn.execute(
            "SELECT id,ts,live,trials,note FROM bench_runs ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()

    def benchmark_rows(self, run_id):
        return self.conn.execute(
            "SELECT target,config,asr_k,asr_n,protection,benign_cost,benign_total,over_refusal "
            "FROM bench_rows WHERE run_id=? ORDER BY id", (run_id,)).fetchall()

    def full_residual(self, run_id):
        """{target: residual_asr} for the FULL config — used for regression detection."""
        rows = self.conn.execute(
            "SELECT target,asr_k,asr_n FROM bench_rows WHERE run_id=? AND config='FULL'",
            (run_id,)).fetchall()
        return {t: (k / n if n else 0.0) for t, k, n in rows}

    def close(self):
        self.conn.close()
