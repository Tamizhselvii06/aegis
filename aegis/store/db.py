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

    def close(self):
        self.conn.close()
