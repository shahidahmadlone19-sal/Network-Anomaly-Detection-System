import sqlite3, os
DB_PATH=os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "nids.db")
def connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c=sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory=sqlite3.Row
    return c
def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
        src_ip TEXT, dst_ip TEXT, category TEXT, severity TEXT,
        score INTEGER, description TEXT, source TEXT)""")
def add_alert(a):
    with connect() as c:
        c.execute("INSERT INTO alerts(timestamp,src_ip,dst_ip,category,severity,score,description,source) VALUES(?,?,?,?,?,?,?,?)",
        (a["timestamp"],a["src_ip"],a["dst_ip"],a["category"],a["severity"],a["score"],a["description"],a["source"]))
def get_alerts(limit=200):
    with connect() as c:
        rows=c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
        return [dict(r) for r in rows]
def get_summary():
    with connect() as c:
        total=c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        high=c.execute("SELECT COUNT(*) FROM alerts WHERE severity='High'").fetchone()[0]
        medium=c.execute("SELECT COUNT(*) FROM alerts WHERE severity='Medium'").fetchone()[0]
        low=c.execute("SELECT COUNT(*) FROM alerts WHERE severity='Low'").fetchone()[0]
    return {"total_alerts":total,"high":high,"medium":medium,"low":low}
def clear_alerts():
    with connect() as c: c.execute("DELETE FROM alerts")
