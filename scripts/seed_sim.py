#!/usr/bin/env python3
"""Seed a guestbook.db with ~7 days of minute rows (~1M) + hour rollup,
to simulate a NAS that has been running for days."""
import sqlite3, sys, time

path = sys.argv[1]
db = sqlite3.connect(path)
cols = """bucket_ts INTEGER NOT NULL, remote_ip TEXT NOT NULL, prefix TEXT NOT NULL,
country_code TEXT NOT NULL, country TEXT NOT NULL, region TEXT NOT NULL,
city TEXT NOT NULL, isp TEXT NOT NULL, local_port INTEGER NOT NULL,
proto TEXT NOT NULL, class TEXT NOT NULL, public INTEGER NOT NULL,
bytes_up INTEGER NOT NULL DEFAULT 0, bytes_down INTEGER NOT NULL DEFAULT 0,
packets INTEGER NOT NULL DEFAULT 0, conns INTEGER NOT NULL DEFAULT 0,
syns INTEGER NOT NULL DEFAULT 0,
PRIMARY KEY (bucket_ts, remote_ip, local_port, proto, class)"""
for t in ("minute_stats", "hour_stats", "day_stats"):
    db.execute(f"CREATE TABLE IF NOT EXISTS {t} ({cols})")
    db.execute(f"CREATE INDEX IF NOT EXISTS idx_{t}_ts ON {t}(bucket_ts)")
    db.execute(f"CREATE INDEX IF NOT EXISTS idx_{t}_ip ON {t}(remote_ip, bucket_ts)")

now = int(time.time())
now -= now % 60
ips = [f"45.{i}.10.87" for i in range(100)]
rows = []
for m in range(7 * 24 * 60):
    ts = now - m * 60
    for ip in ips:
        rows.append((ts, ip, ip.rsplit(".", 1)[0] + ".0/24", "NL", "荷兰", "", "阿姆斯特丹",
                     "ISP", 443, "tcp", "outbound", 1, 1000, 2000, 10, 1, 0))
    if len(rows) >= 50000:
        db.executemany("INSERT OR IGNORE INTO minute_stats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        rows.clear()
db.executemany("INSERT OR IGNORE INTO minute_stats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)

rows = []
for h in range(7 * 24):
    ts = now - h * 3600
    ts -= ts % 3600
    for ip in ips:
        rows.append((ts, ip, ip.rsplit(".", 1)[0] + ".0/24", "NL", "荷兰", "", "阿姆斯特丹",
                     "ISP", 443, "tcp", "outbound", 1, 60000, 120000, 600, 60, 0))
db.executemany("INSERT OR IGNORE INTO hour_stats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
db.commit()
print("seeded", path)
