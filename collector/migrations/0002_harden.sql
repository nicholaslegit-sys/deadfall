-- The daily salt leaves D1: D1 Time Travel keeps 7-30 days of restorable history, and a restored salt would let anyone
-- holding the account brute-force the connection hashes back to IP addresses. It now lives in KV, which forgets it.
DROP TABLE salt;
-- What the public GETs serve, rebuilt hourly: one row read per request, and no minute-by-minute view of arrivals.
CREATE TABLE snapshot (name TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID;
-- Running totals that would otherwise need a full COUNT(*).
CREATE TABLE counters (name TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID;
INSERT INTO counters (name, n) SELECT 'signatures', COUNT(*) FROM crashes;
-- Crash reports per connection per day, capped. Deleted with the day, like seen.
CREATE TABLE crashseen (day TEXT NOT NULL, h TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, h)) WITHOUT ROWID;
