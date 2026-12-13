-- Anonymous IDs, only as hashes, and the day each was made: a Mac gets one when it turns sharing on, and it lasts a year.
CREATE TABLE installs (h TEXT PRIMARY KEY, since TEXT NOT NULL) WITHOUT ROWID;
-- Capped daily allowances by salted hash: new IDs per connection and in all, Macs counted per connection. Deleted with the day.
CREATE TABLE quota (day TEXT NOT NULL, h TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, h)) WITHOUT ROWID;
