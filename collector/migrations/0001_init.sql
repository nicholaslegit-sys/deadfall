-- Daily tallies: the only thing kept from a threat-count report.
CREATE TABLE daily (day TEXT NOT NULL, country TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL,
                    PRIMARY KEY (day, country, kind)) WITHOUT ROWID;
-- One random salt per UTC day, deleted when the day ends.
CREATE TABLE salt (day TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
-- Salted connection hashes that already reported today, so a Mac counts once. Deleted with the salt.
CREATE TABLE seen (day TEXT NOT NULL, h TEXT NOT NULL, PRIMARY KEY (day, h)) WITHOUT ROWID;
-- Crash reports grouped by where they happened. sample is the latest stripped report, as sent.
CREATE TABLE crashes (sig TEXT PRIMARY KEY, first TEXT NOT NULL, last TEXT NOT NULL, n INTEGER NOT NULL,
                      app TEXT NOT NULL, sample TEXT NOT NULL) WITHOUT ROWID;
