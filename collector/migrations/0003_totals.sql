-- Days older than the 90 the map shows are folded into one row per country and kind, so the daily table stops growing.
CREATE TABLE totals (country TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (country, kind)) WITHOUT ROWID;
