-- The crash to drop when the table is full: least reported, then longest quiet. Without this, finding it reads every row.
CREATE INDEX crashes_evict ON crashes (n, last, first);
