"""SQLite state, one writer.

The database lives on GlusterFS (a bind mount), a FUSE
filesystem. Two rules follow and are not negotiable:

* ``journal_mode=TRUNCATE``, never WAL. WAL needs a shared-memory file that network
  filesystems do not reliably support; the corruption it causes shows up weeks later.
* Exactly one process writes. The swarm service runs one replica with
  ``update_config.order: stop-first``; inside the process every statement goes through
  one connection guarded by one lock.

Retention keeps the file small (<500 MB): raw results 35 days, evidence 90 days, raw
metrics 35 days, hourly rollups 400 days, daily rollups and metric dailies forever.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .model import Result, iso, utcnow

log = logging.getLogger(__name__)

SCHEMA_VERSION = 1

# Nightly retention works in short transactions so the event loop, which needs the store
# lock for every result it saves, never waits long (see Store.rollup_and_prune).
PRUNE_BATCH = 2000      # rows per DELETE transaction (at most; shrinks when slow)
VACUUM_STEP = 256       # pages per incremental_vacuum step (1 MiB, at most)
VACUUM_MAX_PAGES = 25600  # pages returned to the file per night (100 MiB); the rest is reused
PRUNE_PAUSE_S = 0.05    # lock released at least this long between steps
STEP_TARGET_S = 1.0     # a nightly step should hold the store lock about this long
ROLLUP_CHUNK = 64       # probes per rollup write transaction (at most)
ROLLUP_SETTLE = dt.timedelta(minutes=15)  # a day counts as complete this long after it ends
CACHE_KIB = 16384       # SQLite page cache: index pages the nightly revisits stay in memory

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS results (
  id INTEGER PRIMARY KEY,
  probe_id TEXT NOT NULL, check_id TEXT NOT NULL, target_id TEXT NOT NULL, via TEXT NOT NULL,
  status TEXT NOT NULL, warn INTEGER NOT NULL DEFAULT 0,
  started_at TEXT NOT NULL, duration_ms REAL, summary TEXT,
  outcomes TEXT, calls TEXT, config_sha TEXT
);
CREATE INDEX IF NOT EXISTS results_probe_ts ON results(probe_id, started_at);
CREATE INDEX IF NOT EXISTS results_target_ts ON results(target_id, started_at);
CREATE INDEX IF NOT EXISTS results_ts ON results(started_at);

CREATE TABLE IF NOT EXISTS evidence (result_id INTEGER PRIMARY KEY, created_at TEXT, body TEXT);

CREATE TABLE IF NOT EXISTS metrics (
  probe_id TEXT NOT NULL, path TEXT NOT NULL, ts TEXT NOT NULL, value REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS metrics_probe_path_ts ON metrics(probe_id, path, ts);

CREATE TABLE IF NOT EXISTS metric_daily (
  probe_id TEXT NOT NULL, path TEXT NOT NULL, day TEXT NOT NULL,
  last REAL, min REAL, max REAL, n INTEGER,
  PRIMARY KEY (probe_id, path, day)
);

CREATE TABLE IF NOT EXISTS probe_state (
  probe_id TEXT PRIMARY KEY, check_id TEXT, target_id TEXT, via TEXT,
  state TEXT NOT NULL DEFAULT 'UNKNOWN', since TEXT,
  consecutive_fail INTEGER NOT NULL DEFAULT 0, consecutive_ok INTEGER NOT NULL DEFAULT 0,
  last_status TEXT, last_result_id INTEGER, last_run_at TEXT, last_ok_at TEXT,
  first_fail_at TEXT, transitions TEXT NOT NULL DEFAULT '[]', warn INTEGER NOT NULL DEFAULT 0,
  unknown_since TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,              -- stable marker, e.g. target id + open timestamp
  target_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT,
  opened_at TEXT NOT NULL, closed_at TEXT,
  failing TEXT NOT NULL DEFAULT '[]',   -- probe ids currently failing in this incident
  blocked TEXT NOT NULL DEFAULT '[]',   -- descendant targets suppressed by this incident
  issue_number INTEGER, acked_by TEXT, acked_at TEXT,
  last_notified_at TEXT, escalated_at TEXT, private INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS incidents_open ON incidents(closed_at, target_id);

CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY,
  created_at TEXT NOT NULL, channel TEXT NOT NULL, event TEXT NOT NULL,
  incident_id INTEGER, recipients TEXT NOT NULL DEFAULT '[]', payload TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT NOT NULL,
  sent_at TEXT, reply TEXT, dead INTEGER NOT NULL DEFAULT 0, dry_run INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox(sent_at, dead, next_attempt_at);

CREATE TABLE IF NOT EXISTS silences (
  id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, check_id TEXT,
  reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, until TEXT NOT NULL
);
-- A paused check is not run at all (a silence only holds back its alerts).
CREATE TABLE IF NOT EXISTS pauses (
  id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, check_id TEXT,
  reason TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, until TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_runs (
  id INTEGER PRIMARY KEY, job TEXT NOT NULL, task_id TEXT,
  scheduled_at TEXT, started_at TEXT, finished_at TEXT, node TEXT,
  state TEXT, exit_code INTEGER, markers TEXT, log_tail TEXT, source TEXT,
  UNIQUE (job, task_id)
);
CREATE INDEX IF NOT EXISTS job_runs_job_ts ON job_runs(job, started_at);

CREATE TABLE IF NOT EXISTS rollup_hourly (
  probe_id TEXT NOT NULL, hour TEXT NOT NULL, n INTEGER, ok INTEGER, failed INTEGER,
  unknown INTEGER, p50_ms REAL, PRIMARY KEY (probe_id, hour)
);
CREATE TABLE IF NOT EXISTS rollup_daily (
  probe_id TEXT NOT NULL, day TEXT NOT NULL, n INTEGER, ok INTEGER, failed INTEGER,
  unknown INTEGER, p50_ms REAL, PRIMARY KEY (probe_id, day)
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, who TEXT NOT NULL, action TEXT NOT NULL, detail TEXT
);
"""


class Store:
    """Thread-safe single-connection SQLite store with async wrappers."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None,
                                   timeout=30)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=TRUNCATE")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA auto_vacuum=INCREMENTAL")
            self._db.execute(f"PRAGMA cache_size=-{CACHE_KIB}")
            self._db.executescript(SCHEMA)
            self.set_meta("schema_version", str(SCHEMA_VERSION))

    @classmethod
    def open_readonly(cls, path: Path | str) -> Store:
        """A read-only handle for a second process (``docker exec``): no schema or meta
        writes, so it can never become a second writer on the Gluster file."""
        self = cls.__new__(cls)
        self.path = str(path)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False,
                                   isolation_level=None, timeout=30)
        self._db.row_factory = sqlite3.Row
        return self

    # ------------------------------------------------------------------ primitives
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, tuple(params))

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def transaction(self) -> _Tx:
        """``with store.transaction() as db:`` -- state change and outbox rows commit together."""
        return _Tx(self)

    async def arun(self, fn: Any, *args: Any) -> Any:
        return await asyncio.to_thread(fn, *args)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------------ meta
    def set_meta(self, key: str, value: str) -> None:
        self.execute("INSERT INTO meta(key,value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.one("SELECT value FROM meta WHERE key=?", (key,))
        return row["value"] if row else default

    # ------------------------------------------------------------------ results
    def save_result(self, r: Result, probe_id: str, via: str, config_sha: str = "") -> int:
        with self.transaction() as db:
            cur = db.execute(
                "INSERT INTO results(probe_id,check_id,target_id,via,status,warn,started_at,"
                "duration_ms,summary,outcomes,calls,config_sha) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (probe_id, r.check_id, r.target_id, via, r.status, int(r.warn),
                 iso(r.started_at), r.duration_ms, r.summary,
                 json.dumps([_slots(o) for o in r.outcomes]),
                 json.dumps([_slots(c) for c in r.calls]), config_sha))
            rid = cur.lastrowid
            ts = iso(r.started_at)
            for path, value in r.metrics.items():
                db.execute("INSERT INTO metrics(probe_id,path,ts,value) VALUES(?,?,?,?)",
                           (probe_id, path, ts, value))
                day = ts[:10]
                db.execute(
                    "INSERT INTO metric_daily(probe_id,path,day,last,min,max,n) "
                    "VALUES(?,?,?,?,?,?,1) "
                    "ON CONFLICT(probe_id,path,day) DO UPDATE SET last=excluded.last, "
                    "min=MIN(min,excluded.min), max=MAX(max,excluded.max), n=n+1",
                    (probe_id, path, day, value, value, value))
            if r.evidence and r.status != "ok":
                db.execute("INSERT OR REPLACE INTO evidence(result_id,created_at,body) "
                           "VALUES(?,?,?)", (rid, ts, r.evidence[:65536]))
        return int(rid)

    def baseline(self, probe_id: str, path: str, window_s: float,
                 before: dt.datetime | None = None) -> list[float]:
        """Previous numeric values for ``path``, oldest first, excluding ``before`` onwards."""
        end = before or utcnow()
        start = end - dt.timedelta(seconds=window_s)
        if window_s <= 35 * 86400:
            rows = self.query(
                "SELECT value FROM metrics WHERE probe_id=? AND path=? AND ts>=? AND ts<? "
                "ORDER BY ts", (probe_id, path, iso(start), iso(end)))
        else:
            rows = self.query(
                "SELECT last AS value FROM metric_daily WHERE probe_id=? AND path=? AND day>=? "
                "AND day<? ORDER BY day", (probe_id, path, iso(start)[:10], iso(end)[:10]))
        return [float(r["value"]) for r in rows]

    def last_results(self, probe_id: str, n: int = 20) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM results WHERE probe_id=? ORDER BY started_at DESC "
                          "LIMIT ?", (probe_id, n))

    def audit(self, who: str, action: str, detail: str = "") -> None:
        self.execute("INSERT INTO audit(ts,who,action,detail) VALUES(?,?,?,?)",
                     (iso(), who, action, detail))

    # ------------------------------------------------------------------ maintenance
    def rollup_and_prune(self, now: dt.datetime | None = None,
                         since: dt.datetime | None = None, batch: int = PRUNE_BATCH,
                         pause: float = PRUNE_PAUSE_S) -> dict[str, int]:
        """Nightly rollups, then retention, in steps that each hold the store lock for
        about ``STEP_TARGET_S`` and then let go at least as long as they held it.

        The event loop takes the same lock for every result it saves and for ``/livez``.
        2026-12-17..20: one transaction per night stalled it past the health check. #61
        and #63 split the work into short transactions, but on Gluster a "short" one was
        not short: an hourly rollup replaced ~880 rows that sit on ~880 different index
        pages (several MB journalled and written with synchronous=FULL), a 2000-row delete
        touched a page per probe, and with a 50 ms pause between them the loop held the
        lock only in the gaps. /livez took 1-8 s and the health check killed core every
        ~23 minutes (sampled 2026-12-20 20:47 UTC). Now:

        * rollups read the raw results a slice at a time and write by probe, a whole day
          per write, so a probe's 24 hourly rows share their index page;
        * every step is sized by how long the last one held the lock (``_Pacer``) and is
          followed by a pause at least as long, so the loop gets the lock at least half
          the time;
        * days that are complete are recorded (meta ``rollup_span``), so a killed run
          resumes where it stopped instead of starting over at the oldest missed night.

        Rollups cover whole UTC days from ``since`` (the night before the last completed
        one, so nights that were missed are caught up) or two days back, whichever is
        earlier, through today.
        """
        now = now or utcnow()
        cutoff_raw = iso(now - dt.timedelta(days=35))
        cutoff_ev = iso(now - dt.timedelta(days=90))
        cutoff_hour = iso(now - dt.timedelta(days=400))
        first = min(now - dt.timedelta(days=2), since or now)
        first = max(first, now - dt.timedelta(days=34))  # older raw rows may be pruned
        day = self._rollup_resume(first.date())
        base = self._rollup_base(first.date())
        read = _Pacer(60, pause, lo=5, hi=60)          # minutes of results per read
        write = _Pacer(ROLLUP_CHUNK, pause, lo=4, hi=ROLLUP_CHUNK)  # probes per write
        while day <= now.date():
            started = time.monotonic()
            rows = self._rollup_day(day, now, read, write)
            if dt.datetime.combine(day + dt.timedelta(days=1), dt.time(),
                                   tzinfo=dt.UTC) + ROLLUP_SETTLE <= now:
                self.set_meta("rollup_span", f"{base.isoformat()}/{day.isoformat()}")
            log.info("rollup %s: %d hourly rows (%.1fs, longest lock %.2fs)", day, rows,
                     time.monotonic() - started, max(read.longest, write.longest))
            day += dt.timedelta(days=1)
        stats = {
            "results": self._delete_batched(
                "DELETE FROM results WHERE rowid IN (SELECT rowid FROM results "
                "INDEXED BY results_ts WHERE started_at < ? LIMIT ?)", (cutoff_raw,),
                batch, pause),
            # metrics and evidence have no index on their time column, and a plain
            # DELETE ... WHERE ts < ? read the whole table under the store lock every
            # night (~25 s while deleting nothing, 2026-12). Rows arrive in time order, so
            # only rowids below the first one still kept can go; the time test stays, so a
            # late straggler waits for a later night instead of being lost.
            "metrics": self._delete_batched(
                "DELETE FROM metrics WHERE rowid IN (SELECT rowid FROM metrics WHERE "
                "rowid < ? AND ts < ? ORDER BY rowid LIMIT ?)",
                (self._first_kept("metrics", "rowid", "ts", cutoff_raw), cutoff_raw),
                batch, pause),
            "evidence": self._delete_batched(
                "DELETE FROM evidence WHERE result_id IN (SELECT result_id FROM evidence "
                "WHERE result_id < ? AND created_at < ? ORDER BY result_id LIMIT ?)",
                (self._first_kept("evidence", "result_id", "created_at", cutoff_ev),
                 cutoff_ev), batch, pause),
            "rollup_hourly": self._delete_batched(
                "DELETE FROM rollup_hourly WHERE rowid IN (SELECT rowid FROM rollup_hourly "
                "WHERE hour < ? LIMIT ?)", (cutoff_hour[:13],), batch, pause),
        }
        # Give freed pages back to the file a few at a time, and at most VACUUM_MAX_PAGES
        # a night: one incremental_vacuum moves every free page in a single write
        # transaction, and free pages left over are simply reused by new rows.
        vac = _Pacer(VACUUM_STEP, pause, lo=16, hi=VACUUM_STEP)
        returned = 0

        def vacuum(pages: int) -> int:
            with self._lock:
                free = self._db.execute("PRAGMA freelist_count").fetchone()[0]
                if free:
                    self._db.execute(f"PRAGMA incremental_vacuum({pages})").fetchall()
            return min(free, pages)

        while returned < VACUUM_MAX_PAGES:
            n = vac.step(vacuum)
            if not n:
                break
            returned += n
        log.info("prune: %s, %d pages returned (longest lock %.2fs)", stats, returned,
                 vac.longest)
        return stats

    def _rollup_base(self, first: dt.date) -> dt.date:
        span = _span(self.get_meta("rollup_span"))
        if span and span[0] <= first <= span[1] + dt.timedelta(days=1):
            return span[0]
        return first

    def _rollup_resume(self, first: dt.date) -> dt.date:
        """The first day still to roll up: past the complete days already recorded, when
        those reach back to ``first``; else ``first`` itself."""
        span = _span(self.get_meta("rollup_span"))
        if span and span[0] <= first <= span[1] + dt.timedelta(days=1):
            return max(first, span[1] + dt.timedelta(days=1))
        return first

    def _rollup_day(self, day: dt.date, now: dt.datetime, read: _Pacer,
                    write: _Pacer) -> int:
        """Roll up one UTC day: read its results in slices, add them up here, write the
        hourly and daily rows by probe. Returns the number of hourly rows written."""
        agg: dict[tuple[str, str], list[float]] = {}  # n, ok, failed, unknown, ms sum, ms n
        t = dt.datetime.combine(day, dt.time(), tzinfo=dt.UTC)
        day_end = t + dt.timedelta(days=1)
        while t < day_end and t <= now:
            def slice_(minutes: int, t: dt.datetime = t) -> dt.datetime:
                stop = min(t + dt.timedelta(minutes=minutes), day_end)
                with self._lock:
                    rows = self._db.execute(
                        "SELECT probe_id, status, duration_ms, started_at FROM results "
                        "INDEXED BY results_ts WHERE started_at >= ? AND started_at < ?",
                        (iso(t), iso(stop))).fetchall()
                for probe, status, ms, at in rows:
                    a = agg.setdefault((probe, at[:13]), [0, 0, 0, 0, 0.0, 0])
                    a[0] += 1
                    if status in ("ok", "failed", "unknown"):
                        a[("ok", "failed", "unknown").index(status) + 1] += 1
                    if ms is not None:
                        a[4] += ms
                        a[5] += 1
                return stop

            t = read.step(slice_)
        probes = sorted({p for p, _ in agg})
        hours = sorted(agg)
        i = 0
        while i < len(probes):
            def put(size: int, i: int = i) -> int:
                chunk = set(probes[i:i + size])
                hourly = [(p, h, int(a[0]), int(a[1]), int(a[2]), int(a[3]),
                           a[4] / a[5] if a[5] else None)
                          for (p, h) in hours if p in chunk for a in (agg[(p, h)],)]
                daily = []
                for p in sorted(chunk):
                    mine = [r for r in hourly if r[0] == p]
                    timed = [r for r in mine if r[6] is not None]
                    n = sum(r[2] for r in mine)
                    # as SUM(p50_ms * n) / SUM(n) over the hourly rows did
                    p50 = sum(r[6] * r[2] for r in timed) / n if timed and n else None
                    daily.append((p, day.isoformat(), n, sum(r[3] for r in mine),
                                  sum(r[4] for r in mine), sum(r[5] for r in mine), p50))
                with self.transaction() as db:
                    db.executemany("INSERT OR REPLACE INTO rollup_hourly(probe_id,hour,n,ok,"
                                   "failed,unknown,p50_ms) VALUES(?,?,?,?,?,?,?)", hourly)
                    db.executemany("INSERT OR REPLACE INTO rollup_daily(probe_id,day,n,ok,"
                                   "failed,unknown,p50_ms) VALUES(?,?,?,?,?,?,?)", daily)
                return i + len(chunk)

            i = write.step(put)
        return len(hours)

    def _first_kept(self, table: str, key: str, ts: str, cutoff: str) -> int:
        """The first ``key`` whose row is not older than ``cutoff``, by binary search over
        the key (rows arrive in time order). A scan to it read every old row under the
        lock: ~700k metrics rows after four missed nights. A late straggler can sit on
        either side; the delete still tests the time, so it is never removed early."""
        def at(k: int) -> str | None:
            with self._lock:
                row = self._db.execute(f"SELECT {ts} FROM {table} WHERE {key} >= ? "
                                       f"ORDER BY {key} LIMIT 1", (k,)).fetchone()
            return None if row is None else row[0]

        with self._lock:
            lo, hi = self._db.execute(f"SELECT MIN({key}), MAX({key}) FROM {table}").fetchone()
        if lo is None:
            return 0
        hi += 1
        while lo < hi:
            mid = (lo + hi) // 2
            t = at(mid)
            if t is None or t >= cutoff:
                hi = mid
            else:
                lo = mid + 1
        return int(lo)

    def _delete_batched(self, sql: str, params: tuple[Any, ...], batch: int,
                        pause: float) -> int:
        """Run ``sql`` (which ends in ``LIMIT ?``) in transactions of at most ``batch``
        rows, fewer when a batch holds the lock too long, with a pause after each at least
        as long as the batch held it, until a pass deletes fewer than it asked for."""
        total = 0
        pacer = _Pacer(batch, pause, lo=max(1, batch // 32), hi=batch)
        while True:
            asked = pacer.size

            def one(size: int) -> int:
                with self.transaction() as db:
                    return db.execute(sql, (*params, size)).rowcount

            n = pacer.step(one)
            total += n
            if n < asked:
                return total

    def backup_to(self, dest: Path, scratch: Path | None = None,
                  copy_rate: float | None = None) -> dict[str, Any]:
        """Online backup (sqlite3 backup API) plus a manifest of what was copied.

        With ``scratch`` (a directory on local disk) the snapshot is taken there, which is
        the only part that holds the store lock, and checked there; only then is it copied
        to ``dest``. On GlusterFS writing 900 MB takes about 80 s against 1.5 s on local
        disk (2026-11-23), and every thread and the event loop wait for the lock meanwhile.
        ``copy_rate`` (bytes/s) paces that copy, see :func:`copy_paced`.
        """
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_suffix(dest.suffix + ".part")
        stage = Path(scratch) / part.name if scratch else part
        stage.parent.mkdir(parents=True, exist_ok=True)
        stage.unlink(missing_ok=True)  # left over from a run that was killed
        try:
            with self._lock:
                out = sqlite3.connect(str(stage))
                self._db.backup(out)
                out.close()
            chk = sqlite3.connect(str(stage))
            integrity = chk.execute("PRAGMA integrity_check").fetchone()[0]
            counts = {t: chk.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                      for t in ("results", "incidents", "job_runs", "rollup_daily")}
            chk.close()
            if stage != part:
                copy_paced(stage, part, copy_rate)
            part.replace(dest)
        finally:
            if stage != part:
                stage.unlink(missing_ok=True)
        return {"file": dest.name, "integrity": integrity, "counts": counts, "at": iso()}


def copy_paced(src: Path, dst: Path, rate: float | None = None,
               chunk: int = 4 << 20) -> None:
    """Copy ``src`` to ``dst`` in chunks, each written through with fsync, and with
    ``rate`` (bytes/s) no faster than that.

    On the replica-3 GlusterFS volume an unpaced stream runs at ~11 MB/s and, while it
    runs, a 4 KB write with fsync anywhere on the volume takes ~1.1 s instead of ~15 ms
    (measured on tgx1, 2026-12-04). Core's own SQLite commits run on the event loop, so
    copying the 1.6 GB backup starved /livez for minutes and the health check killed
    core twice. Paced at 4 MB/s in fsynced chunks the same small write took 15-45 ms.
    """
    started = time.monotonic()
    done = 0
    with src.open("rb") as fi, dst.open("wb") as fo:
        while data := fi.read(chunk):
            fo.write(data)
            fo.flush()
            os.fsync(fo.fileno())
            done += len(data)
            if rate:
                ahead = done / rate - (time.monotonic() - started)
                if ahead > 0:
                    time.sleep(ahead)


def _span(value: str | None) -> tuple[dt.date, dt.date] | None:
    """``rollup_span`` meta: ``<first>/<last>`` complete days rolled up without a gap."""
    try:
        a, b = (value or "").split("/")
        return dt.date.fromisoformat(a), dt.date.fromisoformat(b)
    except ValueError:
        return None


class _Pacer:
    """Sizes the nightly's steps by how long the last one held the store lock.

    A step that held it longer than ``target`` halves the size (down to ``lo``); one
    that took under a quarter of it doubles the size (up to ``hi``). After each step
    the lock stays free for at least as long as the step held it (and at least
    ``pause``), so the event loop has it at least half the time. ``pause=0`` (tests)
    does not sleep."""

    def __init__(self, size: int, pause: float, lo: int, hi: int,
                 target: float = STEP_TARGET_S) -> None:
        self.size, self.pause, self.lo, self.hi, self.target = size, pause, lo, hi, target
        self.longest = 0.0

    def step(self, fn: Any) -> Any:
        started = time.monotonic()
        out = fn(self.size)
        held = time.monotonic() - started
        self.longest = max(self.longest, held)
        if held > self.target:
            self.size = max(self.lo, self.size // 2)
        elif held < self.target / 4:
            self.size = min(self.hi, self.size * 2)
        if self.pause:
            time.sleep(max(self.pause, held))
        return out


class _Tx:
    """BEGIN IMMEDIATE ... COMMIT under the store lock.

    Both ends can fail with "database is locked" once the busy timeout runs out (another
    process reading the file, 2026-12-05). Neither may leave anything behind: a failed
    BEGIN must release the lock (``__exit__`` does not run when ``__enter__`` raises, and
    worker threads would then wait on it forever), and a failed COMMIT leaves SQLite's
    transaction open, so it is rolled back; otherwise every later BEGIN fails with
    "cannot start a transaction within a transaction".
    """

    def __init__(self, store: Store) -> None:
        self.store = store

    def __enter__(self) -> sqlite3.Connection:
        self.store._lock.acquire()
        try:
            self.store._db.execute("BEGIN IMMEDIATE")
        except BaseException:
            self.store._lock.release()
            raise
        return self.store._db

    def __exit__(self, exc_type: Any, *exc: Any) -> None:
        db = self.store._db
        try:
            if exc_type is None:
                try:
                    db.execute("COMMIT")
                except BaseException:
                    self._rollback()
                    raise
            else:
                self._rollback()
        finally:
            self.store._lock.release()

    def _rollback(self) -> None:
        db = self.store._db
        if db.in_transaction:  # some errors already ended it; ROLLBACK would then raise
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                log.warning("rollback after a failed transaction failed", exc_info=True)


def _slots(obj: Any) -> dict[str, Any]:
    if hasattr(obj, "__dataclass_fields__"):
        return {k: getattr(obj, k) for k in obj.__dataclass_fields__}
    return dict(obj)
