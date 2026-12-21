"""The SQLite store, plus the backup and restore-verify commands built on it.

The store is the one piece whose bugs show up weeks later (a baseline that quietly
includes the current run, a retention rule that eats the rollups), so these tests use
fixed clocks and check the rows themselves.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time

import pytest

from tgx_monitor import backup as B
from tgx_monitor.cli import main
from tgx_monitor.model import Call, Outcome, Result, iso
from tgx_monitor.store import Store

NOW = dt.datetime(2026, 11, 11, 12, 0, tzinfo=dt.UTC)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "data" / "monitor.db")
    yield s
    s.close()


def result(status="ok", at=NOW, metrics=None, evidence="", check="c-1", target="t-1",
           ms=10.0):
    return Result(
        check_id=check, target_id=target, status=status, started_at=at, duration_ms=ms,
        outcomes=[Outcome("status == 200", "ok" if status == "ok" else "failed", "eq 200",
                          "200" if status == "ok" else "500")],
        calls=[Call("GET", "https://example.org/", status=200, ok=True, ms=ms)],
        metrics=metrics or {}, summary=f"{status} run", evidence=evidence)


# ---------------------------------------------------------------- basics
def test_pragmas_and_schema(store):
    assert store.one("PRAGMA journal_mode")["journal_mode"] == "truncate"
    assert store.one("PRAGMA synchronous")["synchronous"] == 2  # FULL
    assert store.get_meta("schema_version") == "1"
    tables = {r["name"] for r in store.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"results", "metrics", "metric_daily", "probe_state", "incidents", "outbox",
            "silences", "job_runs", "rollup_hourly", "rollup_daily", "audit"} <= tables


def test_reopen_keeps_data(tmp_path):
    s = Store(tmp_path / "m.db")
    s.set_meta("k", "v")
    s.close()
    s = Store(tmp_path / "m.db")
    assert s.get_meta("k") == "v" and s.get_meta("absent", "dflt") == "dflt"
    s.close()


def test_save_result_round_trip(store):
    rid = store.save_result(result("failed", evidence="body excerpt"), "c-1@tgx1", "tgx1",
                            config_sha="abc")
    row = store.last_results("c-1@tgx1")[0]
    assert row["id"] == rid and row["via"] == "tgx1" and row["config_sha"] == "abc"
    assert row["started_at"] == "2026-11-11T12:00:00+00:00"
    assert json.loads(row["outcomes"])[0] == {
        "assertion": "status == 200", "status": "failed", "expected": "eq 200",
        "found": "500", "warn_only": False}
    assert json.loads(row["calls"])[0]["url"] == "https://example.org/"
    assert store.one("SELECT body FROM evidence WHERE result_id=?", (rid,))["body"] == \
        "body excerpt"


def test_evidence_kept_only_for_non_ok_and_capped(store):
    rid_ok = store.save_result(result("ok", evidence="x"), "p", "public")
    rid_bad = store.save_result(result("unknown", evidence="y" * 100_000), "p", "public")
    assert store.one("SELECT * FROM evidence WHERE result_id=?", (rid_ok,)) is None
    body = store.one("SELECT body FROM evidence WHERE result_id=?", (rid_bad,))["body"]
    assert len(body) == 65536


def test_last_results_newest_first(store):
    for h in range(3):
        store.save_result(result(at=NOW + dt.timedelta(hours=h)), "p", "public")
    rows = store.last_results("p", n=2)
    assert [r["started_at"][11:13] for r in rows] == ["14", "13"]


def test_transaction_rolls_back_on_error(store):
    with pytest.raises(RuntimeError), store.transaction() as db:
        db.execute("INSERT INTO audit(ts,who,action) VALUES('t','me','x')")
        raise RuntimeError("boom")
    assert store.query("SELECT * FROM audit") == []
    store.audit("marvinm2", "silence", "aopwiki-sparql")
    assert store.one("SELECT who, action FROM audit") == {"who": "marvinm2",
                                                          "action": "silence"}


async def test_arun_runs_in_a_thread(store):
    assert await store.arun(store.get_meta, "schema_version") == "1"


# ---------------------------------------------------------------- metrics and baselines
def test_metrics_and_daily_aggregate(store):
    for h, v in ((1, 10.0), (2, 4.0), (3, 7.0)):
        store.save_result(result(at=NOW.replace(hour=h), metrics={"count": v}), "p", "public")
    day = store.one("SELECT * FROM metric_daily WHERE probe_id='p' AND path='count'")
    assert (day["last"], day["min"], day["max"], day["n"]) == (7.0, 4.0, 10.0, 3)
    assert store.one("SELECT COUNT(*) AS n FROM metrics")["n"] == 3


def test_baseline_window_excludes_current_run(store):
    for d in (10, 6, 3, 1, 0):
        store.save_result(result(at=NOW - dt.timedelta(days=d), metrics={"x": 100.0 - d}),
                          "p", "public")
    vals = store.baseline("p", "x", 7 * 86400, before=NOW)
    assert vals == [94.0, 97.0, 99.0]  # oldest first; day 10 outside, NOW itself excluded
    assert store.baseline("p", "other", 7 * 86400, before=NOW) == []
    assert store.baseline("q", "x", 7 * 86400, before=NOW) == []


def test_long_baseline_uses_daily_values(store):
    for d in (100, 50, 2, 0):
        store.save_result(result(at=NOW - dt.timedelta(days=d), metrics={"x": float(d)}),
                          "p", "public")
    # > 35 days reads metric_daily, whole days before today's.
    assert store.baseline("p", "x", 400 * 86400, before=NOW) == [100.0, 50.0, 2.0]


# ---------------------------------------------------------------- retention
def test_rollup_and_prune(store):
    old = NOW - dt.timedelta(days=40)
    ancient = NOW - dt.timedelta(days=100)
    store.save_result(result("failed", at=ancient, evidence="e"), "p", "public")
    store.save_result(result("failed", at=old, evidence="e", metrics={"x": 1.0}), "p", "public")
    store.execute("INSERT INTO rollup_hourly VALUES('p','2025-09-01T00',1,1,0,0,1.0)")
    recent = NOW - dt.timedelta(hours=3)
    for i, st in enumerate(("ok", "ok", "failed", "unknown")):
        store.save_result(result(st, at=recent + dt.timedelta(minutes=i), ms=10.0 * (i + 1)),
                          "p", "public")
    stats = store.rollup_and_prune(NOW)
    assert stats == {"results": 2, "metrics": 1, "evidence": 1, "rollup_hourly": 1}
    hour = store.one("SELECT * FROM rollup_hourly WHERE hour=?", (recent.isoformat()[:13],))
    assert (hour["n"], hour["ok"], hour["failed"], hour["unknown"]) == (4, 2, 1, 1)
    day = store.one("SELECT * FROM rollup_daily WHERE day='2026-11-11'")
    assert day["n"] == 4
    # Daily metric values survive raw-metric pruning: they are the long baselines.
    assert store.one("SELECT COUNT(*) AS n FROM metric_daily")["n"] == 1
    # Re-running is idempotent for the rollups.
    store.rollup_and_prune(NOW)
    assert store.one("SELECT n FROM rollup_daily WHERE day='2026-11-11'")["n"] == 4


def test_prune_runs_in_short_transactions_and_keeps_what_it_committed(store, monkeypatch):
    # 2026-12-17..20: one prune transaction over a whole day of rows held the store lock
    # past the health check on Gluster; core was killed before COMMIT, every restart tried
    # again, and nothing was ever deleted. Each batch now commits on its own.
    old = NOW - dt.timedelta(days=40)
    with store.transaction() as db:
        for i in range(7):
            db.execute("INSERT INTO results(probe_id,check_id,target_id,via,status,started_at,"
                       "summary) VALUES('p','c','t','public','ok',?,'x')",
                       (iso(old + dt.timedelta(minutes=i)),))
    txs = []
    real = store.transaction
    monkeypatch.setattr(store, "transaction", lambda: txs.append(1) or real())
    deletes = []
    real_delete = store._delete_batched

    def killed_after_two(sql, params, batch, pause):  # a kill after two committed batches
        if not deletes:
            deletes.append(sql)
            for _ in range(2):
                with store.transaction() as db:
                    db.execute(sql, (*params, batch))
            raise KeyboardInterrupt
        return real_delete(sql, params, batch, pause)

    monkeypatch.setattr(store, "_delete_batched", killed_after_two)
    with pytest.raises(KeyboardInterrupt):
        store.rollup_and_prune(NOW, batch=2, pause=0)
    assert store.one("SELECT COUNT(*) AS n FROM results")["n"] == 3  # 4 gone for good
    monkeypatch.setattr(store, "_delete_batched", real_delete)
    txs.clear()
    assert store.rollup_and_prune(NOW, batch=2, pause=0)["results"] == 3
    assert store.one("SELECT COUNT(*) AS n FROM results")["n"] == 0
    # no rollup writes (the rollup days have no results), 2 results batches, then one
    # each for metrics, evidence and rollup_hourly
    assert len(txs) == 2 + 3


def test_rollup_counts_whole_days_and_catches_up_missed_nights(store):
    # The window used to start at now-2d, mid-day, so INSERT OR REPLACE overwrote a
    # finished day with only the part inside the window; and nights that never ran
    # were not rolled up at all (2-day window).
    for d in range(6, 0, -1):
        for h in (0, 6, 23):  # 00:xx is before a nightly at 01:xx
            store.save_result(result(at=dt.datetime(2026, 11, 11 - d, h, 30, tzinfo=dt.UTC)),
                              "p", "public")
    night = dt.datetime(2026, 11, 11, 1, 20, tzinfo=dt.UTC)
    store.rollup_and_prune(night, pause=0)
    days = {r["day"]: r["n"] for r in store.query("SELECT day, n FROM rollup_daily")}
    assert days == {"2026-11-09": 3, "2026-11-10": 3}  # whole days, not 23:30 only
    # Nights of 6, 7, 8 Nov were missed; the last one done was 5 Nov.
    store.rollup_and_prune(night, since=dt.datetime(2026, 11, 4, tzinfo=dt.UTC), pause=0)
    days = {r["day"]: r["n"] for r in store.query("SELECT day, n FROM rollup_daily")}
    assert days == {f"2026-11-{d:02d}": 3 for d in range(5, 11)}


def _sql_rollup(store, day):
    """What the SQL rollup of #63 wrote, as the reference."""
    hourly = {(r["probe_id"], r["hour"]): (r["n"], r["ok"], r["failed"], r["unknown"],
                                          r["p50_ms"])
              for r in store.query(
                  "SELECT probe_id, substr(started_at,1,13) AS hour, COUNT(*) AS n, "
                  "SUM(status='ok') AS ok, SUM(status='failed') AS failed, "
                  "SUM(status='unknown') AS unknown, AVG(duration_ms) AS p50_ms "
                  "FROM results WHERE substr(started_at,1,10)=? GROUP BY 1, 2", (day,))}
    daily = {}
    for (p, _), (n, ok, failed, unknown, ms) in hourly.items():
        d = daily.setdefault(p, [0, 0, 0, 0, None])
        d[0] += n; d[1] += ok; d[2] += failed; d[3] += unknown  # noqa: E702
        if ms is not None:
            d[4] = (d[4] or 0) + ms * n
    return hourly, {p: (d[0], d[1], d[2], d[3], None if d[4] is None else d[4] / d[0])
                    for p, d in daily.items()}


def test_rollup_matches_the_sql_rollup(store):
    # 2026-12-20: the rollup is now added up in Python and written by probe; the numbers
    # must be what the SQL rollup wrote, NULL durations included.
    day = dt.datetime(2026, 11, 10, tzinfo=dt.UTC)
    statuses = ("ok", "failed", "unknown", "ok")
    with store.transaction() as db:
        for i in range(300):
            at = day + dt.timedelta(minutes=7 * i)
            if at.date() != day.date():
                break
            db.execute("INSERT INTO results(probe_id,check_id,target_id,via,status,started_at,"
                       "duration_ms) VALUES(?,'c','t','public',?,?,?)",
                       (f"p{i % 5}", statuses[i % 4], iso(at),
                        None if i % 3 == 0 else float(i)))
    store.rollup_and_prune(dt.datetime(2026, 11, 11, 1, 20, tzinfo=dt.UTC), pause=0)
    hourly, daily = _sql_rollup(store, "2026-11-10")
    got_h = {(r["probe_id"], r["hour"]): (r["n"], r["ok"], r["failed"], r["unknown"],
                                         r["p50_ms"])
             for r in store.query("SELECT * FROM rollup_hourly")}
    got_d = {r["probe_id"]: (r["n"], r["ok"], r["failed"], r["unknown"], r["p50_ms"])
             for r in store.query("SELECT * FROM rollup_daily")}
    assert got_h.keys() == hourly.keys()
    for k, v in hourly.items():
        assert got_h[k][:4] == v[:4]
        assert got_h[k][4] == pytest.approx(v[4])
    assert got_d.keys() == daily.keys()
    for k, v in daily.items():
        assert got_d[k][:4] == v[:4]
        assert got_d[k][4] == pytest.approx(v[4])


def test_rollup_writes_by_probe_a_whole_day_at_a_time(store, monkeypatch):
    # An hourly rollup replaced a row on every probe's index page, every hour: several
    # MB per transaction on Gluster (2026-12-20). Now one write per chunk of probes per day.
    import tgx_monitor.store as St

    monkeypatch.setattr(St, "ROLLUP_CHUNK", 4)
    day = dt.datetime(2026, 11, 10, tzinfo=dt.UTC)
    with store.transaction() as db:
        for h in range(24):
            for p in range(10):
                db.execute("INSERT INTO results(probe_id,check_id,target_id,via,status,"
                           "started_at) VALUES(?,'c','t','public','ok',?)",
                           (f"p{p}", iso(day + dt.timedelta(hours=h, minutes=p))))
    txs = []
    real = store.transaction
    monkeypatch.setattr(store, "transaction", lambda: txs.append(1) or real())
    monkeypatch.setattr(store, "_delete_batched", lambda *a: 0)
    store.rollup_and_prune(dt.datetime(2026, 11, 11, 1, 20, tzinfo=dt.UTC), pause=0)
    assert len(txs) == 3  # 10 probes in chunks of 4; the empty days write nothing
    assert store.one("SELECT COUNT(*) AS n FROM rollup_hourly")["n"] == 240


def test_a_killed_rollup_resumes_after_the_last_complete_day(store, monkeypatch):
    # 2026-12-17..20: every restart rolled up 15 Dec onward again and was killed again
    # before reaching the deletes or the backup. Complete days are now recorded.
    for d in range(10, 15):
        store.save_result(result(at=dt.datetime(2026, 11, d, 6, tzinfo=dt.UTC)), "p", "public")
    night = dt.datetime(2026, 11, 15, 1, 20, tzinfo=dt.UTC)
    since = dt.datetime(2026, 11, 9, tzinfo=dt.UTC)
    real = store._rollup_day
    done = []

    def killed_on_the_13th(day, *a):
        if day == dt.date(2026, 11, 13):
            raise KeyboardInterrupt
        done.append(day)
        return real(day, *a)

    monkeypatch.setattr(store, "_rollup_day", killed_on_the_13th)
    with pytest.raises(KeyboardInterrupt):
        store.rollup_and_prune(night, since=since, pause=0)
    assert store.get_meta("rollup_span") == "2026-11-09/2026-11-12"
    monkeypatch.setattr(store, "_rollup_day", lambda day, *a: done.append(day) or real(day, *a))
    done.clear()
    store.rollup_and_prune(night, since=since, pause=0)
    assert done == [dt.date(2026, 11, 13), dt.date(2026, 11, 14), dt.date(2026, 11, 15)]
    assert store.get_meta("rollup_span") == "2026-11-09/2026-11-14"  # the 15th is not over
    days = {r["day"]: r["n"] for r in store.query("SELECT day, n FROM rollup_daily")}
    assert days == {f"2026-11-{d}": 1 for d in range(10, 15)}
    # A window reaching further back than the span starts over from its own first day.
    done.clear()
    store.rollup_and_prune(night, since=dt.datetime(2026, 11, 5, tzinfo=dt.UTC), pause=0)
    assert done[0] == dt.date(2026, 11, 5)
    assert store.get_meta("rollup_span") == "2026-11-05/2026-11-14"


def test_pacer_shrinks_slow_steps_and_frees_the_lock_as_long_as_it_held_it(monkeypatch):
    from tgx_monitor import store as St

    clock = [0.0]
    slept = []
    monkeypatch.setattr(St.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(St.time, "sleep", lambda s: slept.append(s))
    pacer = St._Pacer(2000, 0.05, lo=62, hi=2000)

    def step(seconds):
        def fn(size):
            clock[0] += seconds
            return size
        return pacer.step(fn)

    assert step(3.0) == 2000 and pacer.size == 1000  # held 3 s: halve
    assert slept[-1] == 3.0                           # and stay off as long
    step(1.5)
    assert pacer.size == 500
    step(0.1)
    assert pacer.size == 1000 and slept[-1] == pytest.approx(0.1)  # fast: grow again
    for _ in range(10):
        step(5.0)
    assert pacer.size == 62                           # never below lo
    assert pacer.longest == pytest.approx(5.0)


def test_failed_commit_leaves_no_open_transaction(store):
    # 2026-12-05: a long read from another process held the file; COMMIT ran out of busy
    # time, the transaction stayed open, and every later write failed with "cannot start
    # a transaction within a transaction" until core was restarted.
    store._db.execute("PRAGMA busy_timeout=50")
    reader = sqlite3.connect(store.path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM audit").fetchall()  # SHARED lock: COMMIT cannot finish
    with pytest.raises(sqlite3.OperationalError, match="locked"), store.transaction() as db:
        db.execute("INSERT INTO audit(ts,who,action) VALUES('t','me','lost')")
    assert not store._db.in_transaction
    reader.execute("ROLLBACK")
    reader.close()
    store.audit("marvinm2", "silence", "aopwiki-sparql")
    assert [r["action"] for r in store.query("SELECT action FROM audit")] == ["silence"]


def test_failed_begin_releases_the_store_lock(store):
    # __exit__ does not run when __enter__ raises: the lock must be released there, or
    # the worker threads (snapshot, backup) wait on it forever.
    import threading

    store._db.execute("PRAGMA busy_timeout=50")
    writer = sqlite3.connect(store.path, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    with pytest.raises(sqlite3.OperationalError, match="locked"), store.transaction():
        pass
    writer.execute("ROLLBACK")
    writer.close()
    got = []

    def other_thread() -> None:  # an RLock can only be released by the thread holding it
        ok = store._lock.acquire(timeout=2)
        got.append(ok)
        if ok:
            store._lock.release()

    t = threading.Thread(target=other_thread)
    t.start()
    t.join()
    assert got == [True]
    with store.transaction() as db:
        db.execute("INSERT INTO audit(ts,who,action) VALUES('t','me','ok')")


def test_prune_returns_space_to_the_file(store):
    old = (NOW - dt.timedelta(days=200)).isoformat()
    with store.transaction() as db:  # one transaction: synchronous=FULL makes each slow
        for i in range(400):
            db.execute("INSERT INTO results(probe_id,check_id,target_id,via,status,started_at,"
                       "summary) VALUES('p','c','t','public','failed',?,?)", (old, "x" * 2000))
            db.execute("INSERT INTO evidence VALUES(?,?,?)", (i, old, "y" * 2000))
    store.rollup_and_prune(NOW)
    assert store.one("PRAGMA freelist_count")["freelist_count"] == 0


# ---------------------------------------------------------------- backup_to
def fill(store, n=5):
    for i in range(n):
        store.save_result(result("failed" if i % 2 else "ok", at=NOW - dt.timedelta(hours=i)),
                          "p", "public")
    store.execute("INSERT INTO incidents(key,target_id,severity,opened_at) "
                  "VALUES('k','t-1','high','2026-11-11')")


def test_backup_to_is_a_consistent_copy(store, tmp_path):
    fill(store)
    info = store.backup_to(tmp_path / "out" / "copy.db")
    assert info["integrity"] == "ok"
    assert info["counts"] == {"results": 5, "incidents": 1, "job_runs": 0, "rollup_daily": 0}
    copy = sqlite3.connect(tmp_path / "out" / "copy.db")
    assert copy.execute("SELECT COUNT(*) FROM results").fetchone()[0] == 5
    copy.close()
    assert not (tmp_path / "out" / "copy.db.part").exists()


def test_backup_to_via_local_scratch(store, tmp_path):
    """Core snapshots to local scratch (only that part holds the store lock), checks it
    there, then copies to the slow shared volume. Nothing is left behind in scratch."""
    fill(store)
    scratch = tmp_path / "scratch"
    dest = tmp_path / "gluster" / "copy.db"
    (scratch).mkdir()
    (scratch / "copy.db.part").write_text("left over from a killed run")
    info = store.backup_to(dest, scratch=scratch)
    assert info["integrity"] == "ok" and info["counts"]["results"] == 5
    assert list(scratch.iterdir()) == []
    assert not dest.with_name("copy.db.part").exists()
    copy = sqlite3.connect(dest)
    assert copy.execute("SELECT COUNT(*) FROM results").fetchone()[0] == 5
    copy.close()
    m = B.backup(store, tmp_path / "gluster", now=NOW, scratch=scratch)
    assert m["ok"] and m["sha256"] == B.sha256(tmp_path / "gluster" / m["file"])
    assert m["schema_version"] == "1"


def test_copy_paced_keeps_to_its_rate(tmp_path):
    from tgx_monitor.store import copy_paced

    src, dst = tmp_path / "src.bin", tmp_path / "dst.bin"
    src.write_bytes(bytes(range(256)) * 1200)  # 300 KiB
    started = time.monotonic()
    copy_paced(src, dst, rate=1 << 20, chunk=100 << 10)  # 1 MiB/s, 3 chunks
    assert time.monotonic() - started >= 0.25
    assert dst.read_bytes() == src.read_bytes()
    copy_paced(src, tmp_path / "fast.bin")  # no rate: as fast as the disk
    assert (tmp_path / "fast.bin").read_bytes() == src.read_bytes()


# ---------------------------------------------------------------- backup.py
def test_backup_writes_manifest_and_keeps_fourteen(store, tmp_path):
    fill(store)
    dest = tmp_path / "backups"
    for d in range(16):
        m = B.backup(store, dest, now=NOW - dt.timedelta(days=15 - d))
    assert m["ok"] and m["file"] == "monitor-2026-11-11.db"
    assert m["sha256"] == B.sha256(dest / "monitor-2026-11-11.db")
    on_disk = json.loads((dest / "monitor-2026-11-11.json").read_text())
    assert on_disk["counts"]["results"] == 5 and on_disk["schema_version"] == "1"
    assert len(list(dest.glob("monitor-*.db"))) == 14
    assert len(list(dest.glob("monitor-*.json"))) == 14
    assert m["pruned"] == ["monitor-2026-10-28.db"]
    assert not (dest / "monitor-2026-10-27.db").exists()


def test_restore_verify_ok_and_marker(store, tmp_path):
    fill(store)
    m = B.backup(store, tmp_path, now=NOW)
    out = B.restore_verify(tmp_path / m["file"])
    assert out["ok"], out["problems"]
    assert out["counts"] == m["counts"] and out["integrity"] == "ok"
    marker = json.loads((tmp_path / "monitor-2026-11-11.verified.json").read_text())
    assert marker["ok"] and marker["counts"]["results"] == 5 and marker["verified_at"]


def test_restore_verify_detects_tampering(store, tmp_path):
    fill(store)
    m = B.backup(store, tmp_path, now=NOW)
    f = tmp_path / m["file"]
    db = sqlite3.connect(f)
    db.execute("DELETE FROM results WHERE rowid IN (SELECT rowid FROM results LIMIT 2)")
    db.commit()
    db.close()
    out = B.restore_verify(f)
    assert not out["ok"]
    assert "sha256 differs from the manifest" in out["problems"]
    assert "results: 3 rows, manifest says 5" in out["problems"]
    assert json.loads((tmp_path / "monitor-2026-11-11.verified.json").read_text())["ok"] is False


def test_restore_verify_garbage_and_missing_manifest(tmp_path):
    f = tmp_path / "monitor-2026-11-11.db"
    f.write_bytes(b"not a database at all" * 100)
    out = B.restore_verify(f)
    assert not out["ok"]
    assert any("manifest" in p for p in out["problems"])
    assert any("cannot open" in p or "integrity" in p for p in out["problems"])


def test_backup_cli_reads_live_db_without_writing(tmp_path, monkeypatch, capsys):
    db = tmp_path / "live.db"
    s = Store(db)
    fill(s)
    s.close()
    before = db.stat().st_mtime_ns
    monkeypatch.setenv("TGXMON_DB", str(db))
    dest = tmp_path / "bk"
    assert main(["backup", "--db", str(db), str(dest)]) == 0
    assert db.stat().st_mtime_ns == before
    printed = json.loads(capsys.readouterr().out)
    assert printed["ok"] and (dest / printed["file"]).exists()
    assert main(["restore-verify", str(dest / printed["file"])]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_backup_cli_missing_db_does_not_create_one(tmp_path, capsys):
    db = tmp_path / "nope.db"
    assert main(["backup", "--db", str(db), str(tmp_path / "bk")]) == 2
    assert not db.exists()
    assert "no database" in capsys.readouterr().err


def test_restore_verify_cli_exit_code_on_mismatch(tmp_path, capsys):
    f = tmp_path / "monitor-2026-11-11.db"
    f.write_bytes(b"")
    assert main(["restore-verify", str(f), "--marker", str(tmp_path / "m.json")]) == 1
    assert json.loads((tmp_path / "m.json").read_text())["ok"] is False


def test_db_path_from_env(monkeypatch):
    monkeypatch.delenv("TGXMON_DB", raising=False)
    assert str(B.db_path()) == "/data/monitor.db"
    monkeypatch.setenv("TGXMON_DB", "/tmp/x.db")
    assert str(B.db_path()) == "/tmp/x.db"


# ---------------------------------------------------------------- offsite-copy
def test_offsite_copy_copies_verifies_and_skips_a_second_time(store, tmp_path):
    fill(store)
    src, dst = tmp_path / "gluster", tmp_path / "hidrive"
    dst.mkdir()
    for d in range(3):
        B.backup(store, src, now=NOW - dt.timedelta(days=2 - d))
    out = B.offsite_copy(src, dst)
    assert out["ok"], out["problems"]
    assert out["copied"] and out["file"] == "monitor-2026-11-11.db"
    assert sorted(p.name for p in dst.iterdir()) == [
        "monitor-2026-11-11.db", "monitor-2026-11-11.json", "monitor-2026-11-11.verified.json"]
    again = B.offsite_copy(src, dst)
    assert again["ok"] and not again["copied"]


def test_offsite_copy_repairs_a_stale_manifest(store, tmp_path):
    """2026-11-23: the job copied while core rewrote the day's backup, so HiDrive held the
    new database beside the old run's manifest. The database matched, so the copy was
    skipped and every later run failed on the same sha256 mismatch."""
    fill(store)
    src, dst = tmp_path / "gluster", tmp_path / "hidrive"
    dst.mkdir()
    m = B.backup(store, src, now=NOW)
    assert B.offsite_copy(src, dst)["ok"]
    stale = json.loads((dst / m["file"]).with_suffix(".json").read_text())
    stale["sha256"] = "0" * 64
    (dst / m["file"]).with_suffix(".json").write_text(json.dumps(stale))
    assert not B.restore_verify(dst / m["file"])["ok"]
    out = B.offsite_copy(src, dst)
    assert out["ok"], out["problems"]
    assert out["copied"]
    assert B.offsite_copy(src, dst)["copied"] is False


def test_offsite_copy_keeps_fourteen(store, tmp_path):
    fill(store)
    src, dst = tmp_path / "gluster", tmp_path / "hidrive"
    dst.mkdir()
    for d in range(16):
        B.backup(store, src, now=NOW - dt.timedelta(days=15 - d), keep=1)
        assert B.offsite_copy(src, dst)["ok"]
    assert len(list(dst.glob("monitor-*.db"))) == 14
    assert not list(dst.glob("*.part"))


def test_offsite_copy_catches_a_damaged_copy(store, tmp_path):
    fill(store)
    src, dst = tmp_path / "gluster", tmp_path / "hidrive"
    dst.mkdir()
    m = B.backup(store, src, now=NOW)
    (dst / m["file"]).write_bytes(b"not a database")  # a stale, wrong file is replaced
    assert B.offsite_copy(src, dst)["ok"]
    # A source file damaged after its manifest was written: the copy must fail verification.
    (dst / m["file"]).unlink()
    (src / m["file"]).write_bytes((src / m["file"]).read_bytes()[:-4096])
    out = B.offsite_copy(src, dst)
    assert not out["ok"] and out["problems"]
    assert json.loads((dst / "monitor-2026-11-11.verified.json").read_text())["ok"] is False


def test_offsite_copy_without_backups_fails_loudly(tmp_path):
    out = B.offsite_copy(tmp_path / "empty", tmp_path)
    assert not out["ok"] and "no monitor-" in out["problems"][0]
    assert main(["offsite-copy", str(tmp_path / "empty"), str(tmp_path)]) == 1


def test_offsite_copy_pings_healthchecks(store, tmp_path, monkeypatch):
    import httpx

    fill(store)
    src, dst, sec = tmp_path / "g", tmp_path / "h", tmp_path / "secrets"
    dst.mkdir()
    sec.mkdir()
    (sec / "tgxmon_hc_urls").write_text(json.dumps({"hidrive-copy": "https://hc.example/p/abc"}))
    monkeypatch.setattr("tgx_monitor.secrets.SECRETS_DIR", sec)
    sent = []
    monkeypatch.setattr(httpx, "post", lambda url, **kw: sent.append(url) or
                        httpx.Response(200, request=httpx.Request("POST", url)))
    B.backup(store, src, now=NOW)
    assert main(["offsite-copy", str(src), str(dst), "--hc-check", "hidrive-copy"]) == 0
    assert sent == ["https://hc.example/p/abc"]
    assert main(["offsite-copy", str(tmp_path / "none"), str(dst), "--hc-check",
                 "hidrive-copy"]) == 1
    assert sent[-1] == "https://hc.example/p/abc/fail"
    assert "no URL" in B.hc_ping("other", True, "x")


def test_marker_is_replaced_not_overwritten(store, tmp_path):
    """HiDrive (CIFS) refuses an in-place overwrite of an existing file (ESTALE); the
    marker is written under .part and renamed over the old one, on every run."""
    fill(store)
    m = B.backup(store, tmp_path, now=NOW)
    assert B.restore_verify(tmp_path / m["file"])["ok"]
    assert B.restore_verify(tmp_path / m["file"])["ok"]  # a second run replaces it
    assert not list(tmp_path.glob("*.part"))


def test_prune_keeps_a_late_straggler_and_returns_on_a_later_night(store):
    # Rows are deleted by rowid below the first row still kept; one that arrived out of
    # time order stays until a later night (2026-12-11: no full scans under the lock).
    old = NOW - dt.timedelta(days=40)
    store.save_result(result(at=old, evidence="e", metrics={"x": 1.0}), "p", "public")
    store.save_result(result(at=NOW, evidence="e", metrics={"x": 2.0}), "p", "public")
    store.save_result(result(at=old - dt.timedelta(days=1), metrics={"x": 3.0}), "p", "public")
    assert store.rollup_and_prune(NOW)["metrics"] == 1
    left = sorted(r["value"] for r in store.query("SELECT value FROM metrics"))
    assert left == [2.0, 3.0]  # the newer row is never touched
    store.execute("DELETE FROM metrics WHERE value=2.0")  # the newer row ages out ...
    assert store.rollup_and_prune(NOW)["metrics"] == 1  # ... and the straggler goes too
    assert store.query("SELECT value FROM metrics") == []
