"""The nightly backup inside core: off the scheduler, and a lost ping is not a lost day.

2026-11-22: the backup (on the event loop) and its healthchecks ping shared one 120 s
timeout. Once the database passed ~0.9 GB the ping was always cancelled, the day never
counted as done, the whole backup ran again every hour, and the next morning core
restart-looped on its health check.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import time

from tgx_monitor import service as S
from tgx_monitor.store import Store

AT = dt.datetime(2026, 11, 23, 2, 0, tzinfo=dt.UTC)


class Hc:
    def __init__(self, fail: Exception | None = None, delay: float = 0.0) -> None:
        self.fail, self.delay, self.pings = fail, delay, []

    async def ping(self, check: str, status: str, body: str) -> None:
        self.pings.append((check, status))
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fail:
            raise self.fail


def core(tmp_path, hc: Hc | None) -> S.Service:
    s = S.Service.__new__(S.Service)
    s.store = Store(tmp_path / "data" / "monitor.db")
    s.backup_dir = tmp_path / "data" / "backups"
    s.scratch_dir = tmp_path / "scratch"
    s.channels = {"hc": hc} if hc else {}
    s.backup_copy_rate = None
    s._nightly_task = None
    s._started_mono = time.monotonic() - S.NIGHTLY_GRACE_S - 1
    s._last_result_mono = None
    return s


async def test_nightly_backs_up_through_scratch_and_marks_the_day(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "utcnow", lambda: AT)
    hc = Hc()
    s = core(tmp_path, hc)
    await s._nightly()
    assert s.store.get_meta("nightly_done") == "2026-11-23"
    assert (s.backup_dir / "monitor-2026-11-23.db").is_file()
    assert list(s.scratch_dir.iterdir()) == []
    assert hc.pings == [("monitor-backup", "success")]
    await s._nightly()  # done for today: no second backup, no second ping
    assert hc.pings == [("monitor-backup", "success")]


async def test_a_failed_ping_does_not_repeat_the_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "utcnow", lambda: AT)
    s = core(tmp_path, Hc(fail=TimeoutError()))
    await s._nightly()
    assert s.store.get_meta("nightly_done") == "2026-11-23"


async def test_nightly_runs_as_its_own_task(tmp_path, monkeypatch):
    """The hook only starts it; a slow ping must not hold up the hooks (and so the
    scheduler, which awaits them), and a second start while it runs is a no-op."""
    monkeypatch.setattr(S, "utcnow", lambda: AT)
    s = core(tmp_path, Hc(delay=0.5))
    started = time.monotonic()
    assert s._start_nightly() is None
    first = s._nightly_task
    s._start_nightly()
    assert s._nightly_task is first
    assert time.monotonic() - started < 0.4
    await first
    assert s.store.get_meta("nightly_done") == "2026-11-23"


async def test_nightly_waits_out_the_first_minutes_after_a_start(tmp_path, monkeypatch):
    """2026-12-04: core came back after two days down, the overdue backup started at
    boot together with every probe, and the health check killed core before the day was
    marked done, so the next start did the same."""
    monkeypatch.setattr(S, "utcnow", lambda: AT)
    s = core(tmp_path, Hc())
    s._started_mono = time.monotonic()
    s._start_nightly()
    assert s._nightly_task is None
    s._started_mono = time.monotonic() - S.NIGHTLY_GRACE_S - 1
    s._start_nightly()
    await s._nightly_task
    assert s.store.get_meta("nightly_done") == "2026-11-23"


def test_results_quiet(tmp_path):
    s = core(tmp_path, None)
    s._started_mono = time.monotonic()
    assert s._results_quiet_s(limit=60) is None  # just started
    s._started_mono = time.monotonic() - 120
    assert s._results_quiet_s(limit=60) >= 120  # nothing yet after two minutes
    s._last_result_mono = time.monotonic() - 5
    assert s._results_quiet_s(limit=60) is None
    s._last_result_mono = time.monotonic() - 1000
    assert s._results_quiet_s(limit=900) >= 1000


# ---------------------------------------------------------------- hooks off the tick
class _Cat:
    sha, targets = "t", {}

    def validate(self, known_kinds):
        return []

    def probes(self):
        return []


class _Server:
    def __init__(self, config) -> None:
        self.should_exit = False

    async def serve(self) -> None:
        while not self.should_exit:
            await asyncio.sleep(0.01)


class _Sched:
    """Ticks every 50 ms like the real loop; records whether it was handed the hooks."""

    def __init__(self) -> None:
        self.ticks, self.kwargs, self._stop = 0, None, False

    async def run_forever(self, **kwargs) -> None:
        self.kwargs = kwargs
        while not self._stop:
            self.ticks += 1
            await asyncio.sleep(0.05)

    def stop(self) -> None:
        self._stop = True


class _Dispatch:
    async def run_once(self) -> None:
        return None


async def test_a_slow_hook_does_not_stop_the_scheduler_tick(tmp_path, monkeypatch):
    """2026-12-06..11: during the nightly backup one hooks pass took 3-5 min (jobruns 107 s,
    snapshot 65 s). The scheduler awaited it, the tick went stale, /livez answered 503 and
    the health check killed core around 01:05 UTC. The hooks now run in their own task."""
    import uvicorn

    from tgx_monitor.web import app as web_app

    monkeypatch.setattr(uvicorn, "Server", _Server)
    monkeypatch.setattr(uvicorn, "Config", lambda *a, **k: None)
    monkeypatch.setattr(web_app, "create_private_app", lambda *a, **k: None)
    s = core(tmp_path, None)
    s.catalogue, s.dry_run, s.docker = _Cat(), False, None
    s.scheduler, s.dispatcher = _Sched(), _Dispatch()

    class _HttpStub:
        async def aclose(self) -> None:
            return None

    s.http = _HttpStub()
    passes = []

    async def slow_hooks() -> None:
        passes.append(time.monotonic())
        await asyncio.sleep(10)  # a hooks pass far longer than the test

    s.hooks = slow_hooks
    run = asyncio.create_task(s.run())
    await asyncio.sleep(0.6)
    assert s.scheduler.kwargs == {}  # not handed the hooks
    assert len(passes) == 1 and s.scheduler.ticks >= 8  # ticking while the hook hangs
    s.scheduler.stop()
    await asyncio.wait_for(run, timeout=5)  # the stuck hook is cancelled on the way out


async def test_the_hooks_loop_outlives_a_failing_pass(tmp_path):
    s = core(tmp_path, None)
    calls = []

    async def failing() -> None:
        calls.append(1)
        raise RuntimeError("boom")

    s.hooks = failing
    task = asyncio.create_task(s.hooks_forever(every=0.01))
    await asyncio.sleep(0.1)
    task.cancel()
    assert len(calls) >= 3


async def test_nightly_rolls_up_from_the_last_completed_night(tmp_path, monkeypatch):
    # 2026-12-17..20 were missed; the next night must roll those days up too.
    monkeypatch.setattr(S, "utcnow", lambda: AT)
    s = core(tmp_path, None)
    s.store.set_meta("nightly_done", "2026-11-18")
    seen = []
    monkeypatch.setattr(s.store, "rollup_and_prune",
                        lambda now, since=None: seen.append((now, since)) or {})
    await s._nightly()
    assert seen == [(AT, dt.datetime(2026, 11, 17, tzinfo=dt.UTC))]
    assert s.store.get_meta("nightly_done") == "2026-11-23"
