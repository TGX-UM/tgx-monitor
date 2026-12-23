"""Silence and pause from the private UI: the forms on the check, target and incident
pages, who may use them, the limits, End now, and the scheduler being told at once."""

from __future__ import annotations

import datetime as dt

from test_web_fixtures import NOW, client, login, make_app

from tgx_monitor import catalogue as catmod
from tgx_monitor.model import iso


def _app_with_hook(tmp_path):  # noqa: ANN001, ANN202
    app, store, cat = make_app(tmp_path)
    calls: list[int] = []

    async def refresh() -> None:
        calls.append(1)

    app.state.refresh_pauses = refresh
    return app, store, cat, calls


def _post(c, tok, **data):  # noqa: ANN001, ANN003, ANN202
    base = {"csrf": tok, "target_id": "svc-a", "reason": "upstream maintenance", "until": "7d"}
    return c.post("/controls/new", data={**base, **data}, follow_redirects=False)


def test_pause_from_the_check_page_and_end_it(tmp_path):
    app, store, _, calls = _app_with_hook(tmp_path)
    c = client(app)
    tok = login(c, "alice")
    page = c.get("/check/svc-a-up@public").text
    assert "Silence or pause this check" in page and 'value="pause"' in page
    r = _post(c, tok, check_id="svc-a-up", action="pause", next="/check/svc-a-up@public")
    assert r.status_code == 303 and r.headers["location"] == "/check/svc-a-up@public"
    row = store.one("SELECT * FROM pauses")
    assert (row["target_id"], row["check_id"], row["created_by"]) == ("svc-a", "svc-a-up", "alice")
    assert row["until"] == iso(NOW + dt.timedelta(days=7))
    assert calls == [1], "the scheduler is told at once"
    page = c.get("/check/svc-a-up@public").text
    assert "Paused" in page and "upstream maintenance" in page and "End now" in page
    assert "1 paused, 0 silenced" in c.get("/").text
    assert "Paused" in c.get("/silences").text
    end = c.post(f"/controls/pause/{row['id']}/end",
                 data={"csrf": tok, "next": "/check/svc-a-up@public"}, follow_redirects=False)
    assert end.status_code == 303 and end.headers["location"] == "/check/svc-a-up@public"
    assert store.one("SELECT until FROM pauses")["until"] == iso(NOW)
    assert calls == [1, 1]
    acts = [r["action"] for r in store.query("SELECT action FROM audit ORDER BY id")]
    assert acts[-2:] == ["pause", "resume"]
    assert "Paused" not in c.get("/check/svc-a-up@public").text.split("<h2>Assertions")[0]


def test_silence_until_a_date_from_the_target_page(tmp_path):
    app, store, _, calls = _app_with_hook(tmp_path)
    c = client(app)
    tok = login(c, "alice")
    assert "Silence or pause this target" in c.get("/target/svc-a").text
    r = _post(c, tok, action="silence", until_date="2026-11-20", next="/target/svc-a")
    assert r.status_code == 303 and r.headers["location"] == "/target/svc-a"
    row = store.one("SELECT * FROM silences")
    assert row["check_id"] is None and row["until"] == "2026-11-21T00:00:00+00:00"
    assert calls == [], "a silence does not change what runs"
    assert not store.one("SELECT COUNT(*) AS n FROM pauses")["n"]


def test_incident_page_offers_the_form(tmp_path):
    app, _, _, _ = _app_with_hook(tmp_path)
    c = client(app)
    login(c, "alice")
    assert "Silence or pause Service A" in c.get("/incidents/svc-a-1").text


def test_only_owners_and_admins(tmp_path):
    app, store, _, _ = _app_with_hook(tmp_path)
    bob = client(app)
    tok = login(bob, "bob")
    assert "Silence or pause" not in bob.get("/check/svc-a-up@public").text
    assert "Silence or pause" not in bob.get("/target/svc-a").text
    assert _post(bob, tok, action="pause").status_code == 403
    assert not store.one("SELECT COUNT(*) AS n FROM pauses")["n"]
    admin = client(app)
    tok = login(admin, "admin1")
    assert _post(admin, tok, action="pause").status_code == 303
    pid = store.one("SELECT id FROM pauses")["id"]
    assert bob.post(f"/controls/pause/{pid}/end", data={"csrf": login(bob, "bob")},
                    follow_redirects=False).status_code == 403


def test_refusals(tmp_path):
    app, store, _, calls = _app_with_hook(tmp_path)
    c = client(app)
    tok = login(c, "alice")
    for data in ({"action": "delete"}, {"check_id": "svc-b-backup", "action": "pause"},
                 {"reason": "", "action": "pause"}, {"reason": "x" * 501, "action": "pause"},
                 {"until": "91d", "action": "pause"}, {"until_date": "2027-06-01"},
                 {"until_date": "20261120"}, {"until_date": "2026-11-10"},
                 {"target_id": "nope", "action": "pause"}):
        r = _post(c, tok, **data)
        assert r.status_code == 400, (data, r.status_code)
    assert not store.one("SELECT COUNT(*) AS n FROM pauses")["n"] and not calls
    assert c.post("/controls/mute/1/end", data={"csrf": tok}).status_code == 404
    assert c.post("/controls/pause/99/end", data={"csrf": tok}).status_code == 404


def test_next_stays_on_this_site(tmp_path):
    app, _, _, _ = _app_with_hook(tmp_path)
    c = client(app)
    tok = login(c, "alice")
    for bad in ("//evil.example/x", "https://evil.example/", "/\\evil.example", "check"):
        r = _post(c, tok, action="silence", next=bad)
        assert r.headers["location"] == "/silences", bad


def test_silences_page_lists_known_issues(tmp_path):
    app, _, cat, _ = _app_with_hook(tmp_path)
    root = tmp_path / "catalogue"
    (root / "known_issues").mkdir()
    (root / "known_issues" / "k.yaml").write_text(
        "- target: svc-a\n  check: svc-a-inner\n  reason: Waiting for the vendor fix\n"
        "  owner: alice\n  until: '2026-12-01'\n"
        "- target: svc-a\n  reason: Long over\n  owner: alice\n  until: '2026-01-01'\n")
    app.state.catalogue = catmod.load(root)
    c = client(app)
    login(c, "alice")
    page = c.get("/silences").text
    assert "Waiting for the vendor fix" in page and "Long over" not in page
    assert "Silences &amp; pauses" in page
