"""sphinx-plugin-triage: forensic-triage-harness exports are typed, timed and routed, with no database needed."""

from __future__ import annotations

import importlib
import json
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.plugins.sphinx_plugin_triage import ingest, manifest, precompute, prompts  # noqa: E402

# the record types forensic-triage's `evidencelab-export` writes (triage/evidencelab.py RECORD_TYPES)
HARNESS_TYPES = ["triage_host", "triage_finding", "triage_timeline", "triage_indicator", "triage_command",
                 "triage_memory_process", "triage_memory_connection", "triage_ask_answer", "triage_sweep_observation"]
UTC = timezone.utc


def _resolve(path):
    mod, attr = path.split(":")
    return getattr(importlib.import_module(mod), attr)


def test_manifest_covers_every_harness_record_type_and_resolves():
    m = manifest.MANIFEST
    assert m["name"] == "sphinx-plugin-triage"
    assert set(m["ingest_handlers"]) == set(HARNESS_TYPES) | {"triage_case"}
    assert list(ingest.RECORD_TYPES) == HARNESS_TYPES
    for path in m["ingest_handlers"].values():
        assert callable(_resolve(path))
    for path in m["precompute"]:
        fn = _resolve(path)
        assert callable(fn) and fn.__module__ == precompute.__name__
    for path in m["prompts"].values():
        assert _resolve(path)
    for rtype in HARNESS_TYPES:
        assert rtype in prompts.SYSTEM_PROMPT
        assert rtype in prompts.DOC_SECTIONS
        assert rtype in prompts.DOC_SECTIONS[rtype]


@pytest.mark.parametrize("value, expected", [
    ("2026-11-30T09:15:00Z", datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    ("2026-11-30 09:15:00+00:00", datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    ("2026-11-30T09:15:00.123456+02:00", datetime(2026, 11, 30, 7, 15, 0, 123456, tzinfo=UTC)),
    ("2026-11-30 09:15:00 UTC", datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    ("2026-11-30", datetime(2026, 11, 30, tzinfo=UTC)),
    (1796030100, datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    ("1796030100", datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    (1796030100000, datetime(2026, 11, 30, 9, 15, tzinfo=UTC)),
    ("", None), (None, None), ("None", None), ("-", None), ("not a date", None), (True, None), ("12", None),
])
def test_parse_ts(value, expected):
    assert ingest.parse_ts(value) == expected


def test_prepare_keeps_every_field_and_normalises_a_few():
    rec, ts = ingest.prepare("triage_finding", {"_record_type": "triage_finding", "id": "F0001", "severity": "HIGH",
                                                "title": "t", "timestamp": "2026-10-28T05:43:00Z", "case": "web01"})
    assert "_record_type" not in rec
    assert rec["_source_tool"] == "forensic-triage-harness"
    assert (rec["severity"], rec["finding_id"], rec["case"]) == ("high", "F0001", "web01")
    assert ts == datetime(2026, 10, 28, 5, 43, tzinfo=UTC)
    rec, ts = ingest.prepare("triage_memory_connection", {"local": "10.0.0.5:41000", "foreign": "[::1]:1521",
                                                          "created_utc": ""})
    assert (rec["local_addr"], rec["local_port"], rec["foreign_addr"], rec["foreign_port"]) == ("10.0.0.5", 41000, "::1", 1521)
    assert ts is None
    rec, ts = ingest.prepare("triage_ask_answer", {"question": "q", "statements": [
        {"statement": "a", "evidence": [{"path": "timeline.csv"}, {"path": "findings.jsonl"}]},
        {"statement": "b", "evidence": [{"path": "timeline.csv"}]}]})
    assert (rec["statement_count"], rec["cited_files"]) == (2, ["findings.jsonl", "timeline.csv"])
    rec, ts = ingest.prepare("triage_timeline", {"timestamp_utc": "2026-10-28T06:13:00Z", "timestamp": None})
    assert ts == datetime(2026, 10, 28, 6, 13, tzinfo=UTC)
    rec, ts = ingest.prepare("triage_sweep_observation", {"path": "var/www/shell.jsp", "attention": "High",
        "mtime": "2026-10-28T05:43:00Z", "behaviours": [
            {"behaviour": "runs a command", "status": "observed", "check": "verified (shown text)"},
            {"behaviour": "maybe bad", "status": "inferred", "check": "no quote"}],
        "references": {"commands": ["exec"], "hosts_or_ips": ["10.0.0.5"]}})
    assert (rec["attention"], rec["behaviour_count"], rec["observed_count"], rec["verified_count"]) == ("high", 2, 1, 1)
    assert set(rec["referenced"]) == {"exec", "10.0.0.5"}
    assert ts == datetime(2026, 10, 28, 5, 43, tzinfo=UTC)


def test_prepare_strips_nul_so_jsonb_accepts_binary_tainted_findings():
    # A scan finding whose excerpt ran off printable text into raw binary: NUL
    # (U+0000) + a U+FFFD replacement char, nested in lists and dict keys.
    # PostgreSQL jsonb cannot store U+0000, so prepare() must remove every NUL
    # while keeping the surrounding text (and U+FFFD) intact.
    raw = {"_record_type": "triage_finding", "id": "F9", "severity": "high", "title": "log excerpt",
           "evidence": {"excerpt": 'level":"DEBUG"}�g\x00\t\x00 more',
                        "nested": ["a\x00b", {"k\x00": "v\x00"}]}}
    rec, _ = ingest.prepare("triage_finding", raw)
    dumped = json.dumps(rec, default=str)
    assert "\x00" not in dumped and "\\u0000" not in dumped          # jsonb would accept this
    assert rec["evidence"]["excerpt"] == 'level":"DEBUG"}�g\t more'   # NUL gone, U+FFFD kept
    assert rec["evidence"]["nested"] == ["ab", {"k": "v"}]           # list items and dict keys cleaned
    assert ingest.strip_nul("no nul here") == "no nul here"          # untouched fast path


def test_guess_type_from_the_harness_fields():
    assert ingest.guess_type({"host": "x", "hostinfo": {}, "coverage": []}) == "triage_host"
    assert ingest.guess_type({"id": "F1", "severity": "high", "title": "t"}) == "triage_finding"
    assert ingest.guess_type({"timestamp_utc": "x", "source": "s", "description": "d", "path": "p", "finding_id": "F1",
                              "kind": "finding"}) == "triage_timeline"
    assert ingest.guess_type({"type": "ip", "value": "1.2.3.4", "count": "3"}) == "triage_indicator"
    assert ingest.guess_type({"ts": "x", "user": "root", "cmd": "ls", "ts_basis": "mtime"}) == "triage_command"
    assert ingest.guess_type({"pid": "1", "ppid": "0", "name": "systemd", "cmdline": "x"}) == "triage_memory_process"
    assert ingest.guess_type({"proto": "tcp", "local": "a:1", "foreign": "b:2"}) == "triage_memory_connection"
    assert ingest.guess_type({"question": "q", "statements": [], "answer": "a"}) == "triage_ask_answer"
    assert ingest.guess_type({"path": "x.sh", "attention": "high", "behaviours": [],
                              "summary": "s"}) == "triage_sweep_observation"
    assert ingest.guess_type({"foo": 1}) is None


class FakeCursor:
    def __init__(self):
        self.inserts = []
        self.commits = 0
        self.connection = self

    def execute(self, sql, params=None):
        assert "INSERT INTO records" in sql
        self.inserts.append(params)

    def fetchone(self):
        return {"id": len(self.inserts)}

    def commit(self):
        self.commits += 1


@pytest.fixture
def fake_db(monkeypatch):
    cur = FakeCursor()
    extracted = []

    @contextmanager
    def get_cursor():
        yield cur

    def extract_and_store(case_id, record_id, raw, cur=None):
        extracted.append((record_id, raw["_source_tool"]))
        return 0

    monkeypatch.setattr(ingest, "_db", lambda: (get_cursor, extract_and_store))
    return cur, extracted


def test_ingest_case_routes_the_bundle(fake_db):
    cur, extracted = fake_db
    bundle = [
        {"_record_type": "triage_timeline", "timestamp_utc": "2026-10-28T06:13:00Z", "description": "cron", "case": "web01"},
        {"_record_type": "triage_finding", "id": "F0001", "severity": "High", "title": "shell",
         "timestamp": "2026-10-28T05:43:00Z", "case": "web01"},
        {"pid": "1", "ppid": "0", "name": "systemd", "cmdline": "/sbin/init", "created_utc": "", "case": "srv"},
        {"_record_type": "vol_pslist", "PID": 4},
        "junk",
    ]
    assert ingest.ingest_case("case-1", bundle) == 3
    types = [p[1] for p in cur.inserts]
    assert types == ["triage_finding", "triage_timeline", "triage_memory_process"]      # RECORD_TYPES order
    case_ids = {p[0] for p in cur.inserts}
    assert case_ids == {"case-1"}
    assert {p[2] for p in cur.inserts} == {"sphinx-plugin-triage"}
    finding = json.loads(cur.inserts[0][3])
    assert finding["severity"] == "high" and finding["finding_id"] == "F0001" and "_record_type" not in finding
    assert cur.inserts[0][4] == datetime(2026, 10, 28, 5, 43, tzinfo=UTC)
    assert cur.inserts[2][4] is None
    assert cur.commits == 3
    assert extracted == [(1, "forensic-triage-harness"), (2, "forensic-triage-harness"), (3, "forensic-triage-harness")]


def test_single_type_handlers(fake_db):
    cur, _ = fake_db
    assert ingest.ingest_finding("c", [{"id": "F1", "severity": "low", "title": "t"}, 7]) == 1
    assert ingest.ingest_memory_connection("c", [{"local": "a:1", "foreign": "b:2", "proto": "tcp"}]) == 1
    assert [p[1] for p in cur.inserts] == ["triage_finding", "triage_memory_connection"]


def test_ingest_tags_job_id_and_leaves_commit_to_the_caller(fake_db):
    cur, _ = fake_db
    n = ingest.ingest_finding("case-x", [{"id": "F9", "severity": "high", "title": "t"}],
                              cur=cur, job_id=42)
    assert n == 1
    assert cur.inserts[0][0] == "case-x"
    assert cur.inserts[0][1] == "triage_finding"
    assert cur.inserts[0][5] == 42          # job_id is the 6th INSERT parameter
    assert cur.commits == 0                 # with an injected cursor the caller owns the transaction


def test_foreign_record_types_are_refused_before_any_database_work():
    with pytest.raises(ValueError):
        ingest._ingest("c", "vol_pslist", [])


def test_precompute_functions_return_the_expected_shape():
    class Cur:
        def __init__(self):
            self.sql = []

        def execute(self, sql, params):
            self.sql.append(sql)
            assert params == ("case-9",)

        def fetchall(self):
            return [{"triage_case": "web01"}]

    for fn in (precompute.triage_hosts, precompute.triage_findings_by_severity, precompute.triage_flagged_processes,
               precompute.triage_ask_answers, precompute.triage_sweep_attention):
        cur = Cur()
        out = fn("case-9", cur)
        assert out["plugin"] == "sphinx-plugin-triage"
        assert out["name"] == fn.__name__
        assert out["data"] == [{"triage_case": "web01"}]
        assert "record_type = 'triage_" in cur.sql[0]
