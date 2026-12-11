"""run_triage: builds the right harness commands, discovers cases, exports and ingests into one case.

subprocess and psycopg are faked, so this exercises the orchestration (command shape, case discovery,
export, ingest wiring, path safety) without a harness, tools or a database."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.plugins.sphinx_plugin_triage import ingest as ING  # noqa: E402
from sphinx.plugins.sphinx_plugin_triage import run as R        # noqa: E402


class _FakeCur:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, *a, **k):
        pass

    def fetchone(self):
        return {"id": 1}


class _FakeConn:
    def cursor(self):
        return _FakeCur()

    def commit(self):
        pass

    def close(self):
        pass


def _fake_psycopg():
    mod = types.ModuleType("psycopg")
    mod.connect = lambda *a, **k: _FakeConn()
    rows = types.ModuleType("psycopg.rows")
    rows.dict_row = object()
    mod.rows = rows
    return mod


@pytest.fixture
def harness(tmp_path):
    hd = tmp_path / "harness"
    hd.mkdir()
    (hd / "triage.py").write_text("# stub\n")
    return hd


@pytest.fixture
def evidence(tmp_path):
    root = tmp_path / "evidence"
    (root / "web01-root").mkdir(parents=True)
    return root


class _FakeProc:
    """A minimal subprocess.Popen stand-in: one line of output, then EOF, exit 0."""

    def __init__(self, line: str):
        self.stdout = iter([line + "\n"])
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        pass

    def kill(self):
        pass


def _install_fake_run(monkeypatch, calls):
    """Fake subprocess.Popen: record the argv and fabricate the files each stage would produce."""
    def fake_popen(cmd, cwd=None, stdout=None, stderr=None, text=True, bufsize=1):
        calls.append(cmd)
        sub = cmd[2]
        args = cmd[3:]

        def val(flag):
            return args[args.index(flag) + 1] if flag in args else None

        if sub in ("scan", "wintriage", "artifacts", "winevt", "memory-import", "carbonblack"):
            # single-case kinds: scan writes to --out; the others to <cases>/<label>. carbonblack without
            # --host names the case from the hostname in the export: <host>_cb.
            if "--out" in args:
                out = Path(val("--out"))
            else:
                out = Path(val("--cases")) / (val("--name") or val("--host") or "synthhost01_cb")
            out.mkdir(parents=True, exist_ok=True)
            (out / "findings.jsonl").write_text("{}\n")
        elif sub == "evidencelab-export":
            cases_dir = Path(val("--case"))
            export = Path(val("--out"))
            for cd in cases_dir.iterdir():
                if (cd / "findings.jsonl").is_file():
                    d = export / cd.name
                    d.mkdir(parents=True, exist_ok=True)
                    (d / "evidencelab_bundle.json").write_text(json.dumps(
                        [{"_record_type": "triage_finding", "id": "F1", "severity": "high", "title": "t"}]))
        # sweep / ask: nothing to fabricate
        return _FakeProc(f"{sub}: ok")

    monkeypatch.setattr(R.subprocess, "Popen", fake_popen)


def test_scan_pipeline_builds_commands_and_ingests(monkeypatch, harness, evidence, tmp_path):
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())

    seen = {}

    def fake_ingest_case(case_id, records, cur=None, job_id=None):
        seen.update(case_id=case_id, n=len(records), job_id=job_id)
        return len(records)

    monkeypatch.setattr(ING, "ingest_case", fake_ingest_case)

    res = R.run_triage(
        case_id="C1", evidence_path="web01-root", evidence_kind="linux_image",
        host_label="web01", use_llm=False, job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )

    assert res["status"] == "ok"
    assert res["total_inserted"] == 1
    assert res["cases"] == ["web01"]
    assert seen["case_id"] == "C1"

    scan = next(c for c in calls if c[2] == "scan")
    assert "--root" in scan and "--host" in scan and "--out" in scan
    assert "--no-llm" in scan                       # LLM off -> deterministic
    assert any(c[2] == "evidencelab-export" for c in calls)
    assert not any(c[2] in ("sweep", "ask") for c in calls)


def test_llm_and_sweep_ask_stages_run_when_enabled(monkeypatch, harness, evidence, tmp_path):
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)

    res = R.run_triage(
        case_id="C1", evidence_path="web01-root", evidence_kind="linux_image",
        host_label="web01", use_llm=True, run_sweep=True, run_ask=True,
        llm_url="http://model:1234/v1", llm_model="m", job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    assert res["status"] == "ok"
    scan = next(c for c in calls if c[2] == "scan")
    assert "--llm-api" in scan and "--no-llm" not in scan
    assert any(c[2] == "sweep" for c in calls)
    assert any(c[2] == "ask" for c in calls)


def test_sweep_ask_skipped_without_llm(monkeypatch, harness, evidence, tmp_path):
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)

    res = R.run_triage(
        case_id="C1", evidence_path="web01-root", evidence_kind="linux_image",
        host_label="web01", use_llm=False, run_sweep=True, run_ask=True, job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    assert res["status"] == "ok"
    assert not any(c[2] in ("sweep", "ask") for c in calls)


def test_memory_kind_omits_collection_flags(monkeypatch, harness, evidence, tmp_path):
    """memory-import takes the LLM flags only; --incident-start/--iocs must not reach it (argparse
    rejects the whole command otherwise). scan/artifacts still get them (they use _add_common)."""
    (evidence / "mem-run").mkdir()
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)

    res = R.run_triage(
        case_id="C1", evidence_path="mem-run", evidence_kind="memory",
        host_label="pxy02", use_llm=False, incident_start="2026-10-28T06:37",
        iocs=["/evidence/iocs/c.json"], job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    assert res["status"] == "ok"
    mi = next(c for c in calls if c[2] == "memory-import")
    assert "--incident-start" not in mi
    assert "--iocs" not in mi
    assert "--no-llm" in mi


def test_home_net_reaches_all_triage_kinds(monkeypatch, harness, evidence, tmp_path):
    """Case HOME_NET reaches the harness as --home-net for every triage kind that classifies IPs:
    scan, memory-import, wintriage and winevt all accept it now (consistency)."""
    (evidence / "mem-run").mkdir()
    (evidence / "winvol").mkdir()
    (evidence / "evtx").mkdir()
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)
    hn = ["214.28.0.0/16", "164.214.0.0/16"]

    def run(kind, path, label):
        calls: list = []
        _install_fake_run(monkeypatch, calls)
        R.run_triage(
            case_id="C1", evidence_path=path, evidence_kind=kind,
            host_label=label, use_llm=False, home_net=hn, job_id=None,
            work_dir=str(tmp_path / f"work-{label}"), harness_dir=str(harness), evidence_root=str(evidence),
        )
        return calls

    (evidence / "json_proc_docs").mkdir()
    for kind, path, label, sub in [
        ("linux_image", "web01-root", "web01", "scan"),
        ("memory", "mem-run", "pxy03", "memory-import"),
        ("windows_volume", "winvol", "win01", "wintriage"),
        ("winevt", "evtx", "win02", "winevt"),
        ("carbonblack", "json_proc_docs", "app22", "carbonblack"),
    ]:
        cmd = next(c for c in run(kind, path, label) if c[2] == sub)
        assert "--home-net" in cmd, f"{sub} missing --home-net"
        i = cmd.index("--home-net")
        assert cmd[i + 1:i + 3] == hn, f"{sub} --home-net args wrong"


def test_collection_flags_reach_scan(monkeypatch, harness, evidence, tmp_path):
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)

    R.run_triage(
        case_id="C1", evidence_path="web01-root", evidence_kind="linux_image",
        host_label="web01", use_llm=False, incident_start="2026-10-28T06:37",
        iocs=["/evidence/iocs/c.json"], job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    scan = next(c for c in calls if c[2] == "scan")
    assert "--incident-start" in scan and "2026-10-28T06:37" in scan
    assert "--iocs" in scan


def test_every_ioc_file_reaches_the_harness(monkeypatch, harness, evidence, tmp_path):
    """--iocs is nargs='*' in the harness (not append): repeating the flag kept only the last file, so all
    files must follow one --iocs."""
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)
    R.run_triage(
        case_id="C1", evidence_path="web01-root", evidence_kind="linux_image", host_label="web01",
        use_llm=False, iocs=["/evidence/iocs/a.json", "/evidence/iocs/b.txt"], job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    scan = next(c for c in calls if c[2] == "scan")
    assert scan.count("--iocs") == 1
    i = scan.index("--iocs")
    assert scan[i + 1:i + 3] == ["/evidence/iocs/a.json", "/evidence/iocs/b.txt"]


def test_carbonblack_workbook_named_from_export(monkeypatch, harness, evidence, tmp_path):
    """Carbon Black export (here the API script's workbook, a file): --input/--cases, no --host when the
    form gives no label (the harness names the case <host>_cb), IOCs + incident start passed (carbonblack
    takes them though not the rest of _add_common), extra scan options withheld, carbonblack ask set."""
    run_dir = evidence / "app22_12-01-2026_11_00_00Z_12_00_00Z"
    run_dir.mkdir()
    (run_dir / "CB_Query_Results.xlsx").write_bytes(b"PK")
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)

    res = R.run_triage(
        case_id="C1", evidence_path=f"{run_dir.name}/CB_Query_Results.xlsx", evidence_kind="carbonblack",
        use_llm=True, run_ask=True, llm_url="http://model:1234/v1", llm_model="m",
        iocs=["/evidence/iocs/a.json", "/evidence/iocs/b.txt"], incident_start="2026-10-28T06:37",
        extra_args=["--hash-all"], home_net=["214.28.0.0/16"], job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    assert res["status"] == "ok", res
    assert res["cases"] == ["synthhost01_cb"]
    cb = next(c for c in calls if c[2] == "carbonblack")
    assert cb[cb.index("--input") + 1].endswith("CB_Query_Results.xlsx")
    assert "--cases" in cb and "--host" not in cb
    i = cb.index("--iocs")
    assert cb[i + 1:i + 3] == ["/evidence/iocs/a.json", "/evidence/iocs/b.txt"]
    assert cb[cb.index("--incident-start") + 1] == "2026-10-28T06:37"
    assert "--hash-all" not in cb                       # not a carbonblack option: argparse would reject it
    assert cb[-2:] == ["--home-net", "214.28.0.0/16"]   # nargs='*': last, so it takes only CIDRs
    ask = next(c for c in calls if c[2] == "ask")
    assert ask[ask.index("--questions") + 1] == "carbonblack"


def test_carbonblack_host_label_is_passed(monkeypatch, harness, evidence, tmp_path):
    (evidence / "json_proc_docs").mkdir()
    calls: list = []
    _install_fake_run(monkeypatch, calls)
    monkeypatch.setitem(sys.modules, "psycopg", _fake_psycopg())
    monkeypatch.setattr(ING, "ingest_case", lambda *a, **k: 1)
    res = R.run_triage(
        case_id="C1", evidence_path="json_proc_docs", evidence_kind="carbonblack", host_label="app22 cb",
        use_llm=False, job_id=None,
        work_dir=str(tmp_path / "work"), harness_dir=str(harness), evidence_root=str(evidence),
    )
    assert res["cases"] == ["app22-cb"]
    cb = next(c for c in calls if c[2] == "carbonblack")
    assert cb[cb.index("--host") + 1] == "app22-cb"


def test_unknown_kind_is_an_error(harness, evidence):
    res = R.run_triage(case_id="C1", evidence_path="web01-root", evidence_kind="nope",
                       harness_dir=str(harness), evidence_root=str(evidence), job_id=None)
    assert res["status"] == "error"


def test_missing_harness_is_an_error(tmp_path, evidence):
    res = R.run_triage(case_id="C1", evidence_path="web01-root", evidence_kind="linux_image",
                       harness_dir=str(tmp_path / "no-harness"), evidence_root=str(evidence), job_id=None)
    assert res["status"] == "error"
    assert "harness" in res["error"].lower()


def test_evidence_outside_root_is_refused(harness, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    res = R.run_triage(case_id="C1", evidence_path=str(outside), evidence_kind="linux_image",
                       harness_dir=str(harness), evidence_root=str(tmp_path / "evroot"), job_id=None)
    assert res["status"] == "error"
