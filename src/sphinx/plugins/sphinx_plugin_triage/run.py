"""Run the forensic-triage-harness from inside EvidenceLab and ingest the result.

This executes in the REPL container (it has the forensic tools and a DB writer DSN), driven over the
socket by `repl_client.triage_run`, exactly as `pcap_convert` is. It runs the harness against evidence
the analyst points at (a server-side path), then `evidencelab-export`, then feeds the JSON through the
triage plugin's own ingest handlers into `records` — tagged with the `background_jobs` id so the case UI
counts and groups them. The harness stays its own repo (bind-mounted read-only at HARNESS_DIR); nothing
here reimplements it.

Pipeline per run:
  1. a kind-specific harness command (scan / artifacts / wintriage / winevt / memory-import / carbonblack)
     -> case dir(s)
  2. optional `sweep` and `ask` passes over each case dir (need a model)
  3. `evidencelab-export` -> JSON bundle per case
  4. ingest every bundle into the one EvidenceLab case_id this run belongs to
"""

from __future__ import annotations

import collections
import json
import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)

# How much of a subcommand's output to keep in the job log (bounded rolling tail),
# and the minimum gap between live progress pushes to the background_jobs row.
_HARNESS_TAIL_LINES = 80
_PROGRESS_THROTTLE_S = 10.0

# evidence kind -> how to build the primary harness command.
#   builder(label, evidence, cases_dir) -> (subcommand, args-before-common)
# scan writes its one case straight to --out; the others write <cases_dir>/<name>.
# "common": the subcommand accepts the harness's _add_common group (--iocs, --incident-start, ...).
# Only scan and artifacts do; wintriage/winevt/memory-import take the LLM flags only, so handing
# them --incident-start / --iocs makes argparse reject the whole command.
# "iocs": accepts --iocs / --incident-start on its own without the rest of _add_common (carbonblack).
# "auto_label": with no host label from the form, let the harness name the case (carbonblack uses the
#   hostname in the export, "<host>_cb"); the folder / file name would only say json_proc_docs.
# "questions": the bundled `ask` question set for this kind (default collected_files).
KINDS: dict[str, dict] = {
    "linux_image": {
        "label": "Linux disk image (mounted root)",
        "common": True,
        "home_net": True,
        "build": lambda lbl, ev, cases: ("scan", ["--root", ev, "--host", lbl, "--out", str(cases / lbl)]),
    },
    "artifacts": {
        "label": "Collected-files folder (EXE/DLL/scripts/EVTX/archives)",
        "common": True,
        "home_net": True,
        "build": lambda lbl, ev, cases: ("artifacts", ["--input", ev, "--cases", str(cases), "--name", lbl]),
    },
    "windows_volume": {
        "label": "Windows volume (mounted NTFS or extracted folder)",
        "common": False,
        "home_net": True,
        "build": lambda lbl, ev, cases: ("wintriage", ["--root", ev, "--cases", str(cases), "--host", lbl]),
    },
    "winevt": {
        "label": "Windows event logs (.evtx files/dir)",
        "common": False,
        "home_net": True,
        "build": lambda lbl, ev, cases: ("winevt", ["--evtx", ev, "--cases", str(cases), "--host", lbl]),
    },
    "memory": {
        "label": "Memory triage run (Volatility4AirGap output)",
        "common": False,
        "home_net": True,
        "questions": "memory_linux",
        "build": lambda lbl, ev, cases: ("memory-import", ["--run", ev, "--cases", str(cases), "--host", lbl]),
    },
    "carbonblack": {
        # the API script's json_proc_docs folder, its CB_Query_Results.xlsx, or the whole run folder
        # (the harness then reads the JSON and skips the workbook/CSV copies of the same processes)
        "label": "Carbon Black EDR export (JSON folder, XLSX workbook or run folder)",
        "common": False,
        "iocs": True,
        "home_net": True,
        "auto_label": True,
        "questions": "carbonblack",
        "build": lambda lbl, ev, cases: ("carbonblack", ["--input", ev, "--cases", str(cases)]
                                         + (["--host", lbl] if lbl else [])),
    },
}

# All harness triage subcommands accept --home-net (org-owned routable ranges treated as internal):
# scan/artifacts via _add_common, and memory-import/wintriage/winevt/carbonblack explicitly. The
# per-kind "home_net" flag and the withhold logic in run_triage stay so a future kind that doesn't
# accept it is handled safely rather than crashing argparse.

STAGES = ["collect", "sweep", "ask", "export", "ingest", "done"]

_LABEL_RX = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(text: str) -> str:
    s = _LABEL_RX.sub("-", str(text).strip()).strip("-")
    return s[:64] or "host"


def _ingest_db_url() -> str:
    return os.environ.get("INGEST_DATABASE_URL") or os.environ.get(
        "DATABASE_URL", "postgresql://sphinx:changeme@db:5432/sphinx")


def _progress_db_url() -> str:
    return os.environ.get("DATABASE_URL", "postgresql://sphinx:changeme@db:5432/sphinx")


def _harness_dir(explicit: str | None) -> Path:
    d = Path(explicit or os.environ.get("HARNESS_DIR", "/opt/harness"))
    if not (d / "triage.py").is_file():
        raise FileNotFoundError(
            f"harness not found at {d} (expected {d}/triage.py). Clone Sphinx-AxIS/forensic-triage-harness "
            f"on the host and mount it read-only, or set HARNESS_DIR.")
    return d


def _resolve_evidence(evidence_path: str, evidence_root: str | None) -> Path:
    """The evidence path, required to resolve inside an allowed root (no traversal out of it)."""
    roots = [Path(r).resolve() for r in
             [evidence_root, os.environ.get("EVIDENCE_ROOT", "/evidence"), "/app/data"] if r]
    ev = Path(evidence_path)
    if not ev.is_absolute():
        ev = (roots[0] / evidence_path) if roots else ev
    ev = ev.resolve()
    if not ev.exists():
        raise FileNotFoundError(f"evidence path does not exist in the container: {ev}")
    if roots and not any(ev == r or r in ev.parents for r in roots):
        raise PermissionError(
            f"evidence path {ev} is outside the allowed roots {', '.join(str(r) for r in roots)}")
    return ev


def _llm_args(use_llm: bool, llm_url: str | None, llm_model: str | None, llm_api_key: str | None) -> list[str]:
    if not use_llm:
        return ["--no-llm"]
    args = ["--llm-api", "openai"]
    url = llm_url or os.environ.get("TRIAGE_LLM_URL") or os.environ.get("LM_STUDIO_URL")
    model = llm_model or os.environ.get("TRIAGE_LLM_MODEL")
    key = llm_api_key or os.environ.get("TRIAGE_LLM_API_KEY")
    if url:
        args += ["--llm-url", url]
    if model:
        args += ["--model", model]
    if key:
        args += ["--llm-api-key", key]
    return args


class _Progress:
    """Writes stage/pct to the background_jobs row on its own connection (never poisoned by ingest)."""

    def __init__(self, job_id: int | None):
        self.job_id = job_id
        self.summary: dict = {"tool": "forensic-triage-harness", "stages": {}}
        self._conn = None
        if job_id:
            try:
                import psycopg
                self._conn = psycopg.connect(_progress_db_url())
            except Exception as e:  # progress is best-effort
                log.warning("triage_run: no progress connection: %s", e)

    def set(self, stage: str, pct: int, **extra) -> None:
        self.summary["stage"] = stage
        self.summary["pct"] = pct
        self.summary.update(extra)
        self.summary.setdefault("stages", {})[stage] = self.summary["stages"].get(stage, "running")
        self._write(None)

    def mark(self, stage: str, state: str) -> None:
        self.summary.setdefault("stages", {})[stage] = state
        self._write(None)

    def finish(self, final_status: str, **extra) -> None:
        extra.pop("status", None)   # the DB status column is the positional arg, not a summary key
        self.summary.update(extra)
        self.summary["stage"] = "done" if final_status == "done" else self.summary.get("stage", "")
        self.summary["pct"] = 100 if final_status == "done" else self.summary.get("pct", 0)
        self._write(final_status)

    def _write(self, status: str | None) -> None:
        if not self._conn:
            return
        try:
            from psycopg.types.json import Jsonb
            with self._conn.cursor() as cur:
                if status:
                    cur.execute("UPDATE background_jobs SET status=%s, summary=%s, updated_at=now() WHERE id=%s",
                                (status, Jsonb(self.summary), self.job_id))
                else:
                    cur.execute("UPDATE background_jobs SET summary=%s, updated_at=now() WHERE id=%s",
                                (Jsonb(self.summary), self.job_id))
            self._conn.commit()
        except Exception as e:
            log.warning("triage_run: progress write failed: %s", e)

    def close(self) -> None:
        if self._conn:
            try:
                self._conn.close()
            except Exception:
                pass


def _run_harness(
    harness: Path,
    subcmd: str,
    args: list[str],
    timeout: int,
    log_lines: list[str],
    inactivity_timeout: int | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> None:
    """Run one harness subcommand, streaming its merged output.

    ``timeout`` is an absolute wall-clock cap — a backstop, not the primary
    control. When ``inactivity_timeout`` is set, the process is also killed if
    it emits no output for that many seconds: a stall watchdog that resets on
    every line, so a slow-but-advancing run survives while a wedged model dies
    quickly. The harness logs one line per file to stderr as it finishes
    (StreamHandler flushes per record), which is the activity signal the
    watchdog rides on. ``progress_cb`` is invoked (throttled) with the latest
    output line so the job row can show live progress.

    Raises RuntimeError with the output tail on non-zero exit or a watchdog kill.
    """
    cmd = [sys.executable, str(harness / "triage.py"), subcmd, *args]
    log_lines.append("$ triage.py " + subcmd + " " + " ".join(args))
    log.info("triage_run: %s", " ".join(cmd))

    proc = subprocess.Popen(
        cmd, cwd=str(harness),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1,
    )

    # A reader thread drains the pipe into a queue so the main loop can wake on a
    # short poll and check the clocks even while the child is silent (a blocking
    # readline could never time out). Portable across POSIX and Windows.
    lines: "queue.Queue[str | None]" = queue.Queue()

    def _reader() -> None:
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.put(line.rstrip("\n"))
        finally:
            lines.put(None)  # EOF sentinel

    reader = threading.Thread(target=_reader, daemon=True)
    reader.start()

    tail: "collections.deque[str]" = collections.deque(maxlen=_HARNESS_TAIL_LINES)
    now = time.time()
    start = last_activity = last_progress = now
    poll = max(1.0, min(5.0, (inactivity_timeout / 4) if inactivity_timeout else 5.0))
    kill_reason: str | None = None

    while True:
        now = time.time()
        if now - start > timeout:
            kill_reason = f"exceeded hard cap of {timeout}s"
            break
        if inactivity_timeout and now - last_activity > inactivity_timeout:
            kill_reason = f"no output for {inactivity_timeout}s (stalled)"
            break
        try:
            line = lines.get(timeout=poll)
        except queue.Empty:
            continue
        if line is None:
            break  # stream closed — the child is exiting
        last_activity = time.time()
        tail.append(line)
        if progress_cb and last_activity - last_progress >= _PROGRESS_THROTTLE_S:
            last_progress = last_activity
            try:
                progress_cb(line)
            except Exception:  # progress is best-effort, never fatal
                pass

    if kill_reason:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        while True:  # drain whatever was emitted before the kill
            try:
                extra = lines.get_nowait()
            except queue.Empty:
                break
            if extra is not None:
                tail.append(extra)
        log_lines.extend(tail)
        raise RuntimeError(
            f"harness {subcmd} killed: {kill_reason}; last output:\n" + "\n".join(list(tail)[-20:])
        )

    rc = proc.wait()
    reader.join(timeout=5)
    log_lines.extend(tail)
    if rc != 0:
        raise RuntimeError(f"harness {subcmd} exited {rc}:\n" + "\n".join(list(tail)[-20:]))


def _discover_cases(cases_dir: Path) -> list[Path]:
    if not cases_dir.is_dir():
        return []
    return sorted(d for d in cases_dir.iterdir() if d.is_dir() and (d / "findings.jsonl").is_file())


def run_triage(
    *,
    case_id: str,
    evidence_path: str,
    evidence_kind: str,
    host_label: str | None = None,
    run_sweep: bool = False,
    run_ask: bool = False,
    use_llm: bool = False,
    iocs: list[str] | None = None,
    incident_start: str | None = None,
    home_net: list[str] | None = None,
    extra_args: list[str] | None = None,
    job_id: int | None = None,
    work_dir: str | None = None,
    harness_dir: str | None = None,
    evidence_root: str | None = None,
    llm_url: str | None = None,
    llm_model: str | None = None,
    llm_api_key: str | None = None,
    collect_timeout: int = 7200,
    stage_timeout: int = 3600,
    llm_stage_timeout: int | None = None,
    stage_inactivity_timeout: int | None = None,
) -> dict:
    """Run the harness against *evidence_path* and ingest the result into *case_id*. Returns a status dict.

    The LLM stages (sweep/ask) are governed by an inactivity watchdog, not the
    wall-clock ``stage_timeout``: ``stage_inactivity_timeout`` kills a stage that
    goes silent (default 600s — comfortably above the slowest legitimate single
    model call), while ``llm_stage_timeout`` is a generous absolute backstop
    (default 4h). Both can be tuned without a code change via the environment
    (``TRIAGE_STAGE_INACTIVITY`` / ``TRIAGE_LLM_STAGE_TIMEOUT``).
    """
    t0 = time.time()
    prog = _Progress(job_id)
    log_lines: list[str] = []
    if llm_stage_timeout is None:
        llm_stage_timeout = int(os.environ.get("TRIAGE_LLM_STAGE_TIMEOUT", "14400"))
    if stage_inactivity_timeout is None:
        stage_inactivity_timeout = int(os.environ.get("TRIAGE_STAGE_INACTIVITY", "600"))
    try:
        if evidence_kind not in KINDS:
            raise ValueError(f"unknown evidence kind {evidence_kind!r}; one of {sorted(KINDS)}")
        harness = _harness_dir(harness_dir)
        evidence = _resolve_evidence(evidence_path, evidence_root)
        label = _slug(host_label or evidence.stem or evidence.name)
        if (run_sweep or run_ask) and not use_llm:
            log_lines.append("note: sweep/ask need a model; skipped because the run has no LLM")
            run_sweep = run_ask = False

        base = Path(work_dir or f"/app/data/triage_work/{_slug(case_id)}/{job_id or int(t0)}")
        cases_dir = base / "cases"
        export_dir = base / "export"
        cases_dir.mkdir(parents=True, exist_ok=True)

        llm = _llm_args(use_llm, llm_url, llm_model, llm_api_key)
        # --iocs / --incident-start / extra_args are the harness _add_common group; the kinds flagged
        # "common" (scan, artifacts) accept all of it, those flagged "iocs" (carbonblack) only the
        # first two. The LLM flags go to every kind.
        # --iocs is nargs='*' (not append): repeating the flag would keep only the last file, so every
        # file goes after one --iocs.
        ioc_args: list[str] = []
        ioc_files = [i for i in (iocs or []) if str(i).strip()]
        if ioc_files:
            ioc_args += ["--iocs", *ioc_files]
        if incident_start:
            ioc_args += ["--incident-start", incident_start]
        extra = list(extra_args or [])
        kind = KINDS[evidence_kind]
        takes_common = bool(kind.get("common"))
        takes_iocs = takes_common or bool(kind.get("iocs"))
        if ioc_args and not takes_iocs:
            log_lines.append(
                f"note: {evidence_kind} ignores --iocs/--incident-start (its harness subcommand "
                f"doesn't accept them)")
        if extra and not takes_common:
            log_lines.append(f"note: {evidence_kind} ignores the extra scan options {extra}")
        collect_extra = (ioc_args if takes_iocs else []) + (extra if takes_common else [])

        # HOME_NET: the case-level org-owned ranges (same source Suricata uses). Passed to the
        # harness so routable internal ranges (e.g. 214.28.0.0/16) are classified internal, not
        # external. Only for kinds whose subcommand accepts --home-net.
        hn = [c for c in (home_net or []) if str(c).strip()]
        takes_home_net = bool(KINDS[evidence_kind].get("home_net"))
        if hn and not takes_home_net:
            log_lines.append(
                f"note: {evidence_kind} ignores --home-net (its harness subcommand doesn't accept it)")

        # 1. primary collection/triage ------------------------------------------------
        prog.set("collect", 10, kind=evidence_kind, label=label)
        build_label = label if (host_label or not kind.get("auto_label")) else None
        subcmd, pre = kind["build"](build_label, str(evidence), cases_dir)
        primary = pre + collect_extra + llm
        if hn and takes_home_net:
            primary = primary + ["--home-net", *hn]   # nargs='*', kept last so it consumes only CIDRs
        _run_harness(harness, subcmd, primary, collect_timeout, log_lines,
                     progress_cb=lambda ln: prog.set("collect", 10, last=ln[-200:]))
        cases = _discover_cases(cases_dir)
        if not cases:
            raise RuntimeError(f"harness {subcmd} produced no case (no findings.jsonl under {cases_dir})")
        prog.mark("collect", "done")
        prog.set("collect", 40, cases=[c.name for c in cases])

        # 2. optional LLM passes over each case ---------------------------------------
        if run_sweep:
            prog.set("sweep", 50)
            for cd in cases:
                _run_harness(harness, "sweep",
                             ["--case", str(cd), "--out", str(cd / "llm_sweep")] + llm,
                             llm_stage_timeout, log_lines,
                             inactivity_timeout=stage_inactivity_timeout,
                             progress_cb=lambda ln: prog.set("sweep", 50, last=ln[-200:]))
            prog.mark("sweep", "done")
        if run_ask:
            prog.set("ask", 60)
            qset = kind.get("questions") or "collected_files"
            for cd in cases:
                _run_harness(harness, "ask",
                             ["--input", str(cd), "--out", str(cd / "ask"), "--questions", qset] + llm,
                             llm_stage_timeout, log_lines,
                             inactivity_timeout=stage_inactivity_timeout,
                             progress_cb=lambda ln: prog.set("ask", 60, last=ln[-200:]))
            prog.mark("ask", "done")

        # 3. export -------------------------------------------------------------------
        prog.set("export", 70)
        _run_harness(harness, "evidencelab-export",
                     ["--case", str(cases_dir), "--out", str(export_dir)], stage_timeout, log_lines)

        # 4. ingest every bundle into this EvidenceLab case ---------------------------
        prog.set("ingest", 85)
        from sphinx.plugins.sphinx_plugin_triage import ingest as ti
        import psycopg
        inserted = 0
        per_case: dict[str, int] = {}
        conn = psycopg.connect(_ingest_db_url(), row_factory=psycopg.rows.dict_row)
        try:
            with conn.cursor() as cur:
                for cd in cases:
                    bundle = export_dir / cd.name / "evidencelab_bundle.json"
                    if not bundle.is_file():
                        log_lines.append(f"note: no bundle for {cd.name}")
                        continue
                    records = json.loads(bundle.read_text(encoding="utf-8"))
                    n = ti.ingest_case(case_id, records, cur=cur, job_id=job_id)
                    per_case[cd.name] = n
                    inserted += n
            conn.commit()
        finally:
            conn.close()

        elapsed = round(time.time() - t0, 1)
        summary = {
            "status": "ok", "cases": [c.name for c in cases], "per_case": per_case,
            "total_inserted": inserted, "used_llm": use_llm, "ran_sweep": run_sweep, "ran_ask": run_ask,
            "elapsed_s": elapsed, "work_dir": str(base), "log_tail": log_lines[-12:],
        }
        prog.finish("done", **summary)
        log.info("triage_run: ingested %d records across %d case(s) in %ss", inserted, len(cases), elapsed)
        return summary
    except Exception as e:
        elapsed = round(time.time() - t0, 1)
        log.error("triage_run failed: %s", e, exc_info=True)
        summary = {"status": "error", "error": str(e), "elapsed_s": elapsed, "log_tail": log_lines[-12:]}
        prog.finish("failed", **summary)
        return summary
    finally:
        prog.close()
