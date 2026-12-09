"""forensic-triage-harness plugin ingest: the JSON arrays `forensic-triage evidencelab-export` writes.

Every handler has the EvidenceLab signature `handler(case_id, records) -> inserted`. `ingest_case` takes the bundle
(`evidencelab_bundle.json`: records of every type, each with `_record_type`) and routes each record to its type; a
record without `_record_type` is typed from its fields. The database modules are imported inside the functions that
need them, so the parsers run (and are tested) without PostgreSQL."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

log = logging.getLogger(__name__)

PLUGIN = "sphinx-plugin-triage"
SOURCE_TOOL = "forensic-triage-harness"

# record type -> the fields, in order, whose value is the record's time
RECORD_TYPES: dict[str, tuple[str, ...]] = {
    "triage_host": ("timestamp", "log_first", "reference_time_latest_log_write"),
    "triage_finding": ("timestamp", "ts", "first_seen"),
    "triage_timeline": ("timestamp", "timestamp_utc", "ts"),
    "triage_indicator": ("timestamp", "first_seen", "last_seen"),
    "triage_command": ("timestamp", "ts"),
    "triage_memory_process": ("timestamp", "created_utc"),
    "triage_memory_connection": ("timestamp", "created_utc"),
    "triage_ask_answer": ("timestamp", "finished_utc", "started_utc"),
    "triage_sweep_observation": ("timestamp", "mtime"),
}

_FORMATS = ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M", "%Y-%m-%d")


def parse_ts(value) -> datetime | None:
    """A harness timestamp (ISO 8601 with Z or offset, space-separated, or epoch seconds) as an aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            secs = float(value)
            if secs > 1e11:                 # milliseconds
                secs /= 1000.0
            return datetime.fromtimestamp(secs, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if not s or s.lower() in ("none", "null", "nan", "-", "?"):
        return None
    if s.endswith(" UTC"):
        s = s[:-4]
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        dt = None
        for fmt in _FORMATS:
            try:
                dt = datetime.strptime(iso, fmt)
                break
            except ValueError:
                continue
    if dt is None:
        try:
            secs = float(s)
            return parse_ts(secs) if secs > 1e8 else None
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def guess_type(raw: dict) -> str | None:
    """The record type of a bundle row that lost its `_record_type`, from the fields the harness writes."""
    keys = set(raw)
    if "hostinfo" in keys or "coverage" in keys:
        return "triage_host"
    if "behaviours" in keys and "path" in keys and ("attention" in keys or "reasons" in keys):
        return "triage_sweep_observation"
    if "statements" in keys and "question" in keys:
        return "triage_ask_answer"
    if "cmdline" in keys and "pid" in keys and ("ppid" in keys or "seen_in" in keys):
        return "triage_memory_process"
    if "local" in keys and "foreign" in keys and "proto" in keys:
        return "triage_memory_connection"
    if "cmd" in keys and ("ts" in keys or "ts_basis" in keys or "seq" in keys):
        return "triage_command"
    if "timestamp_utc" in keys and ("kind" in keys or "time_basis" in keys):
        return "triage_timeline"
    if "value" in keys and "type" in keys and ("first_seen" in keys or "count" in keys or "finding_ids" in keys):
        return "triage_indicator"
    if "severity" in keys and "title" in keys:
        return "triage_finding"
    return None


def strip_nul(obj):
    """Recursively drop U+0000 (NUL) from every string in a record. PostgreSQL
    jsonb/text cannot store a NUL, so a finding that captured raw binary -- e.g.
    a log or hexdump excerpt that ran off the end of printable text -- otherwise
    fails the insert with 'unsupported Unicode escape sequence \\u0000'. NUL
    carries no forensic meaning in a quoted excerpt, so removing it is safe; the
    surrounding text (and any U+FFFD replacement chars) is kept intact."""
    if isinstance(obj, str):
        return obj.replace("\x00", "") if "\x00" in obj else obj
    if isinstance(obj, dict):
        return {(k.replace("\x00", "") if isinstance(k, str) else k): strip_nul(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [strip_nul(v) for v in obj]
    return obj


def prepare(record_type: str, raw: dict) -> tuple[dict, datetime | None]:
    """The record as stored (every harness field kept, bundle marker removed, a few normalised aliases) and its time."""
    rec = {k: v for k, v in raw.items() if k != "_record_type"}
    rec["_source_tool"] = SOURCE_TOOL
    if record_type == "triage_finding":
        sev = str(rec.get("severity") or "").strip().lower()
        if sev:
            rec["severity"] = sev
        if "finding_id" not in rec and rec.get("id") is not None:
            rec["finding_id"] = rec["id"]
    elif record_type == "triage_memory_connection":
        for side in ("local", "foreign"):
            val = str(rec.get(side) or "")
            if ":" in val and f"{side}_port" not in rec:
                host, _, port = val.rpartition(":")
                if port.isdigit():
                    rec[f"{side}_addr"], rec[f"{side}_port"] = host.strip("[]"), int(port)
    elif record_type == "triage_ask_answer":
        stmts = rec.get("statements")
        if isinstance(stmts, list):
            rec["statement_count"] = len(stmts)
            rec["cited_files"] = sorted({e.get("path") for s in stmts if isinstance(s, dict)
                                         for e in (s.get("evidence") or []) if isinstance(e, dict) and e.get("path")})
    elif record_type == "triage_sweep_observation":
        bhv = rec.get("behaviours")
        if isinstance(bhv, list):
            rec["behaviour_count"] = len(bhv)
            rec["observed_count"] = sum(1 for b in bhv if isinstance(b, dict)
                                        and str(b.get("status")).lower() == "observed")
            rec["verified_count"] = sum(1 for b in bhv if isinstance(b, dict)
                                        and str(b.get("check", "")).startswith("verified"))
        att = str(rec.get("attention") or "none").strip().lower()
        if att in ("none", "low", "medium", "high"):
            rec["attention"] = att
        refs = rec.get("references")
        if isinstance(refs, dict):          # flatten the referenced values so entity extraction sees them
            flat = []
            for vals in refs.values():
                if isinstance(vals, list):
                    flat += [str(v) for v in vals if v]
            if flat:
                rec["referenced"] = flat
    rec = strip_nul(rec)  # jsonb cannot store U+0000; drop it before dump/insert and entity extraction
    ts = None
    for key in RECORD_TYPES.get(record_type, ("timestamp",)):
        ts = parse_ts(rec.get(key))
        if ts is not None:
            break
    return rec, ts


def _db():
    """Database access, imported late so the parsers above need no PostgreSQL."""
    from sphinx.core.db import get_cursor
    from sphinx.core.entity_extractor import extract_and_store
    return get_cursor, extract_and_store


def _insert_records(cur, case_id: str, record_type: str, records: list[dict],
                    job_id: int | None, extract_and_store) -> tuple[int, int]:
    """Insert prepared records with the given cursor. The caller owns the transaction."""
    inserted = skipped = 0
    for raw in records:
        if not isinstance(raw, dict):
            skipped += 1
            continue
        rec, ts = prepare(record_type, raw)
        cur.execute(
            """INSERT INTO records (case_id, record_type, source_plugin, raw, ts, job_id)
               VALUES (%s, %s, %s, %s, %s, %s)
               RETURNING id""",
            (case_id, record_type, PLUGIN, json.dumps(rec, default=str), ts, job_id),
        )
        record_id = cur.fetchone()["id"]
        extract_and_store(case_id, record_id, rec, cur=cur)
        inserted += 1
    return inserted, skipped


def _ingest(case_id: str, record_type: str, records: list[dict],
            cur=None, job_id: int | None = None) -> int:
    """Insert records of one type. With *cur*, the caller's transaction is used and committed by the
    caller (the path the in-cockpit `triage_run` takes, tagging every row with *job_id*); without it a
    pooled cursor is opened and committed here (the evidence-upload route)."""
    if record_type not in RECORD_TYPES:
        raise ValueError(f"{record_type} is not a forensic-triage record type")
    get_cursor, extract_and_store = _db()
    if cur is not None:
        inserted, skipped = _insert_records(cur, case_id, record_type, records, job_id, extract_and_store)
    else:
        with get_cursor() as own:
            inserted, skipped = _insert_records(own, case_id, record_type, records, job_id, extract_and_store)
            own.connection.commit()
    if skipped:
        log.warning("%s: %d %s entries were not objects and were skipped", case_id, skipped, record_type)
    log.info("Ingested %d %s records for case %s", inserted, record_type, case_id)
    return inserted


def ingest_case(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    """The bundle: every record of a case, routed by `_record_type` (or by its fields when that is missing)."""
    groups: dict[str, list[dict]] = {}
    unknown = 0
    for raw in records:
        if not isinstance(raw, dict):
            unknown += 1
            continue
        rtype = raw.get("_record_type") or guess_type(raw)
        if rtype not in RECORD_TYPES:
            unknown += 1
            continue
        groups.setdefault(rtype, []).append(raw)
    if unknown:
        log.warning("%s: %d bundle entries had no recognisable forensic-triage record type and were skipped",
                    case_id, unknown)
    total = 0
    for rtype in RECORD_TYPES:            # hosts first, then findings, so the dashboard sees the case shape early
        if rtype in groups:
            total += _ingest(case_id, rtype, groups[rtype], cur=cur, job_id=job_id)
    return total


def ingest_host(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_host", records, cur=cur, job_id=job_id)


def ingest_finding(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_finding", records, cur=cur, job_id=job_id)


def ingest_timeline(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_timeline", records, cur=cur, job_id=job_id)


def ingest_indicator(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_indicator", records, cur=cur, job_id=job_id)


def ingest_command(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_command", records, cur=cur, job_id=job_id)


def ingest_memory_process(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_memory_process", records, cur=cur, job_id=job_id)


def ingest_memory_connection(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_memory_connection", records, cur=cur, job_id=job_id)


def ingest_ask_answer(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_ask_answer", records, cur=cur, job_id=job_id)


def ingest_sweep_observation(case_id: str, records: list[dict], cur=None, job_id: int | None = None) -> int:
    return _ingest(case_id, "triage_sweep_observation", records, cur=cur, job_id=job_id)
