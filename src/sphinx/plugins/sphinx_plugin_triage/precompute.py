"""forensic-triage-harness plugin precompute: the shape of the harness cases, ready before the RLM loop starts."""

from __future__ import annotations

from typing import Any

PLUGIN = "sphinx-plugin-triage"


def triage_hosts(case_id: str, cur) -> dict[str, Any]:
    """Every harness case (computer / log source) in this EvidenceLab case, with its role and OS."""
    cur.execute(
        """SELECT raw->>'case' AS triage_case,
                  raw->>'host' AS host,
                  raw->>'role' AS role,
                  raw->'hostinfo'->>'hostname' AS hostname,
                  raw->'hostinfo'->>'os' AS os,
                  CASE WHEN jsonb_typeof(raw->'coverage') = 'array' THEN jsonb_array_length(raw->'coverage') ELSE 0 END
                      AS coverage_items
           FROM records
           WHERE case_id = %s AND record_type = 'triage_host'
           ORDER BY 1""",
        (case_id,),
    )
    return {"name": "triage_hosts", "plugin": PLUGIN, "data": cur.fetchall()}


def triage_findings_by_severity(case_id: str, cur) -> dict[str, Any]:
    """Finding counts per harness case and severity, with a few titles each."""
    cur.execute(
        """SELECT * FROM (
               SELECT raw->>'case' AS triage_case,
                      lower(coalesce(raw->>'severity', 'unknown')) AS severity,
                      count(*) AS findings,
                      (array_agg(raw->>'title' ORDER BY raw->>'id'))[1:5] AS sample_titles
               FROM records
               WHERE case_id = %s AND record_type = 'triage_finding'
               GROUP BY 1, 2) s
           ORDER BY triage_case,
                    coalesce(array_position(ARRAY['critical', 'high', 'medium', 'low', 'info'], severity), 99)""",
        (case_id,),
    )
    return {"name": "triage_findings_by_severity", "plugin": PLUGIN, "data": cur.fetchall()}


def triage_flagged_processes(case_id: str, cur) -> dict[str, Any]:
    """Memory-image processes tied to a finding (finding_ids set), with their command lines."""
    cur.execute(
        """SELECT raw->>'case' AS triage_case,
                  raw->>'pid' AS pid,
                  raw->>'ppid' AS ppid,
                  raw->>'parent' AS parent,
                  raw->>'name' AS name,
                  raw->>'cmdline' AS cmdline,
                  raw->>'path' AS path,
                  raw->>'created_utc' AS created_utc,
                  raw->>'finding_ids' AS finding_ids
           FROM records
           WHERE case_id = %s AND record_type = 'triage_memory_process'
                 AND coalesce(raw->>'finding_ids', '') <> ''
           ORDER BY 1, 2""",
        (case_id,),
    )
    return {"name": "triage_flagged_processes", "plugin": PLUGIN, "data": cur.fetchall()}


def triage_ask_answers(case_id: str, cur) -> dict[str, Any]:
    """The harness LLM's answers: question, status, confidence and how many statements kept their evidence."""
    cur.execute(
        """SELECT raw->>'case' AS triage_case,
                  raw->>'id' AS question_id,
                  raw->>'question' AS question,
                  raw->>'status' AS status,
                  raw->>'confidence' AS confidence,
                  left(raw->>'answer', 600) AS answer,
                  CASE WHEN jsonb_typeof(raw->'statements') = 'array'
                       THEN jsonb_array_length(raw->'statements') ELSE 0 END AS statements,
                  CASE WHEN jsonb_typeof(raw->'unsupported_statements') = 'array'
                       THEN jsonb_array_length(raw->'unsupported_statements') ELSE 0 END AS unsupported
           FROM records
           WHERE case_id = %s AND record_type = 'triage_ask_answer'
           ORDER BY 1, 2""",
        (case_id,),
    )
    return {"name": "triage_ask_answers", "plugin": PLUGIN, "data": cur.fetchall()}


def triage_sweep_attention(case_id: str, cur) -> dict[str, Any]:
    """Files the harness `sweep` command read without a question and flagged (attention medium or high): what the
    model said each is, how many behaviours it quoted and verified, and its path. These are a model reading of the
    file, not a signature or rule hit; the verified quotes are the evidence."""
    cur.execute(
        """SELECT raw->>'case' AS triage_case,
                  raw->>'attention' AS attention,
                  raw->>'path' AS path,
                  raw->>'group' AS "group",
                  raw->>'type' AS type,
                  left(raw->>'summary', 500) AS summary,
                  CASE WHEN jsonb_typeof(raw->'behaviours') = 'array'
                       THEN jsonb_array_length(raw->'behaviours') ELSE 0 END AS behaviours,
                  coalesce((raw->>'verified_count')::int, 0) AS verified,
                  array(SELECT jsonb_array_elements_text(raw->'attention_reasons'))[1:3] AS reasons
           FROM records
           WHERE case_id = %s AND record_type = 'triage_sweep_observation'
                 AND lower(coalesce(raw->>'attention', 'none')) IN ('high', 'medium')
           ORDER BY coalesce(array_position(ARRAY['high', 'medium'], lower(raw->>'attention')), 99),
                    raw->>'case', raw->>'path'""",
        (case_id,),
    )
    return {"name": "triage_sweep_attention", "plugin": PLUGIN, "data": cur.fetchall()}
