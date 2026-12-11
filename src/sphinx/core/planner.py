"""Sphinx planner — prompt assembly and LLM conversation management."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from sphinx.core.config import Settings
from sphinx.core.db import get_cursor

log = logging.getLogger(__name__)

# Maximum conversation history tokens before compaction
MAX_HISTORY_MESSAGES = 20


def build_system_prompt(
    case_id: str, plugin_prompts: dict[str, Any],
    mode: str = "investigator", source_case_ids: list[str] | None = None,
) -> str:
    """Assemble the system prompt from core + plugin prompts."""
    if mode == "correlator" and source_case_ids:
        readable_ids = source_case_ids
    else:
        readable_ids = [case_id]

    with get_cursor() as cur:
        # Case metadata
        cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
        case = cur.fetchone()

        # Record type summary (across all readable cases)
        cur.execute(
            """SELECT record_type, count(*) AS cnt
               FROM records WHERE case_id = ANY(%s)
               GROUP BY record_type ORDER BY cnt DESC""",
            (readable_ids,),
        )
        record_types = cur.fetchall()

        # Precomputed results available (across all readable cases)
        cur.execute(
            """SELECT DISTINCT name FROM scratch_precomputed
               WHERE case_id = ANY(%s)""",
            (readable_ids,),
        )
        precomputed = [r["name"] for r in cur.fetchall()]

        # Source case details (for correlator mode)
        source_cases = []
        if mode == "correlator" and source_case_ids:
            cur.execute(
                """SELECT c.id, c.name, count(r.id) AS record_count
                   FROM cases c
                   LEFT JOIN records r ON r.case_id = c.id
                   WHERE c.id = ANY(%s)
                   GROUP BY c.id ORDER BY c.name""",
                (source_case_ids,),
            )
            source_cases = cur.fetchall()

    # Build prompt sections
    sections = []

    sections.append("# Sphinx Investigation REPL\n")
    sections.append(
        "You are an incident response investigator. You write Python code "
        "that executes in a sandboxed REPL connected to a PostgreSQL database "
        "containing forensic evidence.\n"
    )

    sections.append("## Rules\n")
    sections.append(
        "- Write ONLY fenced Python code blocks. No prose outside code.\n"
        "- Do NOT simulate or predict output — the REPL executes your code "
        "and shows you real results.\n"
        "- Set `result` at the end of every step.\n"
        "- When done, set `result = {'status': 'done', 'summary': '...', "
        "'citations': [...]}` — each citation is either an integer database record id "
        "or an evidence file you read, as 'path' or 'path:line' under the evidence root "
        "(e.g. 495 or 'linux.pslist.PsList.csv:212'). Only cite paths that exist.\n"
    )

    sections.append("## Available Tools\n")
    sections.append(
        "- `sql(query, params=())` — execute read-only SQL, returns list of dicts\n"
        "- `query(record_type, fields, where, params, limit)` — query records with auto case_id filter\n"
        "   Example: `query('suricata_alert', \"raw->'alert'->>'signature' AS sig, id\", limit=10)`\n"
        "- `describe()` — list record types and counts\n"
        "- `describe('type')` — show fields for a record type\n"
        "- `get_precomputed('name')` — retrieve pre-computed analytics\n"
        "- `get_docs('topic')` — load on-demand documentation\n"
        "- `search('keyword', limit=20)` — full-text search across records\n"
        "- `trunc(text)` — truncate long output\n"
        "- `stash(key, value)` — save intermediate results to scratch DB\n"
        "- `recall(key)` — retrieve a previously stashed value\n"
    )

    # Evidence filesystem tools — only advertised when a read-only evidence root
    # is actually mounted for this case. These read the raw files a case was built
    # from, which an ingest does not necessarily land in the database.
    try:
        from sphinx.core.evidence_tools import build_evidence_tools
        evidence_roots = build_evidence_tools()["EVIDENCE_ROOTS"]
    except Exception:
        evidence_roots = []
    if evidence_roots:
        sections.append("## Evidence Files (read-only)\n")
        sections.append(
            f"The raw evidence is mounted read-only at: {', '.join(evidence_roots)}. "
            "These tools read it directly — paths are confined to that root, there is "
            "no write or execute, and reads are size-capped. Use them to read what the "
            "database rows only summarise or do not contain at all.\n"
            "- `evidence_roots()` — the directories you may read\n"
            "- `list_evidence(subpath='', pattern='*', recursive=False)` — list files/dirs "
            "(dicts: name, path, kind, size, mtime)\n"
            "- `stat_file(path)` — size/mtime/kind of one path without reading it\n"
            "- `read_file(path, max_bytes=1000000, offset=0, as_text=True)` — read a file; "
            "returns a header line (path + byte window) then the bytes; raise `offset` to page on\n"
            "- `head_file(path, lines=200)` / `tail_file(path, lines=50)` — first/last lines\n"
            "- `grep_evidence(pattern, subpath='', glob='*', regex=False)` — search files line "
            "by line (dicts: path, line_no, line)\n"
            "- `hash_file(path, algo='sha256')` — hash a file to identify or pivot on it\n"
            "Cite a file finding as path + line/byte offset, and quote the exact bytes you read "
            "— never a remembered or paraphrased line.\n"
            "A manifest, report or index file (run-manifest.json, analysis-manifest.json, "
            "findings.json, report.md, summary.txt and the like) is a table of contents listing "
            "what was collected — it is NOT the evidence. Read one only to find the real artifacts, "
            "then open those (the Volatility plugin outputs, logs, and process / network / timeline "
            "tables) and base every finding on what they contain. A verdict citing only a manifest "
            "will be rejected.\n"
        )

    # Mode context
    if mode == "correlator" and source_cases:
        sections.append("## Mode: Cross-Case Correlator\n")
        sections.append(
            "You are analyzing evidence across multiple cases. "
            "All tool functions (describe, search, get_precomputed) query across "
            "all source cases. Findings and results write to the correlation case.\n\n"
        )
        sections.append(f"- Correlation Case (write target): {case['id']} — {case['name']}\n" if case else "")
        sections.append(f"- `READABLE_CASE_IDS` contains all source case IDs\n\n")
        sections.append("### Source Cases\n")
        for sc in source_cases:
            sections.append(f"- {sc['name']} ({sc['id'][:8]}…): {sc['record_count']} records\n")
        sections.append("\n")
    elif case:
        sections.append("## Case\n")
        sections.append(f"- ID: {case['id']}\n")
        sections.append(f"- Name: {case['name']}\n")
        if case.get("home_net"):
            _hn = ', '.join(case['home_net'])
            sections.append(
                f"- HOME_NET (internal / organization-owned ranges): {_hn}\n"
                f"  Treat any IP inside these ranges as INTERNAL, even when it is globally routable "
                f"(these are org-owned public ranges, not RFC1918). Do NOT describe an address in "
                f"HOME_NET as external, foreign, or attacker infrastructure, and disregard the word "
                f'"external" in a finding title or field when the address itself falls in HOME_NET. '
                f"An address is external only if it is outside every HOME_NET range.\n")
        if case.get("victim_ips"):
            sections.append(f"- Victim IPs: {', '.join(case['victim_ips'])}\n")

    # Evidence summary
    if record_types:
        sections.append("## Evidence in Database\n")
        for rt in record_types:
            sections.append(f"- {rt['record_type']}: {rt['cnt']} records\n")

    # Precomputed results
    if precomputed:
        sections.append("## Pre-computed Results Available\n")
        sections.append(
            "Call `get_precomputed('name')` to retrieve:\n"
        )
        for name in precomputed:
            sections.append(f"- {name}\n")

    # Plugin prompts
    for prompt_name, prompt_content in plugin_prompts.items():
        if isinstance(prompt_content, str):
            sections.append(f"\n## {prompt_name}\n")
            sections.append(prompt_content + "\n")

    return "".join(sections)


def build_first_step_message(task_text: str) -> str:
    """Build the user message for step 1 — forces discovery."""
    return (
        f"## Task\n\n{task_text}\n\n"
        f"max_steps=15\n\n"
        "## Step 1 — Discovery (MANDATORY)\n\n"
        "Your first code block MUST do ALL of the following:\n\n"
        "```\n"
        "# 1. List every record type\n"
        "print(describe())\n\n"
        "# 2. Inspect each record type you will query\n"
        "print(describe('suricata_alert'))  # example\n\n"
        "# 3. Check for pre-computed results\n"
        "print(get_precomputed('top_talkers'))  # example\n"
        "```\n\n"
        "Do NOT skip discovery. Do NOT guess field names.\n\n"
        "Reply with ONLY a fenced Python code block. "
        "Do NOT simulate or predict output — the REPL will execute "
        "your code and show you the real results.\n\n"
        "Remember to set `result` at the end of every step."
    )


def build_step_message(step_num: int, stdout: str, error: str | None, result_val: Any = None, stash_keys: list | None = None) -> str:
    """Build a user message with the output from the previous step."""
    parts = [f"## Step {step_num} — REPL Output\n"]

    if stdout:
        parts.append(f"```\n{stdout[:8000]}\n```\n")

    # If no stdout but there's a result, show a truncated summary
    if not stdout and not error and result_val is not None:
        import json
        try:
            result_str = json.dumps(result_val, default=str)
            if len(result_str) > 2000:
                result_str = result_str[:2000] + "... [truncated]"
            parts.append(f"**Result (no print output — use `print()` to see data):**\n```\n{result_str}\n```\n")
        except Exception:
            parts.append("*Step produced a result but no printed output. Use `print()` to see data.*\n")
    if error:
        parts.append(f"**Error:**\n```\n{error}\n```\n")

    # Show stash contents so the model knows what intermediate data is available
    if stash_keys:
        parts.append(f"\n**Stash:** {', '.join(stash_keys)}\n")

    parts.append(
        "\nAnalyze the output above. Write your next code block to continue "
        "the investigation. Set `result` at the end.\n\n"
        "If you have enough evidence to answer the task, set:\n"
        "`result = {'status': 'done', 'summary': '...', 'citations': [...]}`\n"
        "where each citation is an integer record id or a 'path'/'path:line' evidence file you read."
    )

    return "".join(parts)


def compact_history(messages: list[dict]) -> list[dict]:
    """Trim conversation history to stay within context limits.

    Keeps: system prompt, first user message, last N messages.
    """
    if len(messages) <= MAX_HISTORY_MESSAGES:
        return messages

    # Keep system + first user + last messages
    keep_start = 2  # system + first user
    keep_end = MAX_HISTORY_MESSAGES - keep_start - 1
    compacted = messages[:keep_start]
    compacted.append({
        "role": "user",
        "content": (
            f"[Context: {len(messages) - keep_start - keep_end} intermediate "
            "steps were compacted. Continue from the most recent output.]"
        ),
    })
    compacted.extend(messages[-keep_end:])
    return compacted


def call_llm(
    settings: Settings,
    messages: list[dict],
    *,
    temperature: float = 0.0,
    max_tokens: int = 4096,
) -> str:
    """Call the LLM API (OpenAI-compatible). Returns content string."""
    url = f"{settings.lm_studio_url}/chat/completions"

    payload = {
        "model": settings.llm_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }

    with httpx.Client(timeout=300) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()

    content = data["choices"][0]["message"]["content"]

    # Handle empty content (reasoning model exhaustion)
    if not content or not content.strip():
        log.warning("LLM returned empty content — possible reasoning exhaustion")
        return ""

    return content


def extract_code(response: str) -> str | None:
    """Extract the first fenced Python code block from LLM response."""
    import re
    # Match ```python ... ``` or ``` ... ```
    pattern = r"```(?:python)?\s*\n(.*?)```"
    match = re.search(pattern, response, re.DOTALL)
    if match:
        return match.group(1).strip()

    # If no fenced block, check if the entire response looks like code
    lines = response.strip().split("\n")
    if lines and not lines[0].startswith("#") and "=" in lines[0]:
        return response.strip()

    return None