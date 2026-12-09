"""Sphinx RLM loop — step-bounded investigation engine."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

import psycopg

from sphinx.core.config import Settings
from sphinx.core.db import get_cursor
from sphinx.core.evidence_tools import classify_citations, is_index_citation
from sphinx.core.planner import (
    build_first_step_message,
    build_step_message,
    build_system_prompt,
    call_llm,
    compact_history,
    extract_code,
)
from sphinx.core.plugin_loader import get_registry
from sphinx.core.repl_client import ReplClient
from sphinx.core.sandbox import ReplRunner

log = logging.getLogger(__name__)


def _log_step(
    task_id: int,
    step_num: int,
    intent: str,
    code: str,
    stdout: str,
    error: str | None,
    result: Any,
    elapsed_s: float,
) -> None:
    """Write a worklog_step record for audit trail."""
    with get_cursor() as cur:
        cur.execute(
            """INSERT INTO worklog_steps
               (task_id, step_number, intent, code, stdout, stderr, result, elapsed_s)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                task_id,
                step_num,
                intent,
                code,
                stdout,
                error or "",
                json.dumps(result) if result else "{}",
                elapsed_s,
            ),
        )
        cur.connection.commit()


def _update_task_status(task_id: int, status: str) -> None:
    """Update task status and timestamps."""
    with get_cursor() as cur:
        if status == "running":
            cur.execute(
                "UPDATE tasks SET status = %s, started_at = now() WHERE id = %s",
                (status, task_id),
            )
        elif status in ("done", "failed"):
            cur.execute(
                "UPDATE tasks SET status = %s, completed_at = now() WHERE id = %s",
                (status, task_id),
            )
        else:
            cur.execute(
                "UPDATE tasks SET status = %s WHERE id = %s",
                (status, task_id),
            )
        cur.connection.commit()


def _store_finding(
    case_id: str,
    task_id: int,
    summary: str,
    citations: list[int],
    file_citations: list[str] | None = None,
) -> None:
    """Store a finding from a completed investigation.

    ``citations`` are integer database record ids; ``file_citations`` are raw
    evidence-file references (``path`` or ``path:line``) for findings drawn from
    files the task read directly.

    The explicit ``::int[]`` / ``::text[]`` casts keep an empty list from being
    sent as an untyped parameter. If the ``file_citations`` column is absent
    (migration 017 not yet applied on this db — e.g. the api service was never
    restarted after the pull), the finding is still stored without its file
    references rather than lost, and the operator is told to apply the migration.
    """
    citations = citations or []
    file_citations = file_citations or []
    with get_cursor() as cur:
        try:
            cur.execute(
                """INSERT INTO findings (case_id, task_id, title, body, evidence_ids, file_citations)
                   VALUES (%s, %s, %s, %s, %s::int[], %s::text[])""",
                (case_id, task_id, summary[:200], summary, citations, file_citations),
            )
        except psycopg.errors.UndefinedColumn:
            cur.connection.rollback()
            log.error(
                "Task %d: findings.file_citations column missing — apply migration 017 "
                "(restart the api service so bootstrap runs). Storing finding without "
                "file citations.",
                task_id,
            )
            cur.execute(
                """INSERT INTO findings (case_id, task_id, title, body, evidence_ids)
                   VALUES (%s, %s, %s, %s, %s::int[])""",
                (case_id, task_id, summary[:200], summary, citations),
            )
        cur.connection.commit()


def run_task(
    settings: Settings, case_id: str, task_id: int,
    mode: str = "investigator", source_case_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Execute an investigation task using the RLM loop.

    Returns a summary dict with status, steps taken, and findings.
    """
    max_steps = settings.rlm_max_steps
    timeout = settings.rlm_max_step_seconds

    # Get task details
    with get_cursor() as cur:
        cur.execute("SELECT * FROM tasks WHERE id = %s", (task_id,))
        task = cur.fetchone()
        if not task:
            return {"status": "error", "error": "Task not found"}

    task_text = f"{task['title']}\n\n{task['description']}" if task["description"] else task["title"]

    # Build system prompt with plugin prompts
    registry = get_registry()
    system_prompt = build_system_prompt(
        case_id, registry.prompts,
        mode=mode, source_case_ids=source_case_ids,
    )

    # Initialize conversation
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": build_first_step_message(task_text)},
    ]

    # Initialize REPL — try Docker socket first, fall back to in-process
    repl_client = ReplClient()
    use_docker_repl = repl_client.connect()
    repl = None

    if use_docker_repl:
        repl_client.init_session(case_id, task_id, mode=mode, source_case_ids=source_case_ids)
        log.info("Using Docker REPL container for task %d (mode=%s)", task_id, mode)
    else:
        repl = ReplRunner(case_id, task_id, timeout=timeout, mode=mode, source_case_ids=source_case_ids)
        log.info("Using in-process REPL for task %d (mode=%s, Docker REPL unavailable)", task_id, mode)

    _update_task_status(task_id, "running")
    log.info("Starting RLM loop for task %d (max %d steps)", task_id, max_steps)

    final_result = None
    last_code = ""
    repeat_count = 0

    for step in range(1, max_steps + 1):
        log.info("Task %d — Step %d/%d", task_id, step, max_steps)

        # Compact history if needed
        messages = compact_history(messages)

        # Call LLM
        try:
            response = call_llm(settings, messages, temperature=0.0, max_tokens=4096)
        except Exception as e:
            log.error("LLM call failed at step %d: %s", step, e)
            _log_step(task_id, step, "llm_call_failed", "", "", str(e), None, 0)
            break

        if not response:
            log.warning("LLM returned empty response at step %d", step)
            _log_step(task_id, step, "empty_response", "", "", "Empty LLM response", None, 0)
            break

        # Extract code
        code = extract_code(response)
        if not code:
            log.warning("No code block found in LLM response at step %d", step)
            _log_step(task_id, step, "no_code", "", response, "No code block found", None, 0)
            # Add response to conversation and try again
            messages.append({"role": "assistant", "content": response})
            messages.append({
                "role": "user",
                "content": "You must reply with a fenced Python code block. Try again.",
            })
            continue

        # Detect repeated code — if the model generates the same code 2+ times,
        # force it to change approach
        if code.strip() == last_code.strip():
            repeat_count += 1
            if repeat_count >= 2:
                log.warning("Task %d: code repeated %d times at step %d, forcing new approach", task_id, repeat_count, step)
                messages.append({"role": "assistant", "content": f"```python\n{code}\n```"})
                messages.append({"role": "user", "content": (
                    "You are repeating the same code. This code has already been executed "
                    "and the results are stashed. Use `recall(key)` to retrieve stashed "
                    "data, then ANALYZE it — do not re-query. Print your analysis and "
                    "produce a final result with `status: 'done'`."
                )})
                continue
        else:
            repeat_count = 0
        last_code = code

        # Execute code
        if use_docker_repl:
            step_result = repl_client.execute(code, timeout=timeout)
        else:
            step_result = repl.execute(code)

        # Log the step
        _log_step(
            task_id,
            step,
            f"step_{step}",
            code,
            step_result.get("stdout", ""),
            step_result.get("error"),
            step_result.get("result"),
            step_result.get("elapsed_s", 0),
        )

        # Add to conversation
        messages.append({"role": "assistant", "content": f"```python\n{code}\n```"})

        # Check if done (never accept 'done' on the first 2 steps — force deeper analysis)
        result_val = step_result.get("result")
        if isinstance(result_val, dict) and result_val.get("status") == "done" and step <= 2:
            log.info("Task %d: ignoring premature 'done' at step %d", task_id, step)
            # Don't break — fall through to build next step message

        elif isinstance(result_val, dict) and result_val.get("status") == "done":
            # Citations may be integer database record ids and/or evidence-file
            # references ("path" / "path:line") that resolve to a real file.
            # Placeholders and unresolvable paths are dropped; accept the result
            # as long as at least one real citation of either kind survives.
            record_ids, file_refs, _dropped = classify_citations(result_val.get("citations", []))
            # Depth guard: a verdict whose only evidence is index/manifest/report
            # files (which just list what was collected) has not actually examined
            # the evidence. Require at least one substantive citation — a database
            # record, or an evidence file that is not a manifest/index.
            if not record_ids and file_refs and all(is_index_citation(f) for f in file_refs):
                log.warning("Task %d step %d: rejected — verdict cites only index/manifest files (%s)",
                            task_id, step, ", ".join(file_refs[:5]))
                messages.append({"role": "assistant", "content": f"```python\n{step_result.get('stdout', '')}\n```"})
                messages.append({"role": "user", "content": (
                    "Your result was rejected: every file you cited is an index/manifest/report "
                    f"({', '.join(file_refs[:5])}). A manifest is a table of contents — it lists "
                    "what was collected, not the evidence itself. Open the artifacts it points to "
                    "(the Volatility plugin outputs, logs, and the process / network / timeline "
                    "tables), read them, and base your verdict on what they contain. Cite those "
                    "files (or their database record IDs), not the manifest."
                )})
                continue
            if record_ids or file_refs:
                if len(record_ids) > 100:
                    log.warning("Task %d: capping record citations from %d to 100", task_id, len(record_ids))
                    record_ids = record_ids[:100]
                if len(file_refs) > 100:
                    log.warning("Task %d: capping file citations from %d to 100", task_id, len(file_refs))
                    file_refs = file_refs[:100]
                result_val["citations"] = record_ids
                result_val["file_citations"] = file_refs
                final_result = result_val
                log.info("Task %d completed at step %d (%d record / %d file citations)",
                         task_id, step, len(record_ids), len(file_refs))
                break
            else:
                log.warning("Task %d step %d: rejected — no resolvable citations", task_id, step)
                # Tell the LLM to fix it
                messages.append({"role": "assistant", "content": f"```python\n{step_result.get('stdout', '')}\n```"})
                messages.append({"role": "user", "content": (
                    "Your result was rejected because `citations` had nothing that resolves. "
                    "Cite your evidence as either integer database record IDs (e.g. [495, 496]) "
                    "or evidence files you actually read, as 'path' or 'path:line' under the "
                    "evidence root (e.g. ['linux.pslist.PsList.csv:212']). Do NOT use "
                    "placeholders like `record_id_1`, and only cite paths that exist. Try again."
                )})
                continue

        # Fetch stash keys for context
        stash_keys = []
        try:
            with get_cursor() as cur:
                cur.execute(
                    """SELECT name FROM scratch_precomputed
                       WHERE case_id = %s AND name LIKE '_stash_%%'
                       ORDER BY created_at""",
                    (case_id,),
                )
                stash_keys = [r["name"].replace("_stash_", "", 1) for r in cur.fetchall()]
        except Exception:
            pass

        # Build next step message
        next_msg = build_step_message(
            step + 1,
            step_result.get("stdout", ""),
            step_result.get("error"),
            result_val=step_result.get("result"),
            stash_keys=stash_keys,
        )
        messages.append({"role": "user", "content": next_msg})

    # Clean up REPL client
    if use_docker_repl:
        repl_client.close()

    # Finalize
    if final_result:
        summary = final_result.get("summary", "Investigation complete.")
        citations = final_result.get("citations", [])
        file_citations = final_result.get("file_citations", [])
        # The investigation itself succeeded. A storage failure must never flip a
        # completed task to "failed" (via run_task_async's catch-all) or discard
        # the verdict — log it and still mark the task done.
        try:
            _store_finding(case_id, task_id, summary, citations, file_citations)
        except Exception as e:
            log.error("Task %d: storing finding failed (%s); marking done anyway", task_id, e)
        _update_task_status(task_id, "done")
        return {
            "status": "done",
            "steps": step,
            "summary": summary,
            "citations": citations,
            "file_citations": file_citations,
        }
    else:
        # Synthesize answer from accumulated findings
        log.info("Task %d exhausted %d steps — synthesizing answer", task_id, max_steps)
        synthesis = _synthesize_answer(settings, messages)
        _update_task_status(task_id, "done")
        _store_finding(case_id, task_id, synthesis, [], [])
        return {
            "status": "synthesized",
            "steps": max_steps,
            "summary": synthesis,
        }


def run_task_async(
    settings: Settings, case_id: str, task_id: int,
    mode: str = "investigator", source_case_ids: list[str] | None = None,
) -> None:
    """Run a task in a background thread (precompute + RLM loop)."""
    import threading

    def _run():
        try:
            from sphinx.core.precompute import run_precompute
            if mode == "correlator" and source_case_ids:
                for src_id in source_case_ids:
                    log.info("Pre-computing for source case %s, task %d", src_id, task_id)
                    run_precompute(src_id, task_id)
                from sphinx.core.precompute import run_precompute_cross_case
                log.info("Running cross-case precompute for %d source cases", len(source_case_ids))
                run_precompute_cross_case(source_case_ids, case_id, task_id)
            else:
                log.info("Pre-computing for case %s, task %d", case_id, task_id)
                run_precompute(case_id, task_id)
        except Exception as e:
            log.warning("Precompute failed: %s", e)

        try:
            result = run_task(settings, case_id, task_id, mode=mode, source_case_ids=source_case_ids)
            log.info("Task %d result: %s", task_id, result.get("status"))
        except Exception as e:
            log.error("Task %d failed: %s", task_id, e)
            _update_task_status(task_id, "failed")

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()


def _synthesize_answer(settings: Settings, messages: list[dict]) -> str:
    """Final synthesis when loop exhausts max_steps without explicit 'done'."""
    messages = compact_history(messages)
    messages.append({
        "role": "user",
        "content": (
            "The investigation has reached its step limit. Based on all the "
            "evidence you've gathered so far, provide a final summary of your "
            "findings. Include specific evidence record IDs where possible. "
            "Reply in plain text, not code."
        ),
    })

    try:
        response = call_llm(settings, messages, temperature=0.2, max_tokens=4096)
        return response if response else "Investigation incomplete — no summary generated."
    except Exception as e:
        log.error("Synthesis call failed: %s", e)
        return f"Investigation incomplete — synthesis failed: {e}"