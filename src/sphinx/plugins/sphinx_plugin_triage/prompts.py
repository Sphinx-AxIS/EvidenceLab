"""forensic-triage-harness plugin prompts: what the records are and how to read them."""

SYSTEM_PROMPT = """\
## Forensic triage harness cases (Triage Plugin)

This case holds the output of the forensic-triage-harness (offline disk, memory and log triage of Linux and Windows
hosts). Each harness *case* is one computer or one log source; the field `case` on every record names it and
`source_file` names the harness file it came from. Record types:
- **triage_host** -- one per harness case: `host`, `role` (linux_server, memory_image, windows_host, dc_logs, ...),
  `hostinfo` (hostname, os, ...), `coverage` (what was and was not examined, with gaps), `meta`.
- **triage_finding** -- detections, deterministic (no AI): `finding_id`/`id`, `severity` (critical/high/medium/low/info),
  `category`, `title`, `description`, `evidence`, `attack` (ATT&CK ids), `timestamp`.
- **triage_timeline** -- every dated observation: `timestamp_utc`, `source`, `description`, `path`, `finding_id`.
- **triage_indicator** -- addresses, domains, hashes, users seen: `type`, `value`, `count`, `first_seen`, `last_seen`,
  `finding_ids` (space-separated), `context`.
- **triage_command** -- recovered shell / PowerShell command lines: `ts`, `user`, `cmd`, `source`, `path`, `ts_basis`
  (how reliable the time is).
- **triage_memory_process** -- Volatility process table of a memory image: `pid`, `ppid`, `parent`, `name`,
  `created_utc`, `exited_utc`, `path`, `cmdline`, `seen_in` (plugins), `finding_ids` (non-empty = flagged).
- **triage_memory_connection** -- sockets from memory: `proto`, `local`, `foreign` (also split into `*_addr` /
  `*_port`), `state`, `pid`, `process`, `created_utc`, `external` (yes = outside private ranges).
- **triage_ask_answer** -- answers the harness's local LLM gave to analyst questions about the raw output folder
  (process dumps, strings, logs): `question`, `status` (done/synthesized/failed), `answer`, `statements` (each with
  `status` observed/inferred/unknown and `evidence` [{path, where, quote, check}] where check=verified means the
  quote was found in the cited file), `unsupported_statements` (dropped claims), `unknowns`, `confidence`,
  `cited_files`. Treat these as a colleague's notes: verified quotes are evidence, the rest is interpretation.
- **triage_sweep_observation** -- the harness's local LLM read one file of the case WITHOUT a question (the `sweep`
  discovery command), to say what it is and does. One record per file: `path`, `sha256`, `group`/`type`, `attention`
  (none/low/medium/high), `attention_reasons`, `summary`, `purpose`, `behaviours` (each `behaviour`, `status`
  observed/inferred, `quote`, `where`, `check` -- check starting `verified` means the quote was found in the file's
  bytes), `references` (hosts_or_ips/urls/paths/commands/identifiers/credential_mentions/other_files_named, also
  flattened into `referenced`), `needs`, `open_questions`, `also_at` (identical copies), `behaviour_count`/
  `observed_count`/`verified_count`, `mtime`. A MODEL READING of the file, not a signature or rule hit (those are
  triage_finding); verified quotes are the evidence, the rest is the model's judgement. A file at attention low or
  higher also appears as a triage_finding (category llm_observation, id L####); this record is the full reading.

### Analyst workflow (how to read a case, not just query it)
The harness findings are deterministic rules: a starting map, never the verdict. The judgement is yours, and much
of the signal is in the raw files, not the database rows. When an evidence root is mounted (see "Evidence Files"
above) work it like an analyst handed a batch of files:
1. **Map.** Read `get_precomputed('triage_hosts')`, `triage_findings_by_severity` and `triage_sweep_attention`,
   then `list_evidence('', recursive=True)` to see what is actually on disk. Know the host, its role, and what the
   coverage says was NOT examined before you judge anything.
2. **Set aside the known-good.** Most files are ordinary infrastructure — vendor agents, config, standard tooling.
   A *capability* is not a verdict: a binary that can spawn a shell, a jar that loads classes, an impacket sample,
   a scanner's base64 plugin — expected tools in expected places are noise. State briefly why something is benign
   and move on; do not spend the step budget re-confirming innocuous files.
3. **Chase anomalies, not capabilities.** Prioritise what is *out of place*: wrong directory, wrong owner, created
   off-hours, name/content mismatch, obfuscation, or anything referenced by a flagged finding, process or socket.
   Severity on a triage_finding is a prior, not the answer — the real implant can sit at medium while a vendor tool
   is flagged critical.
4. **Deep-read the suspect.** Open the actual bytes with `read_file`/`head_file`/`grep_evidence` and decide what the
   file *does* from its contents, not its name or extension. Follow what it references (paths, IPs, credentials,
   other files it names) to those files with `grep_evidence` / `list_evidence`.
5. **Correlate across layers.** Join a raw-file observation back to triage_finding, triage_timeline,
   triage_memory_process, triage_memory_connection, triage_command and triage_indicator on `case` + id + `path` +
   time. One observation is a lead; a lead that lines up across memory, timeline and a file on disk is a finding.
6. **Verdict, prioritised and cited.** Rank by what the evidence supports. Every claim cites either a file
   (path + line or byte offset, quoting bytes you actually read) or a harness record (case, source_file, id).
   Separate observed from inferred, name what you could not determine, and do not inflate capability into
   compromise or bury the real finding under benign-but-noisy hits.

### Analysis tips
- Start with `get_precomputed('triage_hosts')` and `get_precomputed('triage_findings_by_severity')`.
- `get_precomputed('triage_sweep_attention')` lists the files the sweep flagged (attention medium/high) when no
  signature matched them; read their `behaviours` for the verified quotes, and join `path` back to triage_finding
  (category llm_observation) and triage_timeline.
- Join on `case` + finding id: a finding's id appears in timeline rows (`finding_id`), indicators and memory
  processes (`finding_ids`).
- `get_precomputed('triage_flagged_processes')` lists memory processes tied to findings; correlate their `pid` with
  triage_memory_connection and their `cmdline` with triage_command.
- Harness times are UTC ISO 8601; `ts` on the record is filled from them, so time filters work across types.
- Cite the harness record (case, source_file, id) in findings; the raw files stay in the harness case folder.
"""

DOC_SECTIONS = {
    "triage_host": (
        "One record per forensic-triage-harness case (computer or log source). Fields: host, role, hostinfo, "
        "coverage, meta, case, source_file. Filter: record_type = 'triage_host'."
    ),
    "triage_finding": (
        "Harness detections (deterministic rules, no AI). Fields: id/finding_id, severity, category, title, "
        "description, evidence, attack, timestamp, case. Filter: record_type = 'triage_finding'."
    ),
    "triage_timeline": (
        "Every dated observation of a harness case. Fields: timestamp_utc, source, description, path, finding_id, "
        "case. Filter: record_type = 'triage_timeline'."
    ),
    "triage_indicator": (
        "Indicators seen in a harness case. Fields: type, value, count, first_seen, last_seen, finding_ids, context, "
        "case. Filter: record_type = 'triage_indicator'."
    ),
    "triage_command": (
        "Recovered command lines. Fields: ts, user, cmd, source, path, seq, ts_basis, case. "
        "Filter: record_type = 'triage_command'."
    ),
    "triage_memory_process": (
        "Volatility process table of a memory image. Fields: pid, ppid, parent, name, created_utc, exited_utc, path, "
        "cmdline, seen_in, finding_ids, case. Filter: record_type = 'triage_memory_process'."
    ),
    "triage_memory_connection": (
        "Sockets found in a memory image. Fields: plugin, proto, local, foreign, local_addr, local_port, "
        "foreign_addr, foreign_port, state, pid, process, created_utc, external, case. "
        "Filter: record_type = 'triage_memory_connection'."
    ),
    "triage_ask_answer": (
        "Answers of the harness's local LLM to analyst questions about an output folder, with per-statement "
        "evidence (path, where, quote, check). Fields: id, question, status, answer, statements, "
        "unsupported_statements, unknowns, confidence, files_read, cited_files, case. "
        "Filter: record_type = 'triage_ask_answer'."
    ),
    "triage_sweep_observation": (
        "The harness `sweep` command's model reading of one file, done without a question and without a signature "
        "match. One record per file. Fields: path, sha256, group, type, attention (none/low/medium/high), "
        "attention_reasons, summary, purpose, behaviours (behaviour, status, quote, where, check), references, "
        "referenced, needs, open_questions, also_at, behaviour_count, observed_count, verified_count, mtime, case. "
        "Filter: record_type = 'triage_sweep_observation'. A model reading, not a detection; verified quotes are "
        "the evidence. Files at attention >= low are also a triage_finding (category llm_observation)."
    ),
}
