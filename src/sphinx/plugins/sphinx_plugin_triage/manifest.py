"""forensic-triage-harness plugin manifest.

The harness (the air-gapped disk / memory / log triage tool) writes a case as findings.jsonl, timeline.csv,
indicators.csv, commands.jsonl, memory_processes.csv, memory_network.csv, the answers of its `ask` command and the
per-file observations of its `sweep` command.
`forensic-triage evidencelab-export --case <case> --out <dir>` turns them into JSON arrays, one per record type below,
plus `evidencelab_bundle.json` with every record of the case (each carrying `_record_type`). Upload the bundle with
the `triage_case` handler, or one array with the handler of its record type."""

MANIFEST = {
    "name": "sphinx-plugin-triage",
    "version": "0.1.0",
    "description": "forensic-triage-harness cases: findings, timelines, indicators, recovered commands, memory "
                   "process / connection tables, the answers of its ask command and the per-file observations of "
                   "its sweep command (evidencelab-export output)",

    "ingest_handlers": {
        "triage_case": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_case",
        "triage_host": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_host",
        "triage_finding": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_finding",
        "triage_timeline": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_timeline",
        "triage_indicator": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_indicator",
        "triage_command": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_command",
        "triage_memory_process": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_memory_process",
        "triage_memory_connection": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_memory_connection",
        "triage_ask_answer": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_ask_answer",
        "triage_sweep_observation": "sphinx.plugins.sphinx_plugin_triage.ingest:ingest_sweep_observation",
    },

    "ocsf_mappers": {},

    "prompts": {
        "triage_system": "sphinx.plugins.sphinx_plugin_triage.prompts:SYSTEM_PROMPT",
        "triage_docs": "sphinx.plugins.sphinx_plugin_triage.prompts:DOC_SECTIONS",
    },

    "precompute": [
        "sphinx.plugins.sphinx_plugin_triage.precompute:triage_hosts",
        "sphinx.plugins.sphinx_plugin_triage.precompute:triage_findings_by_severity",
        "sphinx.plugins.sphinx_plugin_triage.precompute:triage_flagged_processes",
        "sphinx.plugins.sphinx_plugin_triage.precompute:triage_ask_answers",
        "sphinx.plugins.sphinx_plugin_triage.precompute:triage_sweep_attention",
    ],

    "migrations": [],
    "dashboard_widgets": [],
}
