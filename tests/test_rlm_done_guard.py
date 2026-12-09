"""Done-depth guard: a Create Task verdict that cites only an index/manifest/
report file has not examined the evidence (the reported failure — a model read
run-manifest.json and stopped). ``is_index_citation`` classifies those files so
the loop can reject such a verdict and push the model to open the real artifacts.

Pure classification only — no DB, REPL or LLM.

Run:  pytest tests/test_rlm_done_guard.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.core.evidence_tools import is_index_citation as _is_index_citation  # noqa: E402


class TestIndexCitation:
    def test_manifests_are_index(self):
        for ref in (
            "memory_run/run-manifest.json",
            "memory_run/analysis-manifest.json",
            "MANIFEST.json",
            "sub/dir/findings.json",
            "report.md",
            "memory_run/report.md",
            "summary.txt",
            "host_state.json",
            "scan_status.json",
            "README",
            "readme.md",
            "incident_report.md",
            "collection-report.md",
            "index.html",
        ):
            assert _is_index_citation(ref) is True, ref

    def test_real_evidence_is_not_index(self):
        for ref in (
            "memory_run/linux.pslist.PsList.csv",
            "memory_run/linux.malware.malfind.Malfind.json",
            "memory_run/linux.psaux.PsAux.json",
            "logs/messages",
            "timeline.csv",
            "memory_network.csv",
            "bash_history.txt",
        ):
            assert _is_index_citation(ref) is False, ref

    def test_line_suffix_is_stripped_before_matching(self):
        assert _is_index_citation("memory_run/run-manifest.json:12") is True
        assert _is_index_citation("linux.pslist.PsList.csv:212") is False
        assert _is_index_citation("linux.pslist.PsList.csv:212-240") is False

    def test_windows_separator_basename(self):
        assert _is_index_citation("memory_run\\run-manifest.json") is True
        assert _is_index_citation("memory_run\\linux.pslist.PsList.csv") is False

    def test_guard_fires_only_when_every_file_is_an_index(self):
        # the loop's condition: reject iff no record ids and every file is an index
        manifest_only = ["memory_run/run-manifest.json", "report.md"]
        mixed = ["memory_run/run-manifest.json", "memory_run/linux.pslist.PsList.csv"]
        assert all(_is_index_citation(f) for f in manifest_only) is True
        assert all(_is_index_citation(f) for f in mixed) is False
