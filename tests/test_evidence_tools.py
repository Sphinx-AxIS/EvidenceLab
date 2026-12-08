"""Read-only evidence filesystem tools: list/read/head/grep/hash, confined to the
evidence root. No DB, no network — these are pure filesystem helpers injected into
the RLM REPL. The security contract is that nothing resolves outside the root."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.core.evidence_tools import (  # noqa: E402
    EvidenceAccessError,
    build_evidence_tools,
    classify_citations,
)


@pytest.fixture()
def tree(tmp_path):
    root = tmp_path / "evidence"
    (root / "sub").mkdir(parents=True)
    (root / "a.log").write_text("hello\nALERT: bad thing\nmalfind here\n", encoding="utf-8")
    (root / "sub" / "b.json").write_text('{"k":"ALERT value"}\n', encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET\n", encoding="utf-8")
    return root, secret


@pytest.fixture()
def tools(tree):
    root, _ = tree
    return build_evidence_tools([str(root)])


def test_roots_reported(tools, tree):
    root, _ = tree
    assert tools["EVIDENCE_ROOTS"] == [str(root.resolve())]
    assert tools["evidence_roots"]() == [str(root.resolve())]


def test_list_one_level(tools):
    names = {e["name"]: e["kind"] for e in tools["list_evidence"]("")}
    assert names == {"a.log": "file", "sub": "dir"}


def test_list_recursive_pattern(tools):
    paths = [e["path"].replace("\\", "/") for e in tools["list_evidence"]("", pattern="*.json", recursive=True)]
    assert paths == ["sub/b.json"]


def test_read_file_has_byte_window_header(tools):
    out = tools["read_file"]("a.log")
    assert out.startswith("# a.log  bytes 0-39 of 39")
    assert "malfind here" in out


def test_read_file_offset_paging(tools):
    first = tools["read_file"]("a.log", max_bytes=6)
    assert "bytes 0-6 of 39" in first
    assert "truncated" in first
    assert first.rstrip().endswith("hello")


def test_head_and_tail(tools):
    assert "hello" in tools["head_file"]("a.log", 1)
    assert "malfind here" in tools["tail_file"]("a.log", 1)


def test_grep_finds_across_files(tools):
    hits = {h["path"].replace("\\", "/"): h["line_no"] for h in tools["grep_evidence"]("ALERT")}
    assert hits == {"a.log": 2, "sub/b.json": 1}


def test_grep_glob_filter(tools):
    hits = [h["path"].replace("\\", "/") for h in tools["grep_evidence"]("ALERT", glob="*.json")]
    assert hits == ["sub/b.json"]


def test_hash_file(tools):
    h = tools["hash_file"]("a.log")
    assert h["algo"] == "sha256" and len(h["hexdigest"]) == 64 and h["size"] == 39


@pytest.mark.parametrize("bad", ["../secret.txt", "/etc/passwd", "sub/../../secret.txt"])
def test_traversal_is_blocked(tools, bad):
    with pytest.raises(EvidenceAccessError):
        tools["read_file"](bad)


def test_absolute_outside_root_blocked(tools, tree):
    _, secret = tree
    with pytest.raises(EvidenceAccessError):
        tools["read_file"](str(secret))


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlink support")
def test_symlink_escape_blocked(tmp_path):
    root = tmp_path / "ev"
    root.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET\n", encoding="utf-8")
    try:
        os.symlink(secret, root / "escape.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlink not permitted on this platform")
    t = build_evidence_tools([str(root)])
    with pytest.raises(EvidenceAccessError):
        t["read_file"]("escape.txt")


def test_classify_citations_splits_and_drops(tree):
    root, _ = tree
    ids, files, dropped = classify_citations(
        [495, 496, "496", "a.log:2", "sub/b.json", "record_id_1", "../secret.txt",
         "missing.csv:9", True, 495],
        roots=[str(root)],
    )
    assert ids == [495, 496]                       # ints + digit strings, de-duped
    assert [f.replace("\\", "/") for f in files] == ["a.log:2", "sub/b.json"]  # real files, de-duped
    assert "record_id_1" in dropped                # placeholder
    assert "../secret.txt" in dropped              # escapes the root
    assert "missing.csv:9" in dropped              # does not exist
    assert True in dropped                         # bool is never a citation


def test_classify_citations_no_roots_keeps_only_record_ids(tmp_path):
    ids, files, dropped = classify_citations([1, "2", "some/path.csv:3"],
                                             roots=[str(tmp_path / "nope")])
    assert ids == [1, 2]
    assert files == []
    assert "some/path.csv:3" in dropped


def test_no_evidence_mounted(tmp_path):
    t = build_evidence_tools([str(tmp_path / "nope")])
    assert t["EVIDENCE_ROOTS"] == []
    with pytest.raises(EvidenceAccessError):
        t["list_evidence"]("")
    with pytest.raises(EvidenceAccessError):
        t["read_file"]("anything")
