"""Read-only, sandboxed filesystem tools over a case's evidence.

The RLM investigator reads the case database through `sql`, `query`, `search`
and friends. Those tools stop at whatever an ingest landed in Postgres. A lot of
forensic signal never lands there: the raw files a case was built from -- process
dumps, strings, config, scripts, logs, jars, binaries -- are on disk under the
evidence mount, not in any row. These tools let the model read those files the
same way it reads the database: list, read, head/tail, grep, hash, stat.

Everything here is confined to the evidence roots (``EVIDENCE_ROOT``, default
``/evidence``, which the compose file bind-mounts **read-only**). The tools:

* resolve every path -- including through symlinks -- and refuse anything that
  lands outside a root, so the model cannot climb out to ``/etc``, the source
  tree, or the container's secrets;
* only ever open files for reading; there is no write, no execute, no shell;
* cap bytes read, files visited and hits returned, so one call cannot exhaust
  memory or wall-clock.

`build_evidence_tools()` returns a name -> callable mapping (plus the
``EVIDENCE_ROOTS`` value) that both the Docker ``repl_server`` namespace and the
in-process ``sandbox`` fallback splice into the REPL globals. Keeping the
implementation in one module is deliberate: the two injection sites must expose
the same surface and the same confinement.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re as _re
import time
from pathlib import Path

# --- hard caps (a single call can never exceed these) -----------------------
MAX_READ_BYTES = 1_000_000        # read_file ceiling per call
MAX_HEAD_LINES = 5_000            # head_file / tail_file ceiling
MAX_GREP_FILE_BYTES = 25_000_000  # skip scanning any file larger than this
MAX_GREP_FILES = 20_000           # files visited in one grep call
MAX_GREP_HITS = 1_000             # matches returned in one grep call
MAX_GREP_SECONDS = 20.0           # wall-clock ceiling for one grep call
MAX_LIST_ENTRIES = 10_000         # entries returned by one list_evidence call


def _default_roots() -> list[str]:
    """Roots the tools may read, from the environment.

    ``SPHINX_EVIDENCE_ROOTS`` (comma-separated) wins if set; otherwise the
    single ``EVIDENCE_ROOT`` (default ``/evidence``). Non-existent paths are
    dropped by `_resolve_roots`, so an unmounted root simply disappears.
    """
    multi = os.environ.get("SPHINX_EVIDENCE_ROOTS", "").strip()
    if multi:
        parts = [p.strip() for p in multi.split(",")]
    else:
        parts = [os.environ.get("EVIDENCE_ROOT", "/evidence").strip()]
    return [p for p in parts if p]


def _resolve_roots(roots: list[str]) -> list[Path]:
    """Canonicalise roots and keep only those that exist as directories."""
    out: list[Path] = []
    for r in roots:
        try:
            rp = Path(r).resolve(strict=False)
        except Exception:
            continue
        if rp.is_dir() and rp not in out:
            out.append(rp)
    return out


class EvidenceAccessError(Exception):
    """A path was rejected: outside the roots, missing, or not a plain file."""


def _safe(roots: list[Path], user_path: str) -> Path:
    """Resolve ``user_path`` and confirm it stays inside one of ``roots``.

    Accepts an absolute path under a root, or a path relative to a root (tried
    against each root in turn). Symlinks are resolved before the check, so a
    link pointing out of the tree is rejected by its real target.
    """
    if not roots:
        raise EvidenceAccessError(
            "no evidence is mounted for this case (no readable evidence root)"
        )
    raw = Path(str(user_path))
    candidates: list[Path] = [raw] if raw.is_absolute() else [root / raw for root in roots]
    for cand in candidates:
        try:
            real = cand.resolve(strict=False)
        except Exception:
            continue
        for root in roots:
            try:
                real.relative_to(root)
            except ValueError:
                continue
            return real
    raise EvidenceAccessError(
        f"path is outside the evidence root(s) {[str(r) for r in roots]}: {user_path!r}"
    )


def _rel(roots: list[Path], p: Path) -> str:
    """Path shown back to the model: relative to its root when possible."""
    for root in roots:
        try:
            return str(p.relative_to(root))
        except ValueError:
            continue
    return str(p)


def build_evidence_tools(roots: list[str] | None = None) -> dict:
    """Build the read-only evidence tools bound to a fixed set of roots.

    Returns a mapping suitable for ``namespace.update(...)``: the tool
    callables plus ``EVIDENCE_ROOTS`` (the resolved roots, as strings).
    """
    resolved = _resolve_roots(roots if roots is not None else _default_roots())
    root_strs = [str(r) for r in resolved]

    def evidence_roots() -> list[str]:
        """The directories these tools may read (read-only, absolute)."""
        return list(root_strs)

    def list_evidence(subpath: str = "", pattern: str = "*",
                      recursive: bool = False, limit: int = MAX_LIST_ENTRIES) -> list[dict]:
        """List files and directories under the evidence root.

        subpath: a folder to list (relative to a root, or absolute under one);
                 "" lists the root itself.
        pattern: glob matched against each entry's name (e.g. "*.json").
        recursive: walk the whole subtree instead of one level.
        Returns dicts: {name, path, kind (file|dir|other), size, mtime}.
        """
        if not resolved:
            raise EvidenceAccessError("no evidence is mounted for this case")
        base = _safe(resolved, subpath) if subpath else resolved[0]
        if not base.is_dir():
            raise EvidenceAccessError(f"not a directory: {subpath!r}")
        limit = max(1, min(int(limit), MAX_LIST_ENTRIES))
        out: list[dict] = []

        def _emit(full: Path) -> bool:  # returns True when the limit is reached
            out.append(_entry(resolved, full))
            return len(out) >= limit

        if recursive:
            for dirpath, dirnames, filenames in os.walk(base):
                for name in sorted(dirnames) + sorted(filenames):
                    if fnmatch.fnmatch(name, pattern) and _emit(Path(dirpath) / name):
                        out.sort(key=lambda e: e["path"])
                        return out
        else:
            for name in _dirs_files(base):
                if fnmatch.fnmatch(name, pattern) and _emit(base / name):
                    out.sort(key=lambda e: e["path"])
                    return out
        out.sort(key=lambda e: e["path"])
        return out

    def stat_file(path: str) -> dict:
        """Size, mtime and kind of one path, without reading it."""
        p = _safe(resolved, path)
        return _entry(resolved, p)

    def read_file(path: str, max_bytes: int = MAX_READ_BYTES, offset: int = 0,
                  as_text: bool = True) -> str:
        """Read a file's bytes (decoded to text by default).

        Reads at most ``max_bytes`` (capped at 1 MB) starting at ``offset``.
        as_text: decode utf-8 with replacement (good for logs/CSV/JSON/scripts);
                 set False to get a latin-1 view that preserves every byte 1:1
                 for binaries. Use hash_file/stat_file to identify binaries.
        The return is prefixed with a one-line header naming the file and the
        byte window so the model always knows what it is quoting.
        """
        p = _safe(resolved, path)
        if not p.is_file():
            raise EvidenceAccessError(f"not a regular file: {path!r}")
        size = p.stat().st_size
        want = max(0, min(int(max_bytes), MAX_READ_BYTES))
        offset = max(0, int(offset))
        with open(p, "rb") as fh:
            if offset:
                fh.seek(offset)
            data = fh.read(want)
        enc = "utf-8" if as_text else "latin-1"
        text = data.decode(enc, errors="replace")
        end = offset + len(data)
        more = "" if end >= size else f"  (truncated; {size - end} more bytes -- raise offset to continue)"
        header = f"# {_rel(resolved, p)}  bytes {offset}-{end} of {size}{more}\n"
        return header + text

    def head_file(path: str, lines: int = 200) -> str:
        """First ``lines`` lines of a text file (decoded utf-8, capped)."""
        return _lines(path, lines, tail=False)

    def tail_file(path: str, lines: int = 50) -> str:
        """Last ``lines`` lines of a text file (decoded utf-8, capped)."""
        return _lines(path, lines, tail=True)

    def _lines(path: str, lines: int, tail: bool) -> str:
        p = _safe(resolved, path)
        if not p.is_file():
            raise EvidenceAccessError(f"not a regular file: {path!r}")
        n = max(1, min(int(lines), MAX_HEAD_LINES))
        with open(p, "rb") as fh:
            data = fh.read(MAX_READ_BYTES)
        all_lines = data.decode("utf-8", errors="replace").splitlines()
        picked = all_lines[-n:] if tail else all_lines[:n]
        where = "last" if tail else "first"
        header = f"# {_rel(resolved, p)}  {where} {len(picked)} of {len(all_lines)} lines\n"
        return header + "\n".join(picked)

    def grep_evidence(pattern: str, subpath: str = "", glob: str = "*",
                     ignore_case: bool = True, regex: bool = False,
                     max_hits: int = MAX_GREP_HITS) -> list[dict]:
        """Search evidence files for a string or regex, line by line.

        pattern: literal substring, or a regex when regex=True.
        subpath: limit the walk to this folder ("" = whole evidence root).
        glob: only scan files whose name matches (e.g. "*.log", "*.json").
        Returns dicts: {path, line_no, line} (line trimmed to 500 chars).
        Skips files over 25 MB; stops at max_hits, 20k files, or 20 s.
        """
        if not resolved:
            raise EvidenceAccessError("no evidence is mounted for this case")
        base = _safe(resolved, subpath) if subpath else resolved[0]
        max_hits = max(1, min(int(max_hits), MAX_GREP_HITS))
        if regex:
            rx = _re.compile(pattern, _re.IGNORECASE if ignore_case else 0)
            match = lambda line: rx.search(line) is not None  # noqa: E731
        else:
            needle = pattern.lower() if ignore_case else pattern
            match = (lambda line: needle in line.lower()) if ignore_case \
                else (lambda line: pattern in line)  # noqa: E731
        hits: list[dict] = []
        files_seen = 0
        deadline = time.monotonic() + MAX_GREP_SECONDS
        for dirpath, _dirs, files in (os.walk(base) if base.is_dir() else [(str(base.parent), [], [base.name])]):
            for name in files:
                if not fnmatch.fnmatch(name, glob):
                    continue
                files_seen += 1
                if files_seen > MAX_GREP_FILES or time.monotonic() > deadline:
                    return hits
                full = Path(dirpath) / name
                try:
                    if full.stat().st_size > MAX_GREP_FILE_BYTES or not full.is_file():
                        continue
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        for i, line in enumerate(fh, 1):
                            if match(line):
                                hits.append({
                                    "path": _rel(resolved, full),
                                    "line_no": i,
                                    "line": line.rstrip("\n")[:500],
                                })
                                if len(hits) >= max_hits:
                                    return hits
                except (OSError, EvidenceAccessError):
                    continue
        return hits

    def hash_file(path: str, algo: str = "sha256") -> dict:
        """Hash a file (sha256 by default; md5/sha1/sha512 allowed)."""
        p = _safe(resolved, path)
        if not p.is_file():
            raise EvidenceAccessError(f"not a regular file: {path!r}")
        algo = algo.lower()
        if algo not in ("md5", "sha1", "sha256", "sha512"):
            raise EvidenceAccessError(f"unsupported hash algorithm: {algo!r}")
        h = hashlib.new(algo)
        size = 0
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                size += len(chunk)
        return {"path": _rel(resolved, p), "algo": algo, "hexdigest": h.hexdigest(), "size": size}

    return {
        "list_evidence": list_evidence,
        "stat_file": stat_file,
        "read_file": read_file,
        "head_file": head_file,
        "tail_file": tail_file,
        "grep_evidence": grep_evidence,
        "hash_file": hash_file,
        "evidence_roots": evidence_roots,
        "EVIDENCE_ROOTS": root_strs,
    }


def classify_citations(citations, roots: list[str] | None = None):
    """Split a model's citations into (record_ids, file_refs, dropped).

    A task may cite integer database record ids, or raw evidence files it read
    through the evidence-file tools. This sorts a mixed ``citations`` list:

    * ``record_ids`` -- ints (or all-digit strings): database records.
    * ``file_refs``  -- ``"path"`` or ``"path:line"`` strings that resolve to a
      real file under an evidence root, normalised to the root-relative path.
    * ``dropped``    -- everything else: placeholders like ``record_id_1`` and
      paths that do not resolve to a file (so they can never be stored).

    Order is preserved and duplicates removed. Used by the task loop to accept a
    finished finding and to store its citations in the right column.
    """
    resolved = _resolve_roots(roots if roots is not None else _default_roots())
    record_ids: list[int] = []
    file_refs: list[str] = []
    dropped: list = []
    for c in citations or []:
        if isinstance(c, bool):          # bool is an int subclass — never a citation
            dropped.append(c)
            continue
        if isinstance(c, int):
            record_ids.append(c)
            continue
        if not isinstance(c, str):
            dropped.append(c)
            continue
        s = c.strip()
        m = _re.match(r"^(.*?):(\d+(?:-\d+)?)$", s)
        path_part, line_suffix = (m.group(1), m.group(2)) if m else (s, "")
        if path_part.isdigit() and not line_suffix:   # "495" -> record id
            record_ids.append(int(path_part))
            continue
        if resolved:
            try:
                real = _safe(resolved, path_part)
            except EvidenceAccessError:
                dropped.append(c)
                continue
            if real.is_file():
                rel = _rel(resolved, real)
                file_refs.append(f"{rel}:{line_suffix}" if line_suffix else rel)
                continue
        dropped.append(c)
    return list(dict.fromkeys(record_ids)), list(dict.fromkeys(file_refs)), dropped


# Files that merely *describe* an evidence collection — a table of contents, not
# the evidence. A verdict resting only on these has not examined what was
# collected (the reported failure: a model read run-manifest.json and stopped).
_INDEX_CITATION_NAMES = {
    "findings.json", "summary.txt", "summary.json", "summary.md",
    "scan_status.json", "host_state.json", "report.md", "report.txt",
    "report.json", "index.json", "index.html", "index.txt",
}


def is_index_citation(ref: str) -> bool:
    """True when a cited file is an index / manifest / report that describes the
    evidence rather than being the evidence itself. Used by the task loop's
    depth guard to reject a verdict whose only support is a manifest."""
    path = ref.rsplit(":", 1)[0] if _re.search(r":\d+(?:-\d+)?$", ref) else ref
    base = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if base in _INDEX_CITATION_NAMES:
        return True
    return ("manifest" in base) or base.startswith("readme") \
        or base.endswith("_report.md") or base.endswith("-report.md")


# --- small helpers ----------------------------------------------------------
def _entry(roots: list[Path], p: Path) -> dict:
    try:
        st = p.stat()
        mtime = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))
        size = st.st_size
    except OSError:
        mtime, size = None, None
    if p.is_dir():
        kind = "dir"
    elif p.is_file():
        kind = "file"
    else:
        kind = "other"
    return {"name": p.name, "path": _rel(roots, p), "kind": kind, "size": size, "mtime": mtime}


def _dirs_files(base: Path) -> list[str]:
    try:
        return sorted(os.listdir(base))
    except OSError:
        return []
