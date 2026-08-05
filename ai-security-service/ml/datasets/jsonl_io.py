"""Safe JSONL read/write.

``str.splitlines()`` splits on U+2028 (LINE SEPARATOR), U+2029, U+0085 and the
vertical tab — but ``json.dumps`` emits those characters raw inside strings.
Reading a JSONL file with ``read_text().splitlines()`` therefore tears records
apart whenever the corpus contains one, which real adversarial prompts do: five
rows in the v1 build carry U+2028.

Two defences, because either alone is fragile:

* **read** — iterate the file handle, which only breaks on ``\\n``.
* **write** — escape the separator characters, so the files are also safe for
  consumers outside this codebase (a JS ``split('\\n')`` has the same flaw).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

# Characters that terminate a "line" for str.splitlines() but not for JSON.
_UNSAFE = {
    " ": "\\u2028",
    " ": "\\u2029",
    "": "\\u0085",
}


def _escape_separators(payload: str) -> str:
    for raw, escaped in _UNSAFE.items():
        payload = payload.replace(raw, escaped)
    return payload


def write_jsonl(path: Path | str, rows: Iterable[dict[str, Any]]) -> int:
    """Write rows as JSONL with line separators escaped. Returns the row count."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(_escape_separators(json.dumps(row, ensure_ascii=False)) + "\n")
            count += 1
    return count


def iter_jsonl(path: Path | str) -> Iterator[dict[str, Any]]:
    """Stream a JSONL file, splitting only on newline."""
    with Path(path).open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: malformed JSON — {exc}") from exc


def read_jsonl(path: Path | str) -> list[dict[str, Any]]:
    """Read a whole JSONL file into memory."""
    return list(iter_jsonl(path))
