#!/usr/bin/env python3
"""Extract the ordered transaction operations of `append_stamped` from the Rust source.

The output is a list of tokens, one per operation that touches the transaction or its
durability boundary. Each token is either an SQL statement (normalized text of the literal passed to
sqlx) or a control operation (transaction begin/commit/rollback, policy or signing call, durability barrier).

This is a source extraction, not a semantic proof. It is only used to compare the implementation's
operation sequence with an explicit reviewed map (formal/refinement/append_stamped.map.json).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "rust" / "src" / "pg_ledger.rs"
FUNCTION_START = "pub async fn append_stamped<"
FUNCTION_END = "pub async fn verify_chain("

# Order matters: alternatives are matched at the earliest position in the function body.
_CONTROL = [
    ("BEGIN", re.compile(r"pool\.begin\(\)\.await")),
    ("DURABILITY_CHECK", re.compile(r"verify_durability\(&mut tx, mode\)")),
    ("CRASH_POINT", re.compile(r'crash_point\("(?P<name>[a-z_]+)"\)')),
    (
        "CLOCK",
        re.compile(r"SELECT clock_timestamp\(\)"),
    ),  # matched via SQL below as well; kept for clarity
    ("POLICY_CHECK", re.compile(r"check\(&CheckInput \{")),  # the check runs on a CheckInput, after the revocation reads
    ("STAMP", re.compile(r"stamp\(now\)")),
    ("SIGN", re.compile(r"sign\(&hash, now\)")),
    ("COMMIT", re.compile(r"tx\.commit\(\)\.await")),
    ("ROLLBACK_BY_DROP", re.compile(r"drop\(tx\);")),
    ("BARRIER", re.compile(r"confirm_standby_flush\(pool, mode\)")),
]

_SQL_CALL = re.compile(r"sqlx::query(?:_as)?(?:<[^>]*>)?\(\s*")
_STRING_LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"', re.DOTALL)


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    offset: int

    def key(self) -> str:
        return (
            self.text
            if self.kind == "SQL"
            else self.kind + (f":{self.text}" if self.text else "")
        )


def normalize_sql(raw: str) -> str:
    # Rust line continuation: a backslash-newline removes the newline and the following indentation.
    joined = re.sub(r"\\\n\s*", "", raw)
    joined = joined.replace('\\"', '"')
    return re.sub(r"\s+", " ", joined).strip()


def function_body(text: str) -> str:
    start = text.find(FUNCTION_START)
    end = text.find(FUNCTION_END, start + len(FUNCTION_START))
    if start < 0 or end < 0:
        raise SystemExit("could not locate append_stamped boundaries")
    return text[start:end]


def named_body(text: str, header: str) -> str:
    """The text of one top-level function, from its header to the closing brace at column 0."""
    start = text.find(header)
    if start < 0:
        raise SystemExit(f"could not locate function {header!r}")
    end = text.find("\n}\n", start)
    if end < 0:
        raise SystemExit(f"could not find the end of {header!r}")
    return text[start : end + 3]


def extract(body: str) -> list[Token]:
    tokens: list[Token] = []
    # SQL statements: the literal(s) that follow sqlx::query / sqlx::query_as.
    for m in _SQL_CALL.finditer(body):
        pos = m.end()
        literals: list[str] = []
        while True:
            lit = _STRING_LITERAL.match(body, pos)
            if not lit:
                break
            literals.append(lit.group(1))
            pos = lit.end()
            # Skip whitespace and the continuation of a concatenated literal (a newline followed by another literal).
            while pos < len(body) and body[pos] in " \t\r\n":
                pos += 1
        if not literals:
            raise SystemExit(
                f"sqlx call without a string literal at offset {m.start()}"
            )
        tokens.append(Token("SQL", normalize_sql("".join(literals)), m.start()))
    # Control operations.
    for kind, pattern in _CONTROL:
        for m in pattern.finditer(body):
            if kind == "CLOCK":
                continue  # covered by the SQL token
            text = m.group("name") if kind == "CRASH_POINT" else ""
            tokens.append(Token(kind, text, m.start()))
    tokens.sort(key=lambda t: t.offset)
    return tokens


def main() -> None:
    body = function_body(SOURCE.read_text(encoding="utf-8"))
    for t in extract(body):
        print(f"{t.offset:6d} {t.key()}")


if __name__ == "__main__":
    main()
