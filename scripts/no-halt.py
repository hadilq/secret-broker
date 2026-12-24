#!/usr/bin/env python3
"""Fail if non-test code can halt the process after it has started.

Initiation may exit: the caller prints the error and stops. After that, the
process logs the problem and keeps running. This scan rejects the calls that
panic or exit. Tests are skipped. The signal path is the one later stop, and
only on a line marked ``shutdown-halt`` (secrets are wiped, then ``_exit``).

``std::thread::Builder::spawn`` and ``runtime::since`` are the allowed
replacements for ``thread::spawn`` and ``Instant::elapsed``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

HALT = re.compile(
    r"\.unwrap\s*\("
    r"|\.expect\s*\("
    r"|\bpanic!\s*\("
    r"|\bunreachable!\s*\("
    r"|\btodo!\s*\("
    r"|\bunimplemented!\s*\("
    r"|\bassert!\s*\("
    r"|\bassert_eq!\s*\("
    r"|\bassert_ne!\s*\("
    r"|\bdebug_assert!\s*\("
    r"|\bdebug_assert_eq!\s*\("
    r"|\bdebug_assert_ne!\s*\("
    r"|\bprocess::exit\s*\("
    r"|\bprocess::abort\s*\("
    r"|\blibc::_exit\s*\("
    r"|\blibc::abort\s*\("
    r"|\bthread::spawn\s*\("
    r"|\.elapsed\s*\("
)

PANIC_ALLOW = re.compile(
    r"#!\s*\[\s*allow\s*\([^]\n]*clippy::"
    r"(?:unwrap_used|expect_used|panic\b|exit\b|unreachable|indexing_slicing|"
    r"unwrap_in_result|panic_in_result_fn|get_unwrap)"
)

BAD_SAMPLE = """
fn serve() {
    std::thread::spawn(|| {});
    let _ = start.elapsed();
    x.unwrap();
}
"""

OK_SAMPLE = """
fn shutdown() {
    unsafe { libc::_exit(0) } // shutdown-halt: requested stop after secrets are wiped
}
fn trim<'a>(s: &'a str) -> &'a str {
    // A quote inside a char literal must not open a string.
    s.trim_matches('"').trim_matches('\\'')
}
fn colors() {
    let _ = ["cursor", "color4"];
    let _ = '{';
    let _ = '}';
    format!("'{}'", s.replace('\\'', r"'\\''"));
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    fn t() {
        x.unwrap();
        std::thread::spawn(|| {});
        let _ = start.elapsed();
        assert!(true);
        let _ = parse("accent = \\"#112233\\"\\n");
    }
}
fn run() {
    runtime::since(start);
    let _ = std::thread::Builder::new().name("n".into()).spawn(|| {});
}
"""


def raw_string_prefix(src: str, i: int) -> bool:
    """True when `src[i]` is the `r` of `r"..."`, `r#"..."#`, `br"..."`, or `cr"..."`."""
    if i >= len(src) or src[i] != "r":
        return False
    prev = src[i - 1] if i else ""
    if prev.isalnum() or prev == "_":
        # `cursor"` is an identifier. `br` and `cr` are string prefixes.
        if prev not in "bc":
            return False
        prev2 = src[i - 2] if i >= 2 else ""
        if prev2.isalnum() or prev2 == "_":
            return False
    nxt = src[i + 1] if i + 1 < len(src) else ""
    return nxt in {'"', "#"}


def mask_char_literal(src: str, i: int, out: list[str]) -> int:
    """Mask `'x'`, `'\\n'`, `'\\''`, `'\"'` when `src[i]` is the opening quote.

    A lifetime (`'a`, `'static`) is a quote plus an identifier and no closing
    quote, so this returns `i` and the caller leaves it in place. A char
    literal that holds `"` or `{` must be masked or later strings and braces
    drift.
    """
    n = len(src)
    if i >= n or src[i] != "'":
        return i
    j = i + 1
    if j >= n or src[j] in "\n'":
        return i
    if src[j] == "\\":
        j += 1
        if j >= n or src[j] == "\n":
            return i
        if src[j] == "x":
            j += 1
            for _ in range(2):
                if j < n and src[j] in "0123456789abcdefABCDEF":
                    j += 1
                else:
                    break
        elif src[j] == "u":
            j += 1
            if j >= n or src[j] != "{":
                return i
            j += 1
            while j < n and src[j] not in "}\n'":
                j += 1
            if j >= n or src[j] != "}":
                return i
            j += 1
        else:
            j += 1
        if j < n and src[j] == "'":
            j += 1
            out.extend(" " * (j - i))
            return j
        return i
    if j + 1 < n and src[j + 1] == "'":
        out.extend("   ")
        return j + 2
    return i


def mask_non_code(src: str) -> str:
    """Replace comments and string literals with spaces, keeping newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and nxt == "*":
            out.extend("  ")
            i += 2
            while i < n and not (src[i] == "*" and i + 1 < n and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n:
                out.extend("  ")
                i += 2
            continue
        if raw_string_prefix(src, i):
            hashes = 0
            j = i + 1
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                end = '"' + ("#" * hashes)
                out.extend(" " * (j - i + 1))
                i = j + 1
                while i < n and not src.startswith(end, i):
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
                if i < n:
                    out.extend(" " * len(end))
                    i += len(end)
                continue
        nxt_char = mask_char_literal(src, i, out)
        if nxt_char != i:
            i = nxt_char
            continue
        if c == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\":
                    out.append(" ")
                    i += 1
                    if i < n:
                        out.append("\n" if src[i] == "\n" else " ")
                        i += 1
                    continue
                if src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def skip_ws(text: str, i: int) -> int:
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return i


def skip_attribute(text: str, i: int) -> int:
    if i >= len(text) or text[i] != "#":
        return i
    i += 1
    if i >= len(text) or text[i] != "[":
        return i
    depth = 0
    while i < len(text):
        if text[i] == "[":
            depth += 1
        elif text[i] == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return i


def ident_at(text: str, i: int) -> str:
    j = i
    while j < len(text) and (text[j].isalnum() or text[j] == "_"):
        j += 1
    return text[i:j]


def matching_brace(text: str, open_at: int) -> int:
    depth = 0
    i = open_at
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def blank_test_items(masked: str) -> str:
    chars = list(masked)
    i = 0
    while True:
        j = masked.find("#[cfg(test)]", i)
        if j < 0:
            break
        k = skip_ws(masked, j + len("#[cfg(test)]"))
        while k < len(masked) and masked[k] == "#":
            k = skip_ws(masked, skip_attribute(masked, k))
        word = ident_at(masked, k)
        if word not in {"mod", "fn", "impl"}:
            i = k + len(word)
            continue
        brace = masked.find("{", k)
        if brace < 0:
            break
        end = matching_brace(masked, brace)
        for t in range(j, end):
            if chars[t] != "\n":
                chars[t] = " "
        masked = "".join(chars)
        i = end
    return "".join(chars)


def prepare(src: str) -> str:
    return blank_test_items(mask_non_code(src))


def findings(path: str, original: str, prepared: str) -> list[str]:
    lines = original.splitlines()
    prepared_lines = prepared.splitlines()
    found = []
    for n, (raw, code) in enumerate(zip(lines, prepared_lines), start=1):
        if "shutdown-halt" in raw:
            continue
        if PANIC_ALLOW.search(code):
            found.append(f"{path}:{n}: panic lint allowed for the whole file")
        match = HALT.search(code)
        if match:
            found.append(f"{path}:{n}: {match.group(0).strip()} halts the process")
    return found


def scan_tree(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        found.extend(findings(str(path), text, prepare(text)))
    return found


def self_test() -> None:
    bad = findings("<bad>", BAD_SAMPLE, prepare(BAD_SAMPLE))
    ok = findings("<ok>", OK_SAMPLE, prepare(OK_SAMPLE))
    if len(bad) != 3 or ok:
        raise SystemExit(f"no-halt self-test failed\nbad={bad}\nok={ok}")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        self_test()
        argv = [a for a in argv if a != "--self-test"]
    if not argv:
        print("usage: no-halt.py [--self-test] DIR [DIR...]", file=sys.stderr)
        return 2
    found: list[str] = []
    for arg in argv:
        root = Path(arg)
        if not root.is_dir():
            print(f"no-halt: not a directory: {root}", file=sys.stderr)
            return 2
        found.extend(scan_tree(root))
    if found:
        print("halt sites in non-test code:", file=sys.stderr)
        for line in found:
            print(line, file=sys.stderr)
        print(
            "Initiation may return an error and exit. After that, log the "
            "problem and keep running. Tests are exempt.",
            file=sys.stderr,
        )
        return 1
    print("no halt sites in non-test code")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
