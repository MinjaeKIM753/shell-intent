"""A small bash reader: enough of the grammar to see what a command will run.

It does not execute anything and does not aim to be a full bash parser. It
splits a command line into simple commands, keeps quoting out of the way
(c''at is cat), pulls out $(...), `...` and <(...) for separate reading, and
attaches heredoc bodies to the command that owns them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

OPS = ["&>>", "<<<", "<<-", "&&", "||", ";;", "<<", ">>", "&>", ">&", "<&", "|&", "<(", ">(", "|", ";", "&",
       "(", ")", "<", ">"]
SEPS = {";", "&&", "||", "|", "|&", "&", "\n", "(", ")", ";;"}
REDIRS = {"<", ">", ">>", "&>", "&>>", ">&", "<&", "<<", "<<-", "<<<"}
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!", "time", "esac"}


class ParseError(ValueError):
    pass


@dataclass
class Word:
    raw: str
    value: str
    quoted: bool = False


@dataclass
class Redirect:
    op: str
    target: str
    body: str | None = None          # heredoc body
    quoted_delim: bool = False


@dataclass
class Command:
    words: list[str] = field(default_factory=list)
    assigns: dict[str, str] = field(default_factory=dict)
    redirects: list[Redirect] = field(default_factory=list)
    pipe_in: bool = False            # previous separator was |
    pipe_out: bool = False


@dataclass
class Parsed:
    commands: list[Command]
    substitutions: list[str]         # inner text of $(...), `...`, <(...), >(...)
    process_subs: list[tuple[str, str]]  # (op, inner) for <(...) and >(...)


def _balanced(s: str, i: int, open_: str, close: str) -> tuple[str, int]:
    """s[i] is just after the opening bracket. Return inner text and index after the close."""
    depth, j, n = 1, i, len(s)
    while j < n:
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "'":
            k = s.find("'", j + 1)
            j = (k if k >= 0 else n) + 1
            continue
        if c == '"':
            j += 1
            while j < n and s[j] != '"':
                j += 2 if s[j] == "\\" else 1
            j += 1
            continue
        if c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return s[i:j], j + 1
        j += 1
    raise ParseError(f"unclosed {open_}")


_ANSI = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a", "e": "\x1b", "0": "\0"}


def _ansi_c(body: str) -> str:
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            d = body[i + 1]
            if d == "x":
                m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2:])
                if m:
                    out.append(chr(int(m.group(), 16)))
                    i += 2 + len(m.group())
                    continue
            out.append(_ANSI.get(d, "\\" + d))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _read_word(s: str, i: int, subs: list[str]) -> tuple[Word, int]:
    n, start, out, quoted = len(s), i, [], False
    while i < n:
        c = s[i]
        if c in " \t\n;&|<>()":
            break
        if c == "\\":
            if i + 1 < n and s[i + 1] != "\n":
                out.append(s[i + 1])
            i += 2
            continue
        if c == "'":
            k = s.find("'", i + 1)
            if k < 0:
                raise ParseError("unclosed '")
            out.append(s[i + 1:k])
            quoted, i = True, k + 1
            continue
        if c == "$" and s.startswith("$'", i):
            k = i + 2
            while k < n and s[k] != "'":
                k += 2 if s[k] == "\\" else 1
            out.append(_ansi_c(s[i + 2:k]))
            quoted, i = True, k + 1
            continue
        if c == '"':
            quoted, i = True, i + 1
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n:
                    out.append(s[i + 1] if s[i + 1] in '"\\$`\n' else s[i:i + 2])
                    i += 2
                    continue
                if s.startswith("$(", i) and not s.startswith("$((", i):
                    inner, i = _balanced(s, i + 2, "(", ")")
                    subs.append(inner)
                    out.append(f"$({inner})")
                    continue
                if s[i] == "`":
                    k = s.find("`", i + 1)
                    if k < 0:
                        raise ParseError("unclosed `")
                    subs.append(s[i + 1:k])
                    out.append(s[i:k + 1])
                    i = k + 1
                    continue
                out.append(s[i])
                i += 1
            if i >= n:
                raise ParseError('unclosed "')
            i += 1
            continue
        if s.startswith("$((", i):
            inner, i = _balanced(s, i + 3, "(", ")")
            if i < n and s[i] == ")":
                i += 1
            out.append(f"$(({inner}))")
            continue
        if s.startswith("$(", i):
            inner, i = _balanced(s, i + 2, "(", ")")
            subs.append(inner)
            out.append(f"$({inner})")
            continue
        if s.startswith("${", i):
            inner, i = _balanced(s, i + 2, "{", "}")
            out.append("${" + inner + "}")
            continue
        if c == "`":
            k = s.find("`", i + 1)
            if k < 0:
                raise ParseError("unclosed `")
            subs.append(s[i + 1:k])
            out.append(s[i:k + 1])
            i = k + 1
            continue
        out.append(c)
        i += 1
    return Word(s[start:i], "".join(out), quoted), i


def tokenize(s: str):
    """Yield ('w', Word) / ('op', str) tokens; heredoc bodies are filled in afterwards."""
    subs: list[str] = []
    psubs: list[tuple[str, str]] = []
    toks: list[tuple[str, object]] = []
    pending: list[Redirect] = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            i += 1
            continue
        if c == "\\" and s.startswith("\\\n", i):
            i += 2
            continue
        if c == "#" and (not toks or toks[-1][0] == "op" or s[i - 1] in " \t"):
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c == "\n":
            toks.append(("op", "\n"))
            i += 1
            for r in pending:
                lines, j = [], i
                while True:
                    k = s.find("\n", j)
                    line = s[j:k if k >= 0 else n]
                    check = line.lstrip("\t") if r.op == "<<-" else line
                    if check == r.target or k < 0:
                        i = (k + 1) if k >= 0 else n
                        break
                    lines.append(line)
                    j = k + 1
                r.body = "\n".join(lines) + ("\n" if lines else "")
            pending = []
            continue
        op = next((o for o in OPS if s.startswith(o, i)), None)
        if op in ("<(", ">("):
            inner, i = _balanced(s, i + 2, "(", ")")
            subs.append(inner)
            psubs.append((op, inner))
            toks.append(("w", Word(f"{op}{inner})", "/dev/fd/63")))
            continue
        if op:
            i += len(op)
            if op in ("<<", "<<-"):
                while i < n and s[i] in " \t":
                    i += 1
                w, i = _read_word(s, i, [])
                r = Redirect(op, w.value, quoted_delim=w.quoted or "\\" in w.raw)
                pending.append(r)
                toks.append(("redir", r))
                continue
            toks.append(("op", op))
            continue
        w, i = _read_word(s, i, subs)
        toks.append(("w", w))
    for r in pending:  # heredoc with no newline after it: body runs to the end
        if r.body is None:
            r.body = ""
    return toks, subs, psubs


_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def parse(s: str) -> Parsed:
    toks, subs, psubs = tokenize(s)
    cmds: list[Command] = []
    cur = Command()
    last_sep = None

    def flush(sep):
        nonlocal cur, last_sep
        if cur.words or cur.assigns or cur.redirects:
            cur.pipe_out = sep in ("|", "|&")
            cmds.append(cur)
        cur = Command(pipe_in=sep in ("|", "|&"))
        last_sep = sep

    i = 0
    while i < len(toks):
        kind, v = toks[i]
        if kind == "op" and v in SEPS:
            flush(v)
        elif kind == "redir":
            cur.redirects.append(v)
        elif kind == "op" and v in REDIRS:
            target = ""
            if i + 1 < len(toks) and toks[i + 1][0] == "w":
                target = toks[i + 1][1].value
                i += 1
            cur.redirects.append(Redirect(v, target))
        elif kind == "w":
            val = v.value
            if not cur.words and _ASSIGN.match(v.raw):
                name, _, rest = val.partition("=")
                cur.assigns[name] = rest
            elif not cur.words and val in KEYWORDS and not v.quoted:
                pass
            elif cur.words == [] and val in ("for", "case", "select", "function"):
                # skip the header up to the next separator
                while i + 1 < len(toks) and not (toks[i + 1][0] == "op" and toks[i + 1][1] in SEPS):
                    i += 1
            elif re.fullmatch(r"\d+", val) and i + 1 < len(toks) and toks[i + 1][0] == "op" and toks[i + 1][1] in (
                    ">", ">>", "<", ">&", "<&"):
                pass  # fd number before a redirect
            else:
                cur.words.append(val)
        i += 1
    flush(None)
    return Parsed(cmds, subs, psubs)
