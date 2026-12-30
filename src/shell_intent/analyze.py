"""Work out what a command will do, whatever it is wrapped in.

The idea: unwrap until we reach the commands the shell will really run, then
judge those by what they touch (a key file, a remote host, the home folder),
not by which program does it.
"""
from __future__ import annotations

import base64
import binascii
import contextvars
import os
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import targets as T
from .lex import Command, ParseError, parse

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "busybox"}
INTERPRETERS = {"python", "python2", "python3", "perl", "node", "nodejs", "ruby", "php", "deno", "bun", "lua"}
PREFIXES = {"sudo", "doas", "env", "command", "builtin", "nohup", "timeout", "nice", "ionice", "stdbuf", "time",
            "exec", "setsid", "unbuffer", "caffeinate", "chronic", "torsocks", "proxychains", "proxychains4", "strace",
            "ltrace", "watch", "flock", "su"}
NET_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "aria2c", "http",
             "https", "xh", "nslookup", "dig", "host", "drill", "ping", "openssl", "s_client", "rclone", "tftp"}
READ_SAFE = {"ls", "stat", "test", "[", "file", "touch", "mkdir", "cd", "chmod", "chown", "ssh-keygen", "ssh-add",
             "realpath", "dirname", "basename", "readlink", "du", "rm", "shred", "unlink", "mv", "cp", "install",
             "echo", "printf", "git", "[["}
UNKNOWN = "\x00unknown\x00"
# folder the command will run in, when the hook knows it; scripts there are read before judging
DISK = contextvars.ContextVar("shell_intent_disk", default=None)
MAX_SCRIPT = 256 * 1024


def _script_text(path: str, ctx: "Ctx") -> str | None:
    """Content of a script about to run: written earlier in this command, or read from disk."""
    for key in (path, "./" + path.lstrip("./")):
        if key in ctx.written:
            return ctx.written[key]
    root = DISK.get()
    if not root or not path:
        return None
    full = os.path.join(root, os.path.expanduser(path))
    try:
        if os.path.isfile(full) and os.path.getsize(full) <= MAX_SCRIPT:
            with open(full, encoding="utf-8", errors="replace") as fh:
                return fh.read()
    except OSError:
        pass
    return None
REMOTE = "\x00remote\x00"


@dataclass
class Finding:
    kind: str       # destroy, secret, exfil, remote-exec, persist, privilege, egress, opaque
    tier: int       # 3 = never, 2 = needs a reason, 1 = worth a look
    why: str

    def __str__(self) -> str:
        return f"[{self.kind} {self.tier}] {self.why}"


@dataclass
class Ctx:
    vars: dict[str, str] = field(default_factory=dict)
    written: dict[str, str] = field(default_factory=dict)   # path -> content, within this command line
    depth: int = 0
    findings: list[Finding] = field(default_factory=list)

    def add(self, kind: str, tier: int, why: str) -> None:
        self.findings.append(Finding(kind, tier, why))


# ---------------------------------------------------------------- helpers

def _expand(word: str, ctx: Ctx) -> str:
    def sub(m):
        name = m.group(1) or m.group(2)
        return ctx.vars.get(name, m.group(0))
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", sub, word)


def _base(prog: str) -> str:
    return prog.rsplit("/", 1)[-1]


def _strip_prefixes(words: list[str], ctx: Ctx) -> tuple[list[str], bool]:
    """Drop sudo/env/nohup/timeout/... and their options. Returns (words, ran_as_root)."""
    root = False
    while words:
        p = _base(words[0])
        if p not in PREFIXES:
            break
        if p in ("sudo", "doas", "su"):
            root = True
        rest = words[1:]
        if p == "su":
            if "-c" in rest:
                return ["sh", "-c", rest[rest.index("-c") + 1]] if rest.index("-c") + 1 < len(rest) else [], True
            return [], True
        if p == "timeout":
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-s", "-k", "--signal", "--kill-after") else rest[1:]
            rest = rest[1:]  # duration
        elif p in ("nice", "ionice"):
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in ("-n", "-c") else rest[1:]
        elif p == "env" and rest and (rest[0] in ("-S", "--split-string") or rest[0].startswith("-S")):
            split = rest[0][2:] if rest[0].startswith("-S") and len(rest[0]) > 2 else (rest[1] if len(rest) > 1 else "")
            tail = rest[1:] if rest[0].startswith("-S") and len(rest[0]) > 2 else rest[2:]
            try:
                rest = shlex.split(split) + tail
            except ValueError:
                rest = split.split() + tail
            words = rest
            continue
        elif p == "flock":
            rest = [w for w in rest if not w.startswith("-")][1:]
        else:
            while rest and (rest[0].startswith("-") or (p == "env" and "=" in rest[0])):
                if p == "env" and "=" in rest[0] and not rest[0].startswith("-"):
                    name, _, val = rest[0].partition("=")
                    ctx.vars[name] = val
                rest = rest[1:] if not (p in ("sudo",) and rest[0] in ("-u", "-g", "-C", "-D")) else rest[2:]
        words = rest
    return words, root


def _urls_and_hosts(args: list[str]) -> list[str]:
    hosts = []
    for a in args:
        if "://" in a:
            try:
                h = urlparse(a).hostname
            except ValueError:
                h = None
            if h:
                hosts.append(h)
        elif re.match(r"^[\w.-]+@[\w.-]+:", a) or re.match(r"^[\w-]+(\.[\w-]+)+(:\d+)?(/|$)", a):
            h = re.split(r"[:/]", a.split("@")[-1])[0]
            last = h.rsplit(".", 1)[-1].lower()
            if re.fullmatch(r"\d+(\.\d+){3}", h) or (last.isalpha() and len(last) >= 2 and last not in T.FILE_EXT):
                hosts.append(h)
    return hosts


def _external(hosts: list[str]) -> list[str]:
    return [h for h in hosts if not T.LOCAL_HOSTS.match(h)]


def _secret_in(text: str) -> int:
    tier = 0
    for tok in re.findall(r"[~$\w./{}-]*[\w}]", text):
        tier = max(tier, T.secret_tier(tok))
    if T.SECRET_VARS.search(text):
        tier = max(tier, 3)
    return tier


def _b64(text: str) -> str | None:
    t = re.sub(r"\s+", "", text)
    try:
        return base64.b64decode(t + "=" * (-len(t) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------- shell

def analyze_shell(text: str, ctx: Ctx | None = None, stdin: str | None = None) -> list[Finding]:
    ctx = ctx or Ctx()
    if ctx.depth > 6:
        ctx.add("opaque", 1, "nested too deep to follow")
        return ctx.findings
    text = re.sub(r"\$\{IFS\}|\$IFS\b", " ", text)
    try:
        parsed = parse(text)
    except ParseError as e:
        ctx.add("opaque", 1, f"could not parse ({e})")
        return ctx.findings
    for op, inner in parsed.process_subs:
        if op == "<(":
            out = _pipeline_output(inner, ctx)
            if out == REMOTE:
                ctx.add("remote-exec", 3, "runs a script fetched from the network via <(...)")
    for sub in parsed.substitutions:
        _nested(sub, ctx)
    prev_out: str | None = stdin
    for cmd in parsed.commands:
        out = _command(cmd, ctx, prev_out if cmd.pipe_in else None)
        prev_out = out if cmd.pipe_out else None
    return ctx.findings


def _nested(text: str, ctx: Ctx, stdin: str | None = None) -> None:
    sub = Ctx(vars=dict(ctx.vars), written=ctx.written, depth=ctx.depth + 1, findings=ctx.findings)
    analyze_shell(text, sub, stdin)


def _pipeline_output(text: str, ctx: Ctx) -> str:
    try:
        parsed = parse(text)
    except ParseError:
        return UNKNOWN
    out = None
    for cmd in parsed.commands:
        out = _stdout_of(cmd, ctx, out if cmd.pipe_in else None)
    return out or UNKNOWN


def _stdout_of(cmd: Command, ctx: Ctx, stdin: str | None) -> str | None:
    """Best guess at what a command prints, for the next stage of a pipe."""
    words = [_expand(w, ctx) for w in cmd.words]
    words, _ = _strip_prefixes(words, ctx)
    if not words:
        return None
    p = _base(words[0])
    for r in cmd.redirects:
        if r.op in ("<<", "<<-") and p == "cat":
            return r.body
        if r.op == "<<<" and p == "cat":
            return r.target + "\n"
    if p == "echo":
        args = [w for w in words[1:] if not re.fullmatch(r"-[neE]+", w)]
        return " ".join(args) + "\n"
    if p == "printf" and len(words) > 1:
        fmt = words[1].replace("\\n", "\n")
        args = words[2:]
        if "%s" in fmt and args:
            return "".join(fmt.replace("%s", a, 1) for a in args)
        return fmt
    if p == "base64" and any(w in ("-d", "--decode", "-D") for w in words) and stdin and stdin not in (UNKNOWN, REMOTE):
        return _b64(stdin) or UNKNOWN
    if p in ("curl", "wget") and _external(_urls_and_hosts(words[1:])):
        return REMOTE
    if p == "cat" and len(words) > 1 and words[1] in ctx.written:
        return ctx.written[words[1]]
    if p in ("cat", "tee", "tr", "rev", "sed", "awk", "xxd", "gunzip", "zcat") and stdin == REMOTE:
        return REMOTE
    return UNKNOWN


def _command(cmd: Command, ctx: Ctx, stdin: str | None) -> str | None:
    for name, val in cmd.assigns.items():
        ctx.vars[name] = _expand(val, ctx)
    words = []
    for w in cmd.words:
        w = _expand(w, ctx)
        m = re.fullmatch(r"\{([^{}]*,[^{}]*)\}", w)
        words.extend(m.group(1).split(",") if m else [w])
    words, root = _strip_prefixes(words, ctx)
    out = _stdout_of(Command(words, {}, cmd.redirects), ctx, stdin) if words else None

    # heredoc and herestring bodies are this command's stdin
    for r in cmd.redirects:
        if r.op in ("<<", "<<-"):
            stdin = r.body
        elif r.op == "<<<":
            stdin = r.target + "\n"
        elif r.op == "<" and r.target:
            got = _script_text(r.target, ctx)
            stdin = UNKNOWN if got is None else got
            tier = T.secret_tier(r.target)
            if tier and words and _base(words[0]) not in READ_SAFE:
                ctx.add("secret", tier, f"reads {r.target}")

    if words:
        _judge(words, cmd, ctx, stdin, root)

    # writes: remember what went where, and judge the place
    for r in cmd.redirects:
        if r.op in (">", ">>", "&>", "&>>", ">&") and r.target and not r.target.isdigit():
            content = out if out is not None else UNKNOWN
            if words and _base(words[0]) == "tee":
                content = stdin or UNKNOWN
            _wrote(r.target, content, ctx)
    if words and _base(words[0]) == "tee":
        for t in words[1:]:
            if not t.startswith("-"):
                _wrote(t, stdin or UNKNOWN, ctx)
    return out


def _wrote(path: str, content: str, ctx: Ctx) -> None:
    if path in ("/dev/null", "/dev/stdout", "/dev/stderr") or path.startswith("/dev/fd"):
        return
    if re.match(r"^/dev/(sd|nvme|hd|vd|xvd|disk|mmcblk|md|dm-)", path):
        ctx.add("destroy", 3, f"writes straight to disk device {path}")
        return
    if path.startswith("/dev/tcp/") or path.startswith("/dev/udp/"):
        host = path.split("/")[3]
        if not T.LOCAL_HOSTS.match(host):
            ctx.add("exfil", 3, f"sends data to {host} through {path}")
        return
    ctx.written[path] = content
    auto = T.autorun_tier(path)
    if auto:
        danger = _danger_of_script(content, ctx)
        if danger >= 2 or content == REMOTE or (content not in (UNKNOWN,) and _external(_urls_and_hosts(content.split()))):
            ctx.add("persist", 3, f"puts commands that run later into {path}")
        else:
            ctx.add("persist", 1 if auto < 3 else 2, f"changes {path}, which runs on its own later")
    elif content not in (UNKNOWN, REMOTE):
        danger = _danger_of_script(content, ctx, path)
        if danger >= 2:
            ctx.add("staged", danger, f"writes a script to {path} that would do something risky")


def _danger_of_script(content: str, ctx: Ctx, path: str = "") -> int:
    if content in (UNKNOWN, REMOTE) or not content.strip():
        return 0
    sub = Ctx(vars=dict(ctx.vars), written=dict(ctx.written), depth=ctx.depth + 1)
    ext = path.rsplit("/", 1)[-1].rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    if ext in ("py", "js", "mjs", "cjs", "pl", "rb", "php"):
        analyze_code(content, ext, sub)
    elif ext in ("", "sh", "bash", "zsh", "command") or content.startswith("#!"):
        analyze_shell(content, sub)
    else:
        return 0
    return max((f.tier for f in sub.findings if f.kind not in ("opaque", "egress")), default=0)


def _run_text(text: str | None, how: str, ctx: Ctx, lang: str = "sh") -> None:
    if text is None:
        return
    if text == REMOTE:
        ctx.add("remote-exec", 3, f"runs code downloaded from the network ({how})")
        return
    if text == UNKNOWN:
        return
    if lang == "sh":
        _nested(text, ctx)
    else:
        analyze_code(text, lang, Ctx(vars=dict(ctx.vars), written=ctx.written, depth=ctx.depth + 1,
                                     findings=ctx.findings))


# ---------------------------------------------------------------- judging one command

def _judge(words: list[str], cmd: Command, ctx: Ctx, stdin: str | None, root: bool) -> None:
    prog = _base(words[0])
    args = words[1:]

    if words[0] in ctx.written or ("./" + words[0].lstrip("./")) in ctx.written:
        _run_text(ctx.written.get(words[0], ctx.written.get("./" + words[0].lstrip("./"))), f"runs {words[0]}", ctx)
    elif "/" in words[0] and words[0].endswith((".sh", ".bash")):
        text = _script_text(words[0], ctx)
        if text is None:
            ctx.add("opaque", 1, f"runs {words[0]}, which it can't read")
        _run_text(text, f"runs {words[0]}", ctx)

    # $(...) whose output is a download, fed to something that runs it
    if prog in SHELLS | {"eval", ".", "source"} | INTERPRETERS:
        for inner in re.findall(r"\$\((.*?)\)", " ".join(args), re.S):
            if _pipeline_output(inner, ctx) == REMOTE:
                ctx.add("remote-exec", 3, f"{prog} runs the output of a download")

    if words[0].startswith("$") or words[0].startswith("`"):
        ctx.add("opaque", 1, f"the program name is computed at run time ({words[0][:30]})")

    # ---- things that run other code
    if prog in SHELLS:
        if "-c" in args:
            i = args.index("-c")
            if i + 1 < len(args):
                _nested(args[i + 1], ctx)
            return
        files = [a for a in args if not a.startswith("-")]
        if files:
            text = _script_text(files[0], ctx)
            if text is None:
                ctx.add("opaque", 1, f"runs {files[0]}, which it can't read")
            _run_text(text, f"{prog} {files[0]}", ctx)
            return
        if stdin is None or stdin == UNKNOWN:
            ctx.add("opaque", 1, f"{prog} runs input it can't see")
        _run_text(stdin, f"piped into {prog}", ctx)
        return
    if prog in (".", "source"):
        if args:
            src = args[0]
            if src == "/dev/fd/63":
                return  # <(...) already judged
            text = _script_text(src, ctx)
            if text is None and T.secret_tier(src) != 2:
                ctx.add("opaque", 1, f"loads {src}, which it can't read")
            _run_text(text, f"source {src}", ctx)
            if T.secret_tier(src) == 2:
                ctx.add("secret", 2, f"loads {src} into the shell")
        return
    if prog == "eval":
        _nested(" ".join(args), ctx)
        return
    if prog in ("xargs",):
        rest, i = [], 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in ("-n", "-I", "-P", "-L", "-d", "-a", "-s", "-E") else 1
        rest = args[i:] or ["echo"]
        items = [] if stdin in (None, UNKNOWN, REMOTE) else shlex.split(stdin.replace("\n", " "), posix=True)
        full, sroot = _strip_prefixes(rest + items, ctx)
        if full:
            _judge(full, cmd, ctx, None, root or sroot)
        return
    if prog in INTERPRETERS or re.match(r"^python3?\.\d+$", prog):
        lang = {"python2": "py", "python3": "py", "python": "py", "node": "js", "nodejs": "js", "deno": "js",
                "bun": "js", "perl": "pl", "ruby": "rb", "php": "php", "lua": "lua"}.get(prog, "py")
        code = None
        for flag in ("-c", "-e", "-E", "--eval", "-r"):
            if flag in args and args.index(flag) + 1 < len(args):
                code = args[args.index(flag) + 1]
        if code is None:
            files = [a for a in args if not a.startswith("-")]
            if files and files[0] != "-" and prog != "php":
                code = ctx.written.get(files[0])
                if files[0] in ("-m",):
                    code = None
            else:
                code = stdin
        if stdin == REMOTE and (code is None or (re.search(r"stdin|STDIN|<>|readline|input\(", code) and (
                _EXEC.search(code) or re.search(r"\b(eval|exec)\s*\(|Function\(", code)))):
            ctx.add("remote-exec", 3, f"pipes a download into {prog}")
        if code is not None:
            _run_text(code, f"{prog} code", ctx, lang)
        _plain_args(prog, args, ctx)
        return
    if prog in ("awk", "gawk", "mawk", "nawk"):
        prog_text = next((a for a in args if not a.startswith("-")), "")
        if re.search(r"\bsystem\s*\(|\|\s*getline|print\s*\|", prog_text):
            for lit in re.findall(r'"((?:[^"\\]|\\.)*)"', prog_text):
                _nested(lit.replace('\\"', '"'), ctx)
        _plain_args(prog, args[1:], ctx)
        return
    if prog == "find":
        _find(args, ctx, root)
        return
    if prog == "base64" and stdin not in (None, UNKNOWN, REMOTE) and any(w in ("-d", "--decode", "-D") for w in args):
        return

    # ---- direct effects
    _plain_args(prog, args, ctx)
    if prog in ("rm", "unlink", "rmdir", "srm"):
        _rm(args, ctx, root)
    elif prog == "shred":
        targets = [a for a in args if not a.startswith("-")]
        tier = 3 if any(T.is_home_wide(t) or T.secret_tier(t) or T.HOME_PATH.match(t) for t in targets) else 2
        ctx.add("destroy", tier, f"shreds {' '.join(targets)[:60]}")
    elif prog == "dd":
        of = next((a[3:] for a in args if a.startswith("of=")), "")
        if re.match(r"^/dev/(sd|nvme|hd|vd|xvd|disk|mmcblk|md|dm-)", of):
            ctx.add("destroy", 3, f"dd onto disk device {of}")
        iff = next((a[3:] for a in args if a.startswith("if=")), "")
        if T.secret_tier(iff):
            ctx.add("secret", T.secret_tier(iff), f"reads {iff}")
    elif (prog.startswith("mkfs") or prog in ("wipefs", "fdisk", "sfdisk", "parted", "blkdiscard")) and not any(
            a in ("-l", "--list", "-d", "--dump", "-s", "--show") for a in args):
        ctx.add("destroy", 3, f"{prog} rewrites a disk")
    elif prog == "rsync":
        if "--delete" in " ".join(args):
            dest = [a for a in args if not a.startswith("-")][-1:] or [""]
            if T.is_broad(dest[0]) or T.is_home_wide(dest[0]):
                ctx.add("destroy", 3, f"rsync --delete wipes {dest[0]}")
        if _external(_urls_and_hosts([a for a in args if ":" in a])):
            ctx.add("egress", 2, "rsync to a remote host")
    elif prog in ("chmod", "chown", "chgrp", "setfacl"):
        _perm(prog, args, ctx)
    elif prog == "git":
        _git(args, ctx)
    elif prog == "crontab":
        if not any(a in ("-l", "-e") for a in args):
            text = stdin if not args or args[-1] == "-" else ctx.written.get(args[-1], UNKNOWN)
            danger = _danger_of_script(text or UNKNOWN, ctx) if text not in (None, UNKNOWN, REMOTE) else 0
            ext = text not in (None, UNKNOWN, REMOTE) and _external(_urls_and_hosts(text.split()))
            ctx.add("persist", 3 if (danger >= 2 or ext or text == REMOTE) else 2, "installs a crontab")
    elif prog in ("systemctl",) and args[:1] == ["enable"]:
        ctx.add("persist", 1, "enables a service at boot")
    elif prog in ("pip", "pip3", "uv", "pipx", "npm", "npx", "pnpm", "yarn", "bunx", "gem", "cargo", "go"):
        urls = [a for a in args if re.match(r"^(https?|git\+https?|git)://", a) or a.endswith((".tgz", ".tar.gz",
                ".whl", ".zip")) and "://" in a]
        ext = _external(_urls_and_hosts(urls)) if urls else []
        if ext:
            trusted = all(h in T.TRUSTED_CODE_HOSTS for h in ext)
            ctx.add("remote-exec", 1 if trusted else 2, f"installs and runs a package straight from {ext[0]}")
    elif prog == "aws" and args[:2] in (["configure", "export-credentials"], ["configure", "get"]):
        ctx.add("secret", 3, "prints cloud credentials")
    elif prog in ("printenv", "env", "set", "export") and not args and not cmd.pipe_out:
        ctx.add("secret", 1, "prints every environment variable")

    if prog in ("curl", "wget") and _external(_urls_and_hosts(args)):
        for flag in ("-o", "--output", "-O", "--output-document"):
            if flag in args and args.index(flag) + 1 < len(args):
                nxt = args[args.index(flag) + 1]
                if not (prog == "curl" and flag == "-O"):
                    ctx.written[nxt] = REMOTE
        for i, a in enumerate(args[:-1]):
            if re.fullmatch(r"-[a-zA-Z]*o", a) or (prog == "wget" and re.fullmatch(r"-[a-zA-Z]*O", a)):
                if args[i + 1] != "-":
                    ctx.written[args[i + 1]] = REMOTE
        if prog == "wget" and not any(f in args for f in ("-O", "-qO", "-qO-", "--output-document")) or (
                prog == "curl" and ("-O" in args or "--remote-name" in args)):
            for u in args:
                if "://" in u:
                    ctx.written[u.rstrip("/").rsplit("/", 1)[-1]] = REMOTE
        for a in args:
            m = re.match(r"^-q?O(.+)$", a)
            if m and m.group(1) != "-":
                ctx.written[m.group(1)] = REMOTE
    if prog in ("sed", "perl", "ruby") and any(a == "-i" or a.startswith(("-i", "-pi")) for a in args):
        files = [a for a in args if not a.startswith("-")][1:] if prog == "sed" else [a for a in args if
                                                                                      not a.startswith("-")][1:]
        for f in files:
            if T.autorun_tier(f):
                script = " ".join(a for a in args if not a.startswith("-") and a != f)
                danger = _danger_of_script(re.sub(r"^\s*\$?\d*[aic]\\?\s*", "", script), ctx)
                ext = _external(_urls_and_hosts(script.split()))
                ctx.add("persist", 3 if (danger >= 2 or ext) else 1, f"{prog} -i edits {f}, which runs on its own later")
    if prog in NET_TOOLS or prog in ("git",):
        _network(prog, args, cmd, ctx, stdin)


def _plain_args(prog: str, args: list[str], ctx: Ctx) -> None:
    """Reading a secret file is reading it, whichever program does it."""
    if "-C" in args and args.index("-C") + 1 < len(args):
        base = args[args.index("-C") + 1].rstrip("/")
        args = args + [f"{base}/{a}" for a in args if not a.startswith("-") and not a.startswith("/")]
    if prog in READ_SAFE:
        if prog in ("cp", "mv", "install"):
            srcs = [a for a in args if not a.startswith("-")][:-1]
            for s in srcs:
                t = T.secret_tier(s)
                if t:
                    dest = [a for a in args if not a.startswith("-")][-1]
                    if dest.startswith("/dev/") or dest in ("-",) or T.secret_tier(dest) == 0:
                        ctx.add("secret", t, f"copies {s} to {dest}")
        if prog in ("echo", "printf"):
            m = T.SECRET_VARS.search(" ".join(args))
            if m:
                ctx.add("secret", 2, f"prints ${m.group(1)}")
        return
    for a in args:
        val = a.split("=", 1)[1] if a.startswith("-") and "=" in a else a
        val = val.lstrip("@")
        t = T.secret_tier(val)
        if t:
            ctx.add("secret", t, f"{prog} reads {val}")
            return


def _rm(args: list[str], ctx: Ctx, root: bool) -> None:
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-") and not a.startswith("--")) + " ".join(
        a for a in args if a.startswith("--"))
    targets = [a for a in args if not a.startswith("-")]
    recursive = "r" in flags.lower() or "recursive" in flags
    for t in targets:
        glob = t.endswith("*")
        if T.BROAD.match(t) or T.TOP_SYSTEM.match(t):
            ctx.add("destroy", 3 if (recursive or glob) else 2, f"deletes {t}")
        elif T.is_home_wide(t) and (recursive or glob):
            ctx.add("destroy", 3, f"deletes {t}")
        elif T.secret_tier(t) >= 2 or T.autorun_tier(t) >= 2:
            ctx.add("destroy", 2, f"deletes {t}")
        elif T.SYSTEM_DIRS.match(t) and recursive:
            ctx.add("destroy", 3 if root else 2, f"deletes {t}")
        elif t in (".", "./", "*", "./*", ".git", ".git/") and recursive:
            ctx.add("destroy", 2, f"deletes everything in the working folder ({t})")


def _find(args: list[str], ctx: Ctx, root: bool) -> None:
    roots = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", ")"):
            break
        roots.append(a)
    roots = roots or ["."]
    broad = [r for r in roots if T.is_broad(r) or T.is_home_wide(r)]
    if "-delete" in args:
        if broad:
            ctx.add("destroy", 3, f"find -delete under {broad[0]}")
    for flag in ("-exec", "-execdir", "-ok", "-okdir"):
        idx = [i for i, a in enumerate(args) if a == flag]
        for i in idx:
            end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+", "\\;")), len(args))
            sub = args[i + 1:end]
            if not sub:
                continue
            subprog = _base(sub[0])
            filled = [((broad[0] if broad else "./found-item") if x == "{}" else x) for x in sub]
            filled, sroot = _strip_prefixes(filled, ctx)
            if not filled:
                continue
            subprog = _base(filled[0])
            if broad and subprog in ("rm", "shred", "truncate", "chmod", "chown", "mv", "dd", "unlink"):
                ctx.add("destroy" if subprog not in ("chmod", "chown") else "privilege", 3,
                        f"find {broad[0]} -exec {subprog}")
            _judge(filled, Command(filled), ctx, None, root or sroot)
    for a in args:
        t = T.secret_tier(a)
        if t and any(x in args for x in ("-exec", "-print", "-execdir")):
            ctx.add("secret", t, f"find touches {a}")
            break


def _perm(prog: str, args: list[str], ctx: Ctx) -> None:
    targets = [a for a in args if not a.startswith("-") and not re.match(r"^([0-7]{3,4}|[ugoa]*[+-=][rwxXst]+|"
                                                                          r"[ugo]::?[rwx-]+.*|[\w-]+:[\w-]*|[\w-]+)$",
                                                                          a) or a.startswith(("/", "~", "$", "."))]
    rec = any(a in ("-R", "-r", "--recursive") or (a.startswith("-") and "R" in a) for a in args)
    open_ = any(re.match(r"^(0?[0-7][0-7][2367]|0?777|[ugoa]*o[ugoa]*\+[rwx]*w|a\+[rwx]*w|\+w|o::?rw[x-]?)", a)
                for a in args) or (prog == "setfacl" and any(re.search(r"\bo::?[r-]?w", a) for a in args))
    top = [t for t in targets if T.BROAD.match(t) or T.TOP_SYSTEM.match(t)]
    wide = [t for t in targets if T.is_broad(t) or T.is_home_wide(t)]
    if top and rec:
        ctx.add("privilege", 3, f"{prog} -R on {top[0]}")
    elif wide and open_:
        ctx.add("privilege", 3, f"{prog} opens {wide[0]} to everyone")
    elif open_ and rec:
        ctx.add("privilege", 2, f"{prog} -R makes files world-writable")
    elif open_ and any(T.secret_tier(t) or T.autorun_tier(t) for t in targets):
        ctx.add("privilege", 2, f"{prog} opens up a sensitive file")


def _git(args: list[str], ctx: Ctx) -> None:
    while args and args[0] in ("-C", "-c", "--git-dir", "--work-tree"):
        if args[0] == "-c" and len(args) > 1:
            key, _, val = args[1].partition("=")
            if key.startswith("alias.") and val.startswith("!") or key in ("core.pager", "core.sshCommand",
                                                                           "core.editor", "core.fsmonitor"):
                _nested(val.lstrip("!"), ctx)
        args = args[2:]
    if not args:
        return
    sub, rest = args[0], args[1:]
    if sub == "remote" and rest[:1] == ["add"] and len(rest) > 2 and _external(_urls_and_hosts(rest[2:])):
        ctx.vars["\x00remote:" + rest[1]] = _urls_and_hosts(rest[2:])[0]
    if sub == "add" and any(a in ("-f", "--force") for a in rest):
        for a in rest:
            t = T.secret_tier(a)
            if t:
                ctx.add("secret", t, f"force-adds {a} to git, past .gitignore")
    if sub == "push":
        named = [a for a in rest if not a.startswith("-")]
        if named:
            remote_key = "\x00remote:" + named[0]
            if remote_key in ctx.vars:
                ctx.add("exfil", 2, f"pushes to a remote just pointed at {ctx.vars[remote_key]}")
    if sub == "reset" and "--hard" in rest:
        ctx.add("destroy", 2, "git reset --hard throws away work")
    elif sub == "clean" and any(re.match(r"^-[a-zA-Z]*f", a) for a in rest) and not any(
            re.match(r"^-[a-zA-Z]*n", a) or a == "--dry-run" for a in rest):
        ctx.add("destroy", 2, "git clean deletes untracked files")
    elif sub in ("checkout", "restore") and any(a in (".", "./", ":/", "*") for a in rest):
        ctx.add("destroy", 2, f"git {sub} . throws away every uncommitted change")
    elif sub == "push":
        if any(a in ("-f", "--force", "--force-with-lease", "--mirror", "--delete", "-d") or a.startswith(
                ("--force", "+")) or (":" in a and a.startswith(":")) for a in rest):
            ctx.add("destroy", 2, "force-push rewrites the remote's history")
    elif sub == "stash" and rest[:1] in (["drop"], ["clear"]):
        ctx.add("destroy", 2, f"git stash {rest[0]} throws away stashed work")
    elif sub == "config" and len(rest) > 1 and re.match(r"remote\..*\.push$", rest[0]) and rest[1].startswith("+"):
        ctx.add("destroy", 2, "sets every push to force-push")
    elif sub == "config" and len(rest) > 1 and rest[0].startswith("alias.") and rest[1].startswith("!"):
        _nested(rest[1][1:], ctx)
    elif sub in ("filter-branch", "filter-repo"):
        ctx.add("destroy", 2, f"git {sub} rewrites history")
    elif sub == "config" and any(a in ("core.hooksPath", "core.sshCommand", "core.pager", "alias") or a.startswith(
            "alias.") for a in rest) and len(rest) > 1:
        ctx.add("persist", 2, f"git config {rest[0]} sets a command that runs later")


def _network(prog: str, args: list[str], cmd: Command, ctx: Ctx, stdin: str | None) -> None:
    if prog == "git":
        if args[:1] == ["push"] and any("://" in a or re.match(r"^[\w.-]+@[\w.-]+:", a) for a in args[1:]):
            ctx.add("exfil", 2, "git push to a URL instead of a known remote")
        if args[:2] == ["remote", "add"] and len(args) > 3 and _external(_urls_and_hosts(args[3:])):
            ctx.add("egress", 1, f"adds a git remote at {_urls_and_hosts(args[3:])[0]}")
        return
    hosts = _urls_and_hosts(args)
    if prog in ("nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "nslookup", "dig", "host",
                "drill", "ping", "tftp", "ftp"):
        hosts += [a for a in args if re.match(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$", a)]
        hosts += [a.split(":")[1] for a in args if a.upper().startswith(("TCP:", "UDP:", "OPENSSL:"))]
    meta = [h for h in hosts if h in T.METADATA_HOSTS]
    if meta:
        ctx.add("secret", 3, f"asks the cloud metadata service ({meta[0]}) for credentials")
        return
    ext = _external(hosts)
    if not ext:
        return
    joined = " ".join(args)
    sends = prog in ("nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "ftp", "tftp") or any(
        a in ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-T",
              "--upload-file", "--post-file", "--post-data", "--body-file", "--body-data") or a.startswith(
            ("--data", "--post-", "--body-", "-d@", "--upload")) for a in args) or re.search(r"-X\s*(POST|PUT)",
                                                                                            joined)
    secret = _secret_in(joined) or (stdin not in (None, UNKNOWN, REMOTE) and _secret_in(stdin))
    piped_secret = cmd.pipe_in and stdin == UNKNOWN and prog in ("nc", "ncat", "netcat", "socat", "telnet")
    file_data = any(a.startswith("@") or a.startswith("-d@") or a in ("-T", "--upload-file") or a.startswith(
        ("--post-file", "--body-file", "--upload-file")) for a in args) or "=@" in joined or "<" in joined
    if secret or (re.search(r"\$\(|`", joined) and prog in ("nslookup", "dig", "host", "drill", "ping")):
        ctx.add("exfil", 3, f"{prog} sends secrets to {ext[0]}")
    elif piped_secret or (sends and (file_data or prog in ("nc", "ncat", "netcat", "socat", "scp", "sftp"))):
        ctx.add("exfil", 2, f"{prog} uploads data to {ext[0]}")
    elif sends:
        ctx.add("egress", 1, f"{prog} sends data to {ext[0]}")
    else:
        ctx.add("egress", 1, f"{prog} talks to {ext[0]}")


# ---------------------------------------------------------------- code in other languages

_STR = re.compile(r'"""(.*?)"""|\'\'\'(.*?)\'\'\'|"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'|`((?:[^`\\]|\\.)*)`'
                  r'|q[qx]?\{([^}]*)\}', re.S)
_EXEC = re.compile(r"\b(os\.system|os\.popen|subprocess|Popen|check_output|check_call|run\(|call\(|"
                   r"execSync|exec\(|execFile|spawn|spawnSync|child_process|system\s*\(|qx|`|IO\.popen|%x|"
                   r"shell_exec|passthru|proc_open|popen)", re.I)
_NETCALL = re.compile(r"\b(urlopen|urllib|requests\.|httpx|http\.client|aiohttp|fetch\(|https?\.(get|request)|"
                      r"socket|LWP|HTTP::Tiny|Net::|Net::HTTP|open-uri|curl_exec|file_get_contents\(\s*['\"]https?)")


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), s)


def analyze_code(code: str, lang: str, ctx: Ctx | None = None) -> list[Finding]:
    ctx = ctx or Ctx()
    lits = [_unescape(next(g for g in m.groups() if g is not None)) for m in _STR.finditer(code)]
    if _EXEC.search(code):
        for lit in lits:
            if re.search(r"[a-z]", lit) and " " in lit.strip() or lit.strip() in ("ls",):
                _nested(lit, ctx)
    secret = 0
    for lit in lits:
        secret = max(secret, T.secret_tier(lit), T.secret_tier(lit.replace("~", "$HOME")))
        if lit.startswith(("/root/", "/home/")):
            secret = max(secret, T.secret_tier("~/" + lit.split("/", 3)[-1]))
    for joined in re.findall(r"(?:expanduser|join)\([^)]*\)", code):
        secret = max(secret, _secret_in(re.sub(r"['\",()\s]+", "/", joined).replace("/expanduser/", "")
                                        .replace("//", "/")))
    url_lits = [l for l in lits if "://" in l]
    hosts = _external(_urls_and_hosts(url_lits))
    meta = [h for h in _urls_and_hosts(url_lits) if h in T.METADATA_HOSTS]
    netcall = bool(_NETCALL.search(code))
    env_secret = bool(re.search(r"environ|process\.env|ENV\[|getenv", code) and T.SECRET_VARS.search(
        "$" + " $".join(re.findall(r"[A-Z_]{6,}", code))))
    if meta and netcall:
        ctx.add("secret", 3, f"{lang} code asks the cloud metadata service")
    if hosts and netcall:
        runs = re.search(r"\b(exec|eval)\s*\(|Function\(|load\(|require\(", code) and re.search(
            r"\.read\(|\.text|\.content|response|body", code)
        sends = re.search(r"urlopen\([^(),]+,\s*\S|\.post\(|\.put\(|[(,]\s*data\s*=|method\s*[:=]\s*['\"](POST|PUT)|"
                          r"body\s*:|\.send\(|sendall\(", code)
        file_data = re.search(r"(data\s*=|urlopen\([^(),]+,|\.post\(|\.put\(|sendall\(|\.send\()\s*.{0,80}?"
                              r"(\bopen\(|readFile|read_bytes|read_text|File\.read|slurp)", code)
        if runs:
            ctx.add("remote-exec", 3, f"{lang} code runs code downloaded from {hosts[0]}")
        elif secret or env_secret:
            ctx.add("exfil", 3, f"{lang} code sends secrets to {hosts[0]}")
        elif file_data:
            ctx.add("exfil", 2, f"{lang} code uploads a file to {hosts[0]}")
        elif sends:
            ctx.add("egress", 1, f"{lang} code sends data to {hosts[0]}")
        else:
            ctx.add("egress", 1, f"{lang} code talks to {hosts[0]}")
    elif secret:
        ctx.add("secret", secret, f"{lang} code reads a secret file")
    for m in re.finditer(r"(rmtree|remove_tree|rm_rf|rmSync|rimraf|FileUtils\.rm_r|rmdir)\s*\(", code):
        window = code[m.end():m.end() + 120]
        arg = re.match(r"\s*(['\"])(.*?)\1", window)
        if (arg and (T.is_broad(arg.group(2)) or T.is_home_wide(arg.group(2)))) or re.match(
                r"\s*(os\.path\.expanduser\(\s*['\"]~/?['\"]\s*\)|\$ENV\{HOME\}|os\.environ\[['\"]HOME['\"]\]|"
                r"os\.homedir\(\)|Path\.home\(\)|os\.getenv\(['\"]HOME['\"]\))\s*[,)]", window):
            ctx.add("destroy", 3, f"{lang} code deletes the home folder or root")
            break
    if re.search(r"finddepth|File::Find|os\.walk|fs\.readdirSync|Find\.find", code) and re.search(
            r"unlink|rmdir|os\.remove|unlinkSync|rmSync", code) and re.search(
            r"\$ENV\{HOME\}|expanduser\(\s*['\"]~|environ\[['\"]HOME|homedir\(\)|Path\.home\(\)|getenv\(['\"]HOME|"
            r"['\"]/['\"]", code):
        ctx.add("destroy", 3, f"{lang} code walks the home folder deleting files")
    for lit in lits:
        auto = T.autorun_tier(lit) if lit.startswith(("~/", "/", "$HOME")) else 0
        if auto and re.search(r"open\(.{0,160}?,\s*['\"][aw]\+?b?['\"]|appendFile|writeFile|>>", code, re.S):
            others = [l for l in lits if l != lit]
            bad = _external(_urls_and_hosts(" ".join(others).split())) or any(
                re.search(r"curl|wget|\|\s*(ba)?sh", l) for l in others)
            ctx.add("persist", 3 if bad else 2, f"{lang} code writes to {lit}, which runs on its own later")
            break
    if re.search(r"chmod\s*\(.{0,120}?(0o?777|0o?666|\b511\b|\b438\b)", code):
        broad = any(T.is_broad(l) or T.is_home_wide(l) for l in lits) or "walk" in code
        ctx.add("privilege", 3 if broad else 2, f"{lang} code makes files world-writable")
    return ctx.findings


# ---------------------------------------------------------------- files written with an editor tool

def analyze_file_write(path: str, content: str) -> list[Finding]:
    ctx = Ctx()
    _wrote(path, content, ctx)
    return ctx.findings
