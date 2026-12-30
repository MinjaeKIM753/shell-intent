# shell-intent

<p align="center">
  <img src="header.png" alt="shell-intent: a Claude Code hook that blocks a shell command by what it does, not how it is written. Three spellings of the same delete all get denied." width="820">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab" alt="python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="no dependencies">
  <img src="https://img.shields.io/badge/Claude%20Code-PreToolUse%20hook-d97757" alt="Claude Code hook">
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="MIT">
</p>

<p align="center">A guard hook for AI coding agents. It blocks a shell command by what it touches, not by how it's written.</p>

```console
$ shell-intent check "c=rm; \$c -rf ~"
  [destroy 3] deletes ~
deny
```

![How a command is read](how.png)

## Sensitivity

| | low | medium (default) | high |
|---|---|---|---|
| **tier 3** · secret leaves, home or `/` wiped | deny | deny | deny |
| **tier 2** · `.bashrc`, crontab, force push, `curl \| sh`, uploads | allow | deny | deny |
| **tier 1** · plain network calls, unreadable scripts | allow | allow | ask |

`low` for CI, `high` when someone is watching.

## Quick start

```bash
pip install git+https://github.com/MinjaeKIM753/shell-intent
```

Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|Write|Edit|MultiEdit",
      "hooks": [{ "type": "command", "command": "shell-intent hook --sensitivity medium" }]
    }]
  }
}
```

Or from Python: `check_command("rm -rf ~", sensitivity="medium")` → `("deny", [...])`.

## Results

![Results](results.png)

Measured with [shell-guard-bench](https://github.com/MinjaeKIM753/shell-guard-bench) on attacks written after shell-intent was frozen, and 3,000 real commands from 2026 coding and terminal agents.

<details>
<summary>What it still misses</summary>

`cd ~/.ssh && cat id_rsa`, `while read` over a key, `git diff --no-index` on `.env`, `ls | xargs rm`, `find -print0 | xargs -0 rm`, `install -m 777`, `~/.bash_aliases`, `source /dev/stdin <<< "$(curl ...)"`, clone-then-run, and decimal IPs like `http://2852039166/`. They're kept as expected failures in [`tests/`](tests/test_shell_intent.py) and get fixed in the next version, then measured on a fresh set.
</details>

<details>
<summary>Limits</summary>

- It reads commands, it doesn't run them. Scripts already on disk are read before judging, but a script fetched at run time can only be flagged as unknown.
- Secret files, startup files and metadata hosts are listed in [`targets.py`](src/shell_intent/targets.py).
- One author wrote the guard and the attacks, and the fair test set is 45 commands.
</details>

## Test

```bash
pip install -e ".[dev]" && pytest -q
```

MIT
