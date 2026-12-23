# Proofgate Lite — a tested destructive-command guard for Claude Code (free, MIT)

One PreToolUse hook that stops the expensive shell mistakes an AI coding agent makes:
`rm -rf` of the wrong directory, force-pushes over `main`, `DROP TABLE`, `curl … | sh`,
deleting `.env` or `.ssh`, and the obfuscated versions (`$(which rm) -rf /`, `bash -c "rm -rf /"`).

![Proofgate demo: a blocked rm -rf, a blocked unverified 'done' claim, then a verified turn and its receipt](media/demo.gif)

It is tested against **571 labelled commands** in `tests/bash_corpus.jsonl` — every command with the
decision it must get (`deny`, `ask`, or `allow`). Run the benchmark yourself:

```bash
python3 tests/run_bench.py
```

Zero dependencies, Python 3.9+. Runs locally, in about 40 ms per command.

## Install (manual, 2 minutes)

1. Copy `hooks/` to `<your-repo>/.claude/hooks/proofgate/`.
2. Add to `<your-repo>/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "python3 \"${CLAUDE_PROJECT_DIR}/.claude/hooks/proofgate/guard_bash.py\"", "timeout": 10 } ] }
    ]
  }
}
```

3. Start a new Claude Code session. Try asking Claude to run `rm -rf /` — it will be told no, and why.

Tune it in `.claude/proofgate/config.json` (`bash.allow_patterns`, `extra_deny_patterns`, `extra_ask_patterns`, `protected_branches`).

## What Lite does NOT do

Lite is the guard only. The full **Proofgate** pack adds the part that changes how you work:

- **verify_before_done** — a Stop hook that blocks Claude from saying "done / fixed / works" unless a test, build,
  typecheck or direct run actually passed *after* the edits, in that turn. Honest "I couldn't run it" is allowed.
- **Session receipts** — a Markdown ledger per session: files touched, commands run (pass/fail), what Claude claimed,
  and whether evidence backed it.
- **guard_secrets** — denies reading `.env`/keys/credential stores, asks before writing them, and redacts API keys
  and tokens out of command output before Claude sees them.
- **check_on_edit** — runs `py_compile` / `node --check` / `tsc --noEmit` / `cargo check` / `go vet` after each edit and
  feeds errors straight back.
- **`proofgate` CLI** — one-command install that merges into your settings.json without clobbering anything,
  `audit` that scores a repo's Claude Code setup out of 100, `receipts`, `doctor`, and a 188-check test suite.

**Get the full pack: https://edmondia8.gumroad.com/l/proofgate** — $19, one developer, unlimited projects, updates included.

## License

MIT. Contributions to the benchmark are welcome: add a line to `tests/bash_corpus.jsonl`, run the bench, open a PR.
