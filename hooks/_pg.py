"""
Proofgate Lite shared core (paths, config, I/O).

Zero dependencies. Python 3.9+. Everything here is deliberately boring:
read JSON from stdin, find the project folder, load the config, write a
decision to stdout, never crash the user's session.

Design rules every hook follows:
  * A hook that cannot understand its input exits 0 with no output
    (Claude Code then behaves exactly as if the hook were not installed).
  * A hook never prints anything except a single JSON object on stdout.
  * Errors go to a log file under .claude/proofgate/state/, never to the user.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
import time

VERSION = "1.0.0"

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

def project_dir(hook_input: dict | None = None) -> str:
    """The project root: CLAUDE_PROJECT_DIR if set, else the hook's cwd, else os.getcwd()."""
    env = os.environ.get("CLAUDE_PROJECT_DIR")
    if env and os.path.isdir(env):
        return os.path.abspath(env)
    if hook_input and hook_input.get("cwd") and os.path.isdir(hook_input["cwd"]):
        return os.path.abspath(hook_input["cwd"])
    return os.path.abspath(os.getcwd())


def pg_dir(root: str) -> str:
    return os.path.join(root, ".claude", "proofgate")


def state_dir(root: str) -> str:
    return os.path.join(pg_dir(root), "state")


def receipts_dir(root: str) -> str:
    return os.path.join(pg_dir(root), "receipts")


def ensure_dirs(root: str) -> None:
    for d in (state_dir(root), receipts_dir(root)):
        os.makedirs(d, exist_ok=True)


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

DEFAULT_CONFIG = {
    "version": VERSION,
    # verify_before_done
    "verify": {
        # "verify" = a passing test, build, typecheck, or direct run of the code (default)
        # "test"   = only a passing *test* command counts
        # "any"    = like verify, but a passing lint also counts
        # "off"    = never block, only write receipts
        "require": "verify",
        # how many times per turn the gate may block before letting the turn end (never traps a session)
        "max_blocks": 2,
        # file extensions that count as code (edits to these need verification)
        "code_extensions": [
            ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt",
            ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift", ".scala", ".sh",
            ".bash", ".zsh", ".sql", ".vue", ".svelte", ".dart", ".ex", ".exs", ".lua", ".pl",
            ".r", ".m", ".mm", ".toml", ".yaml", ".yml", ".json", ".tf", ".hcl", ".proto",
            ".graphql", ".prisma", ".dockerfile", ".ini", ".cfg", ".html", ".css", ".scss",
        ],
        # paths (substring match) whose edits never require verification
        "ignore_paths": ["/.claude/", "/docs/", "/README", "CHANGELOG", "/LICENSE", "/.github/"],
        # extra regexes (Python syntax) that mark a Bash command as verification
        "extra_verify_patterns": [],
        # extra regexes that mark an assistant message as a completion claim
        "extra_claim_patterns": [],
    },
    # guard_bash
    "bash": {
        # commands matching these regexes are always allowed (checked first)
        "allow_patterns": [],
        # extra regexes to deny / ask, applied after the built-ins
        "extra_deny_patterns": [],
        "extra_ask_patterns": [],
        # branches that must never be force-pushed / deleted
        "protected_branches": ["main", "master", "production", "prod", "release"],
    },
    # guard_secrets
    "secrets": {
        "extra_protected_globs": [],
        # protected files that are fine to read anyway (e.g. ".env.example" is already allowed)
        "allow_globs": [],
        "redact_output": True,
    },
    # check_on_edit
    "check": {
        "enabled": True,
        "timeout_seconds": 45,
        # per-extension override: {".py": ["ruff", "check", "{file}"]}
        "commands": {},
        "max_output_lines": 40,
    },
    "receipts": {"enabled": True, "max_command_chars": 160},
}


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(root: str) -> dict:
    path = os.path.join(pg_dir(root), "config.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            user = json.load(f)
        if isinstance(user, dict):
            return _deep_merge(DEFAULT_CONFIG, user)
    except Exception:
        pass
    return json.loads(json.dumps(DEFAULT_CONFIG))


# --------------------------------------------------------------------------- #
# I/O
# --------------------------------------------------------------------------- #

def read_input() -> dict | None:
    """Parse the hook JSON from stdin. Returns None when it isn't usable."""
    try:
        raw = sys.stdin.read()
        if not raw or not raw.strip():
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def emit(obj: dict | None) -> None:
    """Print exactly one JSON object (or nothing) and flush."""
    if obj:
        sys.stdout.write(json.dumps(obj))
        sys.stdout.flush()


def pre_tool_decision(decision: str, reason: str, extra: dict | None = None) -> dict:
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,  # "allow" | "deny" | "ask"
            "permissionDecisionReason": reason,
        }
    }
    if extra:
        out["hookSpecificOutput"].update(extra)
    return out


def post_tool_context(text: str, extra: dict | None = None) -> dict:
    out = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}
    if extra:
        out["hookSpecificOutput"].update(extra)
    return out


def log(root: str, msg: str) -> None:
    """Append a line to the proofgate log. Never raises."""
    try:
        ensure_dirs(root)
        with open(os.path.join(state_dir(root), "proofgate.log"), "a", encoding="utf-8") as f:
            f.write(f"{_dt.datetime.now().isoformat(timespec='seconds')} {msg}\n")
    except Exception:
        pass
