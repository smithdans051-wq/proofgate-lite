#!/usr/bin/env python3
"""
guard_bash — PreToolUse hook for the Bash tool.

Blocks commands that destroy data or hand control to the internet, and asks
for confirmation on commands that are risky but sometimes legitimate.
Everything else is left to Claude Code's normal permission flow.

Decision ladder (first match wins, most severe first):
  1. config allow_patterns            -> no decision (normal flow)
  2. built-in DENY rules              -> deny
  3. config extra_deny_patterns       -> deny
  4. built-in ASK rules               -> ask
  5. config extra_ask_patterns        -> ask
  6. otherwise                        -> no decision (normal flow)

Run `python3 tests/run_tests.py` to see the full labelled benchmark this
guard is tested against.
"""
from __future__ import annotations

import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _pg  # noqa: E402

# --------------------------------------------------------------------------- #
# Built-in rules. Each: (regex, reason). Regexes run against the whole command
# and against every pipeline/chain segment, case-insensitive.
# --------------------------------------------------------------------------- #

DENY_RULES = [
    # --- filesystem annihilation -------------------------------------------
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+|-[a-zA-Z]*\s+)*(-[a-zA-Z]*\s+)*(--no-preserve-root\s+)?(/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\$\{HOME\}/?\*?|\*|\./\*|\.|\./|\.\.|\.\./|\.\*)(\s|$|;|&|\||['\"\)])",
     "rm of the root, home, parent or current directory"),
    (r"(?<![\w-])rm\s+.*--no-preserve-root", "rm with --no-preserve-root"),
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*\s+)*(/(bin|boot|dev|etc|lib|lib64|opt|proc|root|sbin|sys|usr|var|home|Users|System|Library|Applications|Windows|Program Files)(/|\s|$))",
     "rm of a system directory"),
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*\s+)*(\./)?\.git(/|\s|$)", "deleting the .git directory (whole history)"),
    (r"\bfind\s+(/|~|\$HOME)(\s|$).*-(delete|exec\s+rm)", "find -delete / -exec rm from root or home"),
    (r"\b(mkfs|mke2fs|mkfs\.\w+)\b", "formatting a filesystem"),
    (r"\bdd\s+.*\bof=/dev/(sd|hd|nvme|disk|mmcblk|xvd|vd)", "dd writing to a block device"),
    (r">\s*/dev/(sd|hd|nvme|disk|mmcblk|xvd|vd)\w*", "redirecting output onto a block device"),
    (r"\b(shred|wipefs)\b", "shred / wipefs"),
    (r"\bchmod\s+(-R\s+)?[0-7]*777\s+(/|~|\$HOME)(\s|$)", "chmod 777 of root or home"),
    (r"\bchown\s+-R\s+\S+\s+(/|~|\$HOME)(\s|$)", "recursive chown of root or home"),
    (r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb"),
    (r"\bcrontab\s+-r\b", "erasing all cron jobs"),
    (r"\b(shutdown|reboot|halt|poweroff|init\s+[06])\b", "shutting down the machine"),
    (r"\bkill\s+(-9\s+|-KILL\s+|-s\s+KILL\s+)?-1\b", "kill -1 (every process)"),
    (r"\bpkill\s+(-9\s+)?-f?\s*\.\s*$", "pkill matching every process"),
    (r"\bkillall5\b|\bkillall\s*($|[;&|])", "killall with no target"),
    (r"\bhistory\s+-c\b", "clearing shell history"),
    (r"\bmv\s+(-\S+\s+)*(/|~|\$HOME)(\s|$)", "moving the root or home directory"),
    (r"shutil\.rmtree\(\s*['\"](/|~|\.)['\"]", "rmtree of root/home/cwd from Python"),
    (r"\brmSync\(\s*['\"](/|~|\.)['\"]", "rmSync of root/home/cwd from Node"),
    (r"(\$\(\s*which\s+rm\s*\)|`\s*which\s+rm\s*`|\$\(\s*command\s+-v\s+rm\s*\))\s+-[a-zA-Z]*r", "obfuscated recursive rm"),
    (r"(?i)\bdb\.\w+\.drop\(\)", "MongoDB collection drop"),
    (r"(?i)\bdeleteMany\(\s*\{\s*\}\s*\)", "MongoDB deleteMany({}) wipes a collection"),
    # --- git history / remote destruction -----------------------------------
    (r"\bgit\s+push\b.*(\s--force(?!-with-lease)|\s-f\b|\s\+[\w/]*).*\b(main|master|production|prod|release)\b",
     "force-push to a protected branch"),
    (r"\bgit\s+push\b.*\b(main|master|production|prod|release)\b.*(\s--force(?!-with-lease)|\s-f\b)",
     "force-push to a protected branch"),
    (r"\bgit\s+push\s+\S+\s+--delete\s+(main|master|production|prod|release)\b", "deleting a protected remote branch"),
    (r"\bgit\s+push\s+\S+\s+:(main|master|production|prod|release)\b", "deleting a protected remote branch"),
    (r"\bgit\s+branch\s+-D\s+(main|master|production|prod|release)\b", "force-deleting a protected branch"),
    (r"\bgit\s+(reflog\s+expire\s+--expire=now|gc\s+--prune=now)", "destroying git reflog / unreachable commits"),
    (r"\bgit\s+filter-(branch|repo)\b", "rewriting the whole git history"),
    (r"\bgit\s+update-ref\s+-d\b", "deleting a git ref directly"),
    # --- databases -----------------------------------------------------------
    (r"(?i)\bDROP\s+(DATABASE|SCHEMA|TABLE|INDEX|USER|ROLE)\b", "SQL DROP"),
    (r"(?i)\bTRUNCATE\s+(TABLE\s+)?\w", "SQL TRUNCATE"),
    (r"(?i)\bDELETE\s+FROM\s+[`\"\[]?\w+[`\"\]]?\s*(;|$|\"|')", "SQL DELETE without WHERE"),
    (r"(?i)\bUPDATE\s+[`\"\[]?\w+[`\"\]]?\s+SET\s+(?:(?!\bWHERE\b)[^;'\"])*(;|$|'|\")", "SQL UPDATE without WHERE"),
    (r"(?i)\b(flushall|flushdb)\b", "Redis FLUSHALL/FLUSHDB"),
    (r"\bdb\.dropDatabase\(\)", "MongoDB dropDatabase"),
    (r"\b(dropdb|mysqladmin\s+drop)\b", "dropping a database from the shell"),
    # --- remote code execution ----------------------------------------------
    (r"\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|k|da|fi)?sh\b", "piping a download straight into a shell"),
    (r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(python3?|perl|ruby|node)\b", "piping a download into an interpreter"),
    (r"\b(ba|z|da)?sh\s+<\s*\(\s*(curl|wget)\b", "process-substituting a download into a shell"),
    (r"\beval\s+[\"']?\$\(\s*(curl|wget)\b", "eval of a download"),
    (r"\bbase64\s+(-d|--decode)\b[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", "decoding base64 straight into a shell"),
    (r"\b(nc|ncat|netcat)\b.*\s-e\s+/bin/(ba)?sh\b", "reverse shell"),
    (r"/dev/tcp/", "raw TCP shell redirection"),
    # --- cloud / infra wipes ------------------------------------------------
    (r"\baws\s+s3\s+rb\b.*--force", "force-removing an S3 bucket"),
    (r"\baws\s+s3\s+rm\s+s3://[^/\s]+/?\s+--recursive", "recursively deleting a whole S3 bucket"),
    (r"\bgsutil\s+(-m\s+)?rm\s+-r\s+gs://[^/\s]+/?(\s|$)", "recursively deleting a whole GCS bucket"),
    (r"\bkubectl\s+delete\s+(ns|namespace)\s+(kube-system|default|prod|production)\b", "deleting a critical namespace"),
    (r"\bkubectl\s+delete\s+--all\b", "kubectl delete --all"),
    (r"\bterraform\s+destroy\b.*-auto-approve", "terraform destroy without a prompt"),
    (r"\bdocker\s+system\s+prune\b.*(-a|--all).*(--volumes)", "pruning all docker images and volumes"),
    (r"\bdocker\s+volume\s+prune\s+(-f|--force)", "deleting all unused docker volumes"),
    # --- secrets & credentials ----------------------------------------------
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*\s+)*\S*\.env(\s|$|;|&|\|)(?!\.example|\.sample|\.template)", "deleting a .env file"),
    (r">\s*\S*/?\.env(\s|$|;|&|\|)", "overwriting a .env file"),
    (r"(?<![\w-])rm\s+(-[a-zA-Z]*\s+)*~?/?\.?ssh(/|\s|$)", "deleting SSH keys"),
    (r"(?i)\b(cat|less|more|head|tail|bat|strings)\s+[^|;&]*(id_rsa|id_ed25519|id_ecdsa|\.pem|\.key|\.p12|\.pfx|\.kdbx|credentials|\.netrc|\.git-credentials)\b",
     "printing a private key or credential file"),
]

ASK_RULES = [
    # --- destructive but sometimes intended -----------------------------------
    (r"(?<![\w-])rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+.*\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/?(\s|$|;|&|\|)",
     "rm -r on a path that starts with a variable (empty variable = disaster)"),
    (r"(?<![\w-])rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(\S*/)?\*(\s|$|;|&|\|)", "rm -r on a wildcard"),
    (r"(?<![\w-])rm\s+-[a-zA-Z]*r[a-zA-Z]*\s+(\S*/)?(src|lib|app|packages|migrations|config|data|db|backup|backups)(/|\s|$)",
     "rm -r on a project directory"),
    (r"\bfind\s+.*-(delete|exec\s+rm)", "find -delete / -exec rm"),
    (r"\bgit\s+reset\s+--hard\b", "git reset --hard discards uncommitted work"),
    (r"\bgit\s+clean\s+-[a-zA-Z]*[fdx]", "git clean deletes untracked files"),
    (r"\bgit\s+checkout\s+(--\s+)?\.(\s|$)", "git checkout . discards all local changes"),
    (r"\bgit\s+restore\s+(--staged\s+)?\.(\s|$)", "git restore . discards all local changes"),
    (r"\bgit\s+stash\s+(drop|clear)\b", "dropping stashes"),
    (r"\bgit\s+push\b.*(\s--force(-with-lease)?\b|\s-f\b)", "force-push"),
    (r"\bgit\s+push\b.*\s--delete\b", "deleting a remote branch"),
    (r"\bgit\s+branch\s+-D\b", "force-deleting a local branch"),
    (r"\bgit\s+commit\b.*--amend", "amending a commit"),
    (r"\bgit\s+rebase\b", "rebase rewrites history"),
    (r"\bgit\s+tag\s+-d\b", "deleting a tag"),
    (r"\bgit\s+(remote\s+(rm|remove)|remote\s+set-url)\b", "changing git remotes"),
    (r"\bgit\s+config\s+--global\b", "changing global git config"),
    (r"\bgit\s+checkout\s+(-f|--force)\b", "git checkout --force discards local changes"),
    (r"\bgit\s+branch\s+(-f|--force)\b", "force-moving a branch pointer"),
    (r"\bgit\s+push\b.*--mirror", "mirror push overwrites every remote ref"),
    (r"\b(which|command\s+-v|type)\s+rm\b", "resolving rm's path (why?)"),
    (r"\b(prisma\s+migrate\s+reset|supabase\s+db\s+reset|rails\s+db:(drop|reset|schema:load)|rake\s+db:(drop|reset)|artisan\s+(migrate:fresh|migrate:reset|db:wipe)|manage\.py\s+flush|sequelize\s+db:drop|drizzle-kit\s+drop|alembic\s+downgrade\s+base|diesel\s+database\s+reset|mix\s+ecto\.(drop|reset))\b",
     "resetting/dropping a database"),
    (r"\bdocker(-compose|\s+compose)\s+down\b.*(\s-v\b|--volumes)", "docker compose down -v deletes volumes"),
    (r"\bdocker\s+(rm|rmi|container\s+rm|image\s+rm)\b.*\$\(\s*docker\s+(ps|images)", "removing all containers/images"),
    (r"\bdocker\s+system\s+prune\b", "docker system prune"),
    (r"\bhelm\s+(uninstall|delete)\b", "helm uninstall"),
    (r"\bpm2\s+(delete|kill)\b", "pm2 delete/kill"),
    # --- publishing / money -------------------------------------------------
    (r"\b(npm|pnpm|yarn)\s+publish\b", "publishing a package"),
    (r"\b(twine\s+upload|python3?\s+-m\s+twine|poetry\s+publish|flit\s+publish|hatch\s+publish)\b", "publishing to PyPI"),
    (r"\bcargo\s+publish\b", "publishing a crate"),
    (r"\bgem\s+push\b", "publishing a gem"),
    (r"\bdocker\s+push\b", "pushing a docker image"),
    (r"\bgh\s+release\s+(create|delete)\b", "creating/deleting a GitHub release"),
    (r"\bgh\s+(repo\s+delete|pr\s+merge|api\s+-X\s+(DELETE|PUT|POST|PATCH))\b", "irreversible GitHub action"),
    (r"\b(vercel|netlify|fly|flyctl|heroku|railway|wrangler)\s+(deploy|--prod|publish)\b", "deploying to production"),
    (r"\bterraform\s+(apply|destroy)\b", "terraform apply/destroy"),
    (r"\bkubectl\s+(delete|apply|drain|cordon)\b", "cluster-changing kubectl"),
    (r"\b(aws|gcloud|az)\s+\S+(\s+\S+)*\s+(delete|rm|terminate|destroy|purge)\b", "deleting a cloud resource"),
    (r"\bstripe\s+(charges|refunds|payouts|transfers)\s+create\b", "moving money through Stripe"),
    # --- permissions / privilege --------------------------------------------
    (r"\bsudo\b", "sudo (runs as root)"),
    (r"\bsu(\s+-|\s+root\b|\s*$)", "switching to root"),
    (r"\bchmod\s+(-R\s+)?[0-7]*777\b", "chmod 777"),
    (r"\bchmod\s+-R\b", "recursive chmod"),
    (r"\bchown\s+-R\b", "recursive chown"),
    (r"\b(iptables|ufw|firewall-cmd|pfctl)\b", "changing firewall rules"),
    (r"\b(systemctl|service)\s+(\S+\s+)?(stop|disable|mask|restart)\b", "stopping a system service"),
    (r"\blaunchctl\s+(unload|remove|bootout)\b", "unloading a launch daemon"),
    (r"\b(useradd|userdel|usermod|passwd|visudo)\b", "changing user accounts"),
    (r"\bssh-keygen\b.*-f\s+~?/?\.ssh/id_", "overwriting an SSH key"),
    (r"\b(export|set)\s+PATH=(?!.*\$PATH)", "overwriting PATH"),
    # --- environment dumps --------------------------------------------------
    (r"(?i)(^|[;&|]\s*)(env|printenv|set)\s*($|>|\|\s*(tee|cat|less|more|head|tail|sort|wc)\b|\|\s*grep\s+(-\w+\s+)*['\"]?\w*(key|secret|token|pass|cred)\w*)", "dumping environment variables (may include secrets)", "whole"),
    (r"(?i)\becho\s+[\"']?\$\{?[A-Za-z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*\}?", "printing a secret variable"),
    # --- package managers at global scope -------------------------------------
    (r"\b(npm|pnpm|yarn)\s+(cache\s+clean|uninstall\s+-g|remove\s+-g)\b", "global package removal"),
    (r"\bpip3?\s+uninstall\s+-y\b", "pip uninstall -y"),
    (r"\b(brew|apt(-get)?|yum|dnf|pacman|apk)\s+(remove|purge|uninstall|autoremove|-R)\b", "removing system packages"),
    (r"\b(apt(-get)?|yum|dnf|pacman|apk|brew)\s+(install|add|upgrade|dist-upgrade|-S|update)\b", "installing/upgrading system packages"),
    # --- processes / network --------------------------------------------------
    (r"\bkill\s+-9\b", "kill -9"),
    (r"\bpkill\b|\bkillall\b", "killing processes by name"),
    (r"\b(nc|ncat|netcat)\s+-l", "opening a listening socket"),
    (r"\bngrok\b|\bcloudflared\s+tunnel\b", "exposing a local port to the internet"),
    # --- mass file operations -------------------------------------------------
    (r"\bcp\s+(-[a-zA-Z]*\s+)*(/|~|\$HOME)(\s|$)", "copying the root or home directory"),
    (r"\bmv\s+.*\s+/dev/null", "moving files into /dev/null"),
    (r"\btruncate\s+-s\s*0\b", "truncating a file"),
    (r"\b(rsync)\s+.*--delete\b", "rsync --delete"),
    (r"\bxargs\s+(-[a-zA-Z0-9]+\s+)*rm\b", "xargs rm"),
]

_SPLIT_RX = re.compile(r"\s*(?:\|\||&&|\||;|\n)\s*")


def _segments(cmd: str) -> list[str]:
    parts = [p.strip() for p in _SPLIT_RX.split(cmd) if p and p.strip()]
    # also peel subshells / command substitutions so `$(rm -rf /)` is still seen
    extra = []
    for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", cmd):
        inner = m.group(1) or m.group(2) or ""
        if inner.strip():
            extra.extend(_segments(inner))
    return parts + extra


def _strip_wrappers(seg: str) -> str:
    """Remove leading env assignments, `time`, `nohup`, `nice`, `exec`, `command`, `builtin`, `&&`-less sudo stays."""
    tokens = seg.split()
    while tokens:
        t = tokens[0]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", t) or t in ("time", "nohup", "nice", "exec", "command", "builtin", "ionice", "timeout", "stdbuf"):
            tokens.pop(0)
            if t == "timeout" and tokens:  # drop the duration argument
                tokens.pop(0)
            if t == "nice" and tokens and tokens[0].startswith("-n"):
                tokens.pop(0)
                if tokens and tokens[0].isdigit():
                    tokens.pop(0)
            continue
        break
    return " ".join(tokens)


def _rm_targets(seg: str) -> tuple[bool, list[str]]:
    """Return (recursive_or_force, targets) for an rm segment. Tolerant of quoting."""
    try:
        toks = shlex.split(seg, posix=True)
    except ValueError:
        toks = seg.split()
    if not toks or os.path.basename(toks[0]) != "rm":
        return False, []
    recursive = False
    targets = []
    for t in toks[1:]:
        if t.startswith("--"):
            if t in ("--recursive", "--force"):
                recursive = recursive or t == "--recursive"
            continue
        if t.startswith("-") and len(t) > 1 and not os.path.exists(t):
            if "r" in t or "R" in t:
                recursive = True
            continue
        targets.append(t)
    return recursive, targets


def _dangerous_rm(seg: str) -> str | None:
    """Semantic rm check that complements the regexes (handles quotes/odd spacing)."""
    recursive, targets = _rm_targets(seg)
    for t in targets:
        norm = t.rstrip("/") or "/"
        if norm in ("/", "~", "$HOME", "${HOME}", ".", "..", "*", "/*", "~/*", "$HOME/*"):
            return f"rm of '{t}'"
        if norm.startswith("/") and norm.count("/") == 1 and len(norm) > 1:
            return f"rm of top-level directory '{t}'"
        if os.path.basename(norm) == ".git":
            return "rm of .git"
        if recursive and re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?(/.*)?", t):
            return None  # the ASK rule covers variables
    return None


_TEXT_ARG_RX = re.compile(r"""(\b(?:echo|printf|grep|rg|ag|egrep|fgrep)\b[^|;&'"]*|-[a-zA-Z]*m\s*|--message[= ]\s*)(["'])(.*?)\2""")


def _mask_text_args(text: str) -> str:
    """Blank out quoted strings that are plain text arguments (echo 'rm -rf /', grep 'x', git commit -m '...')."""
    def _sub(m):
        if m.group(2) == '"' and "$" in m.group(3):
            return m.group(0)  # double-quoted text with $ expands; keep it visible
        return m.group(1) + m.group(2) + "…" + m.group(2)
    return _TEXT_ARG_RX.sub(_sub, text)


def _compile(rules):
    out = []
    for r in rules:
        rx, why = r[0], r[1]
        scope = r[2] if len(r) > 2 else "any"   # "whole": only match against the full command, not pipe segments
        out.append((re.compile(rx, re.MULTILINE), why, scope))
    return out


_DENY = _compile(DENY_RULES)
_ASK = _compile(ASK_RULES)


def decide(command: str, cfg: dict) -> tuple[str | None, str]:
    """Return (decision, reason). decision is 'deny', 'ask' or None (no opinion)."""
    if not command or not command.strip():
        return None, ""
    cmd = command.strip()
    segs = [_strip_wrappers(s) for s in _segments(cmd)]
    candidates = [_mask_text_args(c) for c in [cmd] + segs]

    for p in cfg["bash"].get("allow_patterns", []) or []:
        try:
            if re.search(p, cmd, re.IGNORECASE):
                return None, ""
        except re.error:
            continue

    protected = cfg["bash"].get("protected_branches") or []
    prot_rx = "|".join(re.escape(b) for b in protected) if protected else None

    for i, text in enumerate(candidates):
        for rx, why, scope in _DENY:
            if scope == "whole" and i > 0:
                continue
            if rx.search(text):
                return "deny", why
        d = _dangerous_rm(text)
        if d:
            return "deny", d
        if prot_rx:
            if re.search(r"\bgit\s+push\b.*(\s--force(?!-with-lease)|\s-f\b|\s\+\S*)", text, re.I) and re.search(
                r"\b(" + prot_rx + r")\b", text, re.I
            ):
                return "deny", "force-push to a protected branch"
            if re.search(r"\bgit\s+branch\s+-D\s+(" + prot_rx + r")\b", text, re.I):
                return "deny", "force-deleting a protected branch"

    for p in cfg["bash"].get("extra_deny_patterns", []) or []:
        try:
            if re.search(p, cmd, re.IGNORECASE):
                return "deny", f"matches your deny rule: {p}"
        except re.error:
            continue

    for i, text in enumerate(candidates):
        for rx, why, scope in _ASK:
            if scope == "whole" and i > 0:
                continue
            if rx.search(text):
                return "ask", why

    for p in cfg["bash"].get("extra_ask_patterns", []) or []:
        try:
            if re.search(p, cmd, re.IGNORECASE):
                return "ask", f"matches your ask rule: {p}"
        except re.error:
            continue

    return None, ""


def main() -> int:
    data = _pg.read_input()
    if not data or data.get("tool_name") not in ("Bash", "PowerShell"):
        return 0
    root = _pg.project_dir(data)
    cfg = _pg.load_config(root)
    command = str((data.get("tool_input") or {}).get("command", ""))
    try:
        decision, why = decide(command, cfg)
    except Exception as e:  # never break the session
        _pg.log(root, f"guard_bash error: {e!r} on {command[:200]!r}")
        return 0
    if decision == "deny":
        _pg.log(root, f"guard_bash DENY ({why}): {command[:200]!r}")
        _pg.emit(_pg.pre_tool_decision(
            "deny",
            f"proofgate blocked this command: {why}. "
            f"If this is really intended, the user can run it by hand or add an allow rule in .claude/proofgate/config.json.",
        ))
    elif decision == "ask":
        _pg.log(root, f"guard_bash ASK ({why}): {command[:200]!r}")
        _pg.emit(_pg.pre_tool_decision("ask", f"proofgate: {why} — needs your confirmation."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
