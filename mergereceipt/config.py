"""One JSON file: two agents and the gates.

An agent entry is transport only — `command` is a shell command that
reads its prompt on stdin and prints its answer on stdout. `name` is a
self-declared identity ("vendor/model"); nothing infers what a command
actually runs. The name is the operator's claim, and every record
repeats it as such — on one header line, so `load` refuses a name that
line cannot carry (`recordable`). An entry may also carry `timeout`,
the seconds one call may take before it is abandoned; omitted,
`agent.DEFAULT_TIMEOUT` applies. A `{session}` in a command is replaced
per call with a name the tool mints — transport, nothing the record
keeps. An unknown key is ignored.

An optional third entry, `backup`, is an agent of the same shape that
`check` and `audit` call when the checker cannot answer — a failed or
timed-out call, or, in `check`, a reply with no verdict line. Absent, nothing falls
back.
"""

import json
import math
import re
import os

PATH = os.path.join(".mergereceipt", "config.json")


def recordable(text):
    """Whether a record line carries `text` as itself: no C0 control
    character or DEL, which would end the line early or complete a
    forged one, and no lone surrogate, which no UTF-8 write can encode.
    The set `cli._display` escapes, so `_display(text) == text` exactly
    when this holds; restated here because `cli` imports this module.
    One rule for the names a check record's header carries and the plan
    path its mark line carries."""
    return not any(ord(c) < 0x20 or ord(c) == 0x7f or 0xd800 <= ord(c) < 0xe000
                   for c in text)


# The way through a config that does not parse; `init --force` strips
# it, since that is the command printing the line.
REBUILD = (" — fix it by hand, or `mergereceipt init --force` rebuilds it "
           "from nothing")


def load():
    if not os.path.exists(PATH):
        raise SystemExit("no %s — run `mergereceipt init` first" % PATH)
    # One line, never a traceback, for a file that is not a JSON object.
    # `UnicodeDecodeError` first: it subclasses `ValueError`, as
    # `json.JSONDecodeError` does.
    try:
        with open(PATH, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except UnicodeDecodeError as exc:
        raise SystemExit("%s: not UTF-8 (%s)%s" % (PATH, exc.reason, REBUILD))
    except ValueError as exc:
        raise SystemExit("%s: not valid JSON (%s)%s" % (PATH, exc, REBUILD))
    if not isinstance(cfg, dict):
        raise SystemExit("%s: not a JSON object at the top level%s"
                         % (PATH, REBUILD))
    # `backup` is optional; present, it is held to the same rules, so a
    # malformed one refuses here rather than at the outage it is for
    for role in ("worker", "checker", "backup"):
        if role == "backup" and role not in cfg:
            continue
        entry = cfg.get(role)
        if not isinstance(entry, dict) or "name" not in entry or "command" not in entry:
            raise SystemExit("%s: %r needs a name and a command" % (PATH, role))
        # Before anything runs: `check` writes the name into a record
        # header, where a line break can complete a forged header — one
        # whose digest the config chose and no checker saw — and such a
        # record binds. `%r` keeps the refusal itself one line.
        name = entry["name"]
        if not isinstance(name, str) or not recordable(name):
            raise SystemExit("%s: %r name is %r — a check record carries the "
                             "name on one line, so edit it to plain text with "
                             "no line break or other control character, such "
                             "as vendor/model" % (PATH, role, name))
        # Checked HERE rather than at the call: a bad timeout should refuse
        # before an agent is paid for, not after. `bool` is excluded because
        # `True == 1` in Python and a one-second review budget read from a
        # flag is the kind of thing nobody would find by reading the config.
        # `json.load` admits bare `NaN` and `Infinity`, and `subprocess`
        # dies on both; the chained comparison refuses them, where
        # `math.isfinite` would raise on an int too large for a float.
        if "timeout" in entry:
            t = entry["timeout"]
            if (isinstance(t, bool) or not isinstance(t, (int, float))
                    or not 0 < t < math.inf):
                raise SystemExit("%s: %r timeout is %r; it is a positive, "
                                 "finite number of seconds" % (PATH, role, t))
    cfg.setdefault("gates", [])
    cfg.setdefault("queue", {"kind": "todo"})
    return cfg


def save(cfg):
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    with open(PATH, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")


def same_name(worker, checker):
    """One rule for "these two name the same model", so the config-time
    question and the per-record one asked of a check's own headers
    cannot drift apart. `lower()`, not `casefold()`: these are opaque
    self-declared identifiers, so there is no Unicode equivalence
    question to be right about."""
    return worker.strip().lower() == checker.strip().lower()


def same_model(cfg):
    return same_name(cfg["worker"]["name"], cfg["checker"]["name"])


_VENDOR_RE = re.compile(r"[A-Za-z0-9]+")


def vendor(name):
    """The leading alphanumeric run of a self-declared name, lowered —
    `claude/opus-5-5` and `claude-fable-5-1` both say `claude`;
    `openai/codex-default` and `openai/Codex (GPT-6 session)` both say
    `openai`. A rule on the declared string and nothing more: the tool
    infers nothing about what a command runs, it only reads the
    prefix the operator typed."""
    m = _VENDOR_RE.match(name.strip())
    return m.group(0).lower() if m else ""


def same_vendor(worker, checker):
    """Different names from one vendor — the pair a checker outage
    produces when the replacement is the worker's sibling model. The
    receipt counts such a pair `same-vendor` beside `different-model`.
    Same-name pairs are `same_model`'s and are not counted here."""
    if same_name(worker, checker):
        return False
    v = vendor(worker)
    return bool(v) and v == vendor(checker)
