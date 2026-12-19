"""mergereceipt: the work of one model, checked by a different one.

Five verbs. `init` onboards — detect agent CLIs, confirm they answer,
pick a worker/checker pair on different models. `check` runs the
checker on a plan file or on the working diff. `land` runs the gates
and stages a one-screen receipt bound to the checked bytes. `status`
says what is off the path. `audit` runs only when the user types it —
`land` and `status` surface the unaudited count so the user can
decide, and declining is a normal choice, not a deviation.

Whether a change needs a check is the worker's call: a plan check
before scoped work, a diff check on substantive work, and for a basic
change `land --unchecked "<short why>"` — a normal landing, its
reason sized to the diff. What is never silent is the record:
every landing says what reviewed it, or why nothing did.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap

from . import __version__, agent, config

MR_DIR = ".mergereceipt"
CHECKS = os.path.join(MR_DIR, "checks")
RECEIPTS = os.path.join(MR_DIR, "receipts")
AUDITS = os.path.join(MR_DIR, "audits")

SAME_MODEL = """\
!! the configured worker and checker are the same model: {name}
!! A model checking its own work tends to share its own blind spots;
!! a different model brings partly different ones — point the checker
!! somewhere else in {path}."""

PROMPT_PLAN = """You are an independent reviewer. Another agent ({worker}) wrote the plan
below and intends to implement it. Find the problems that matter before any
work happens: wrong or unverified assumptions, missing steps, steps that
should not exist, scope beyond the stated intent, a materially cheaper way
to the same result. Cite the plan's own words. Do not restate the plan and
do not pad — if it is sound, say so in a sentence or two.

If the plan carries `## Settled` or `## Declined`, those are the worker's
dispositions of earlier findings: re-raise one only with a consequence its
line does not answer.

End with one line, exactly `verdict: build` or `verdict: revise`. Only a
problem that must be resolved before work starts makes `revise`, and it
must be named above.

PLAN:
{plan}"""

PROMPT_WORK = """You are an independent reviewer. Another agent ({worker}) produced the
diff below{plan_clause}. Judge the work, not the style: correctness bugs,
intent not actually met, changes beyond the stated intent. Cite files and
lines. A defect this diff does not introduce is out of scope: list it under
an `Out of scope` heading for the queue; it never blocks landing. For each
finding, name the property it violates and every instance of it in the
diff, saying so when the list is complete — one instance named per round
costs a full round per instance. Do not pad — if the work is good, say so
briefly.

A finding names what a user of this repository would see go wrong — a
wrong or missing record, a crash or a hang, a wrong verdict, a silent skip
— and names it as the property violated. Anything without such a
consequence — a cleaner shape, a tighter message, a hazard with no
observable difference — is a note: list it under a `Notes` heading. Notes
never set the verdict. If the plan carries `## Settled` or `## Declined`,
those are the worker's dispositions of earlier findings: re-raise one only
with a consequence its line does not answer.

An untracked plan file, and untracked records under `.mergereceipt/checks/`,
`.mergereceipt/receipts/` or `.mergereceipt/audits/`, are this tool's
working files: their being untracked is not in itself a finding or a note.
`.mergereceipt/config.json` is reviewable work.

End with one line, exactly `verdict: land` or `verdict: fix`. Only a
finding — a defect this diff introduces, with its consequence named above
— makes `fix`; notes, polish and out-of-scope items never do.
{plan_block}
DIFF:
{diff}"""

PROMPT_AUDIT = """You are auditing landed work after the fact, from the record alone.
Below are {sent}. Its recent history follows, each commit annotated by the
receipt it carried. Flag what a reader should not trust: a receipt
contradicted by the history, an unchecked landing whose reason reads as
evasion, a failed gate passed over in silence. Be short; if the record is
clean, say so.

That annotation is the receipt-to-commit mapping: a receipt is written
before the commit that carries it, so it never names one, but the landing
commit stages it and does. Read coverage off it; never infer coverage from
which receipts appear above. A receipt records what happened over named
bytes — the digest, any check it binds, the gates. It never describes the
work, and its id is free text its lander chose, so neither the id nor the
commit subject corroborates the other: a mismatch between them is not a
finding. Most unannotated commits are not deviations —
merges, the tool's own record commits, and anything below the onboarding
line, which the config in force never covered — so name one only where
work looks to have landed without a receipt. A receipt staged but not yet
committed appears against no commit. Cite a receipt by its id and its
diff-digest, a check by its stamp, and a commit only beside one of those:
history gets rewritten, records do not, and a note that names only a
hash stops resolving.

RECEIPTS:
{receipts}

GIT LOG:
{log}"""


def _utcstamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _filestamp():
    # microseconds: unique, and lexical order stays chronological
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _sha256(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _failed(proc, args):
    if proc.returncode != 0:
        err = proc.stderr
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        raise SystemExit("git %s failed: %s" % (" ".join(args), err.strip()))


def _git(*args, env=None):
    # read as UTF-8 whatever the locale says. Paths and diffs are
    # the repository's bytes; a log is re-encoded on request, so the
    # request is pinned too
    proc = agent.captured(
        ["git", "-c", "i18n.logOutputEncoding=UTF-8", *args], strict=True,
        env=None if env is None else {**os.environ, **env})
    _failed(proc, args)
    return proc.stdout


def _log(*args):
    """Every `git log` this file parses. Output-only configuration can
    inject text into the stream: `log.showSignature` puts verification
    output ahead of the hash on a signed commit, and `color.ui=always`
    wraps the hash in escapes so it matches nothing. Both silently strip
    a receipt annotation — and since the audit prompt states that an
    unannotated commit carried no receipt, a stripped one is not a
    missing fact but a wrong one. Flags, not `-c` pins: `-c
    color.ui=false` loses to the more specific `color.diff`, while
    `--no-color` settles it for the command whatever was set.
    A test holds this file's log calls to this door — both idioms it
    would plausibly arrive in, not a proof of exhaustion."""
    return _git("log", "--no-show-signature", "--no-color", *args)


def _names(cmd, *args):
    """Every path list this file parses out of git. `-z`, always: git
    quotes a path containing non-ASCII, a quote, a backslash or a
    control character, and it quotes per path — the ASCII entries in
    the same output come back clean, so nothing in the surrounding
    text signals that one line went through a transformation. `land`
    puts no charset constraint on a receipt id, so the quoted form is
    reachable by typing an accented word.
    A helper rather than the flag at each call, so no path read can
    omit it; a test holds this file's path reads to this door.

    Bytes, not `_git`'s text mode, and `os.fsdecode` per name — the
    other half of reading unquoted names, since git's quoted form is
    ASCII whatever the bytes are and the raw form is not. Text mode
    gets it wrong twice: it decodes strictly, so an undecodable byte
    raises `UnicodeDecodeError` out of `check`, `land` and `status`
    alike, and it converts universal newlines, so a name containing
    `\\r` arrives holding `\\n` — a silent rewrite that leaves an
    equal name comparing unequal. `os.fsdecode` is the convention
    `os.listdir` already returns, which is what lets
    `_pending_landed_as` compare git's answer against the filesystem's
    at all. Names leaving here for a prompt or a receipt go through
    `_display` first."""
    proc = subprocess.run(["git", cmd, "-z", *args], capture_output=True)
    _failed(proc, (cmd, *args))
    return [os.fsdecode(n) for n in proc.stdout.split(b"\0") if n]


# One variable holds the value for every key `_driver_binary_pins`
# finds, so the option list carries the count and nothing indexes.
BINARY_AUTO_ENV = "MERGERECEIPT_DIFF_BINARY"


def _driver_binary_pins():
    """`--config-env` options neutralizing every configured
    `diff.<driver>.binary`, which is the one driver knob that both
    reaches the subject and has a value meaning git's default.
    `auto` *is* that default — a key set to it renders exactly as a key
    that was never set — so pinning only the keys someone happens to
    have set gives the same diff as pinning universally, which is why
    the list can be read out of config at all. Recorded because it is
    load-bearing and thin: `auto` is what git's tri-state parser
    accepts and what its default behavior is, but the config
    documentation for `diff.<driver>.binary` describes only the
    boolean. This rests on git's behavior from 2.32 through 2.54,
    not on a documented contract, and the two binary-file tests are
    what would catch it changing.

    `--config-env`, not `-c`, for two reasons that only show up in
    unpleasant repositories. A driver's subsection name may contain
    `=`, and `-c diff.foo=bar.binary=auto` splits at the first one:
    git reads the key as `diff.foo` and the neutralization silently
    does nothing. And `-c`'s channel matters — an inherited
    `GIT_CONFIG_PARAMETERS`, which is how a parent `git -c` passes
    settings to a child, outranks the `GIT_CONFIG_COUNT` interface but
    not a command-line option. `--config-env` splits key from value at
    the *last* `=`, unambiguous because an environment variable name
    cannot contain one, and wins over both.

    Bytes and `os.fsdecode`, the `_names` door: git leaves subsection
    bytes untouched, so a driver name that is not valid UTF-8 would
    raise out of `_git`'s strict decode before any diff ran.
    `GIT_CONFIG` is dropped for this call alone — it is honored by
    `git config` and by nothing else, so an exported one pointing
    anywhere else would report no keys while `git diff` went on
    applying the real ones.

    `--list` and a Python filter rather than `--get-regexp`, and that
    is the same undecodable name again: git's regex will not traverse
    an invalid byte, so `^diff\\..*\\.binary$` matches nothing for a
    driver named in bytes that `--list` prints perfectly well — an
    enumeration that quietly returns less than it should. Selecting
    on the decoded string cannot have that failure, and the middle
    must be non-empty so a bare `diff.binary` is not read as a driver.

    Two edges, both deliberate. This is a second process, so a key
    written between it and the diff is unpinned for that invocation —
    exact against a config that is merely set, best-effort against one
    being edited in the same instant. And when a `textconv` is active
    the converter is arbitrary code: it can read the environment this
    pin travels in, so its output can depend on the pin's presence.
    Nothing here can fix that, because a converter's output already
    depends on its own PATH and locale — the digest cannot be more
    deterministic than the program the user installed to produce it."""
    env = dict(os.environ)
    env.pop("GIT_CONFIG", None)
    proc = subprocess.run(["git", "config", "-z", "--name-only", "--list"],
                          capture_output=True, env=env)
    # every nonzero status is a failure: `--list` exits 0 with nothing
    # to list, so 1 means a malformed section or key, not an empty
    # answer — and a tolerance here would let an unreadable config
    # produce a short pin list
    _failed(proc, ("config", "--list"))
    try:
        keys = {os.fsdecode(k) for k in proc.stdout.split(b"\0") if k}
    except UnicodeDecodeError as exc:
        # where arguments are text (Windows), a name in other bytes
        # cannot be handed back to git, and an unpinned driver could
        # hide a file's change: a refusal, not a shorter pin list
        raise SystemExit(
            "git config names a key in bytes that are not UTF-8 (%r), and "
            "this system cannot pass that name back to git, so the diff "
            "cannot be pinned — rename the key (`git config --list "
            "--show-origin` shows where it is set)" % exc.object)
    return ["--config-env=%s=%s" % (k, BINARY_AUTO_ENV) for k in sorted(keys)
            if k.startswith("diff.") and k.endswith(".binary")
            and k[len("diff."):-len(".binary")]]


# git's well-known empty tree: what HEAD means before the first commit
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def _head():
    proc = agent.captured(["git", "rev-parse", "-q", "--verify", "HEAD"])
    return "HEAD" if proc.returncode == 0 else EMPTY_TREE


# The subject's definition, stated once. A digest is a claim about the
# work, so it has to be a function of the tracked bytes and nothing
# else — every entry below answers a git setting that would otherwise
# sit inside it, and toggling that setting between `check` and `land`
# would read STALE off bytes that never changed. Flags where git has
# one and `-c` only where it does not: as `_log` notes, a general
# `-c` loses to a more specific setting, and none of these has a
# more specific sibling.
#
# The receipt's `tool:` line is the subject's version: any change to
# this definition — these flags, `_render`'s stanza, the decoding —
# ships under a new version, so an audit that recomputes a digest can
# know which definition a receipt was written under without a second
# version field to keep in step with the first.
#
# Every flag but one is git's own default, so a user who has set
# nothing sees no change from any of them. `--full-index` is the
# exception: `core.abbrev` defaults to `auto`, which scales the index
# line's hash with the repository's object count — 7 hex in a small
# repo, 8 past ~50k objects, 9 past ~100k. A `git gc` between `check`
# and `land` can therefore lengthen it with nobody having touched a
# setting, which is the one failure in this set that no user causes
# and none can see coming.
#
# It has a second job, and the diff-driver handling below rests on
# it: an ordinary blob patch carries both full OIDs on
# its `index` line, pre-image and post-image, whatever the body says.
# That holds even when the body is only `Binary files … differ`, so no
# rendering knob — `binary`, or the `textconv` hold-out — can let a
# changed blob read as unchanged. Both halves are load-bearing: a
# deletion's post-image is zeros, and the pre-image is what says what
# left. Scoped to blobs on purpose; a gitlink has no such OID, and
# `--submodule=short` renders any dirty submodule as one marker.
SUBJECT_DIFF = (
    "-c", "core.quotePath=true",           # no flag; pinned at the default
    "-c", "diff.suppressBlankEmpty=false",  # likewise
    "-c", "core.bigFileThreshold=512m",    # likewise; below it, text goes
                                           # out as "Binary files differ"
    "diff",
    "--no-color",                          # color.ui, color.diff
    "--no-ext-diff",                       # diff.external
    "--ignore-submodules=untracked",       # an invariant, not a knob: see below
    "--submodule=short",                   # diff.submodule
    "--no-relative",                       # diff.relative, below the root
    "--src-prefix=a/", "--dst-prefix=b/",  # diff.noprefix, mnemonicPrefix,
                                           # srcPrefix, dstPrefix
    "-U3",                                 # diff.context
    "--inter-hunk-context=0",              # diff.interHunkContext
    "--diff-algorithm=myers",              # diff.algorithm
    "--indent-heuristic",                  # diff.indentHeuristic
    "--full-index",                        # core.abbrev, and its auto-scaling
    "-M", "-l1000",                        # diff.renames, diff.renameLimit
    # diff.orderFile. The literal name, not `os.devnull`: git reads
    # `/dev/null` as the null device on every OS, where Windows' own
    # relative `nul` is looked for under the directory git runs in
    "-O", "/dev/null",
)


def _work_subject():
    """The bytes a work check binds to: the tracked diff against HEAD,
    nothing else. The tool's own records (checks, receipts, audits) are
    not the work and are excluded — but the config IS work: a changed
    checker command or a deleted gate is exactly what a reviewer should
    see. Untracked files are outside the subject on purpose: a scratch
    file appearing, vanishing, or changing must never invalidate a
    check, because that staleness would be invisible to `git diff` and
    send an agent in circles. Their names ride the checker's prompt as
    context (_untracked); `git add -N` is the doorway into the subject.
    Submodule policy is in SUBJECT_DIFF for a different reason than the
    rest of it: untracked files inside a submodule must not dirty the
    diff, while a moved tracked gitlink stays visible — an invariant
    the subject wants, which is only incidentally also a pin.

    What SUBJECT_DIFF deliberately does not close is content: a
    `textconv` driver, `core.autocrlf`, a `.gitattributes` `text=`
    attribute, `core.fileMode`. These change what git considers the
    file to *contain* rather than how it prints the comparison, and
    `textconv` is what makes a binary-carrying repo reviewable at all.
    Closing them would not make the digest more honest about the work;
    it would make it about different work. `core.fileMode` is the
    clearest case that pinning is the wrong move: `git init` sets it
    from whether the filesystem honors the exec bit, so a pinned
    `true` would put a phantom mode change on every file in a repo
    checked out where it does not.

    The remaining class is the user-defined diff driver. A
    `.gitattributes` line names a driver, and every `diff.<driver>.*`
    setting under that name is then config only that machine has. The
    whole member list:

      command        closed by `--no-ext-diff`
      algorithm      closed — an explicit `--diff-algorithm` makes git
                     ignore a driver's own
      binary         closed by `_driver_binary_pins`, above — exact
                     whenever git itself renders the diff, with two
                     edges named there: a key written between that
                     enumeration and this diff, and a `textconv`
                     reading the environment the pin travels in
      trustExitCode  out of reach: it qualifies an external command,
                     which is off
      wordRegex      out of reach: it needs `--word-diff`
      cachetextconv  a cache for `textconv`; nothing without it, and it
                     inherits that disposition
      textconv       the deliberate hold-out above
      xfuncname      open, see below
      funcname       the same knob in basic-regex spelling; same

    `binary` is closed because of what it costs a *review* rather
    than what it costs the digest: with it set, the checker's entire
    view of a file is "Binary files a/x and b/x differ" — it reviews
    nothing, on a file nobody marked binary in the repository.

    The heading knobs are left open, and the reason is that no pin
    exists rather than that one costs too much. Every other entry in
    `SUBJECT_DIFF` works by assigning the value that *means* git's
    default, which is why it costs nothing to anyone who set nothing.
    A heading knob has no such value: git's default here is
    per-driver — the generic pattern for a user-defined driver, a
    version-specific built-in regex for a built-in name — and no
    single value is both. Pinning every named driver to the generic
    pattern degrades every repo that uses a built-in one — a C label,
    for one, which the built-in `cpp` pattern skips and the generic
    default takes:

        git's built-in `cpp`           @@ -27,6 +27,6 @@ int frob(int x)
        pinned to the generic default  @@ -27,6 +27,6 @@ cleanup:

    Telling built-in names from user-defined ones needs a hardcoded
    list of git's built-ins, which grows with each release — so a
    newly added one would be clobbered silently. What is accepted
    instead is bounded: a heading knob moves heading text only, so
    toggling one between `check` and `land` reads STALE off unchanged
    bytes, and the remedy is a re-check. It moves no content into or
    out of the review, which is exactly what separates it from
    `binary`. Any further member is classified against those two
    tests: does a value mean git's default, and does it move content
    or only presentation.

    Rename detection is pinned on the first test: pinning to git's
    *default* costs nothing, and only `--full-index` has no default to
    pin to. `-M -l1000` is byte-identical for anyone who has not set
    `diff.renames` or `diff.renameLimit`, and closes both for anyone
    who has."""
    return _subject_details()[0]


def _subject_details():
    """`(subject, summarized)`: the rendered subject `_work_subject`
    returns, and the sections `_render` compressed — `land` is the
    caller that wants both, for the receipt's `summarized:` line.

    Bytes, not `_git`'s text mode, and for the digest's sake rather
    than `_render`'s: universal newlines would fold a bare `\\r` inside
    a content line into a line break, which both changes the bytes the
    digest is over and opens a false column-0 line that `_render`
    would read as a section boundary. Strict UTF-8: a non-UTF-8
    section is refused by `_render`, naming its file."""
    exclude = [":(exclude)%s" % d for d in (CHECKS, RECEIPTS, AUDITS)]
    pins = _driver_binary_pins()
    args = [*pins, *SUBJECT_DIFF, _head(), "--", ".", *exclude]
    # the overlay only when there is a pin to carry: a `textconv` is
    # arbitrary code that can read its environment, and a repository
    # with no driver `binary` key at all should hand it exactly the
    # environment it would have seen without this function
    env = {**os.environ, BINARY_AUTO_ENV: "auto"} if pins else None
    proc = subprocess.run(["git", *args], capture_output=True, env=env)
    _failed(proc, args)
    return _render(proc.stdout)


# A section whose hunks exceed this is rendered as a stanza. Fixed on
# purpose: the undesirable path gets friction, not a knob, and a file
# someone wants reviewed in full is split, not exempted. 128 KiB is
# ~3,000 diff lines — past what any reviewer reads line by line.
SUMMARY_THRESHOLD = 128 * 1024
PREVIEW_LINES = 5
PREVIEW_BYTES = 200


def _clip(line):
    """A preview line: at most PREVIEW_BYTES of it, backed off to a
    character boundary so no multibyte character is split, then a
    marker carrying its full length. Bytes in, bytes out."""
    if len(line) <= PREVIEW_BYTES:
        return line
    cut = line[:PREVIEW_BYTES]
    while cut:
        try:
            cut.decode("utf-8")
            break
        except UnicodeDecodeError:
            cut = cut[:-1]
    return cut + b" ...(%d bytes)" % len(line)


class NotUTF8(SystemExit):
    """A diff that is not UTF-8 text, refused by naming its file. A
    `SystemExit`, as `_failed`'s refusal from inside a helper is: `check`
    and `land` exit with it and need no handler of their own; `status`
    catches it by name, prints it and goes on."""


def _not_utf8(raw, at):
    """The refusal for a diff whose byte `at` is not UTF-8, naming the
    file whose section holds it — the bytes between the column-0
    `diff --git ` lines either side, the boundary `_render` splits on.
    Every header line is ASCII under the pinned `core.quotePath=true`,
    so the byte is in a hunk and the section has its `---`/`+++`
    lines. The name is the `+++` one, or the `---` one for a deletion,
    as git quoted it — no path is decoded out of a diff here either —
    less the `a/`/`b/` prefix, inside the quote when there is one, and
    the tab git appends to a name holding a space.

    The `.gitattributes` line anchors the name with `/`, or a bare
    `latin.txt` would also turn a UTF-8 `deep/latin.txt` into "Binary
    files differ" for the checker; it is quoted when it holds a space,
    which would end the pattern. git's own quoting is already a valid
    C-style pattern."""
    begin = raw.rfind(b"\ndiff --git ", 0, at) + 1
    end = raw.find(b"\ndiff --git ", at)
    header = raw[begin:end if end >= 0 else len(raw)].split(b"\n@@", 1)[0]
    names = [l[4:].rstrip(b"\t") for l in header.split(b"\n")
             if l[:4] in (b"--- ", b"+++ ") and l[4:] != b"/dev/null"]
    name = names[-1].decode("ascii")
    if name.startswith('"'):
        name = '"' + name[3:]
        pattern = '"/' + name[1:]
    else:
        name = name[2:]
        pattern = '"/%s"' % name if " " in name else "/" + name
    return NotUTF8(
        "!! %s is not UTF-8 text, so its change can't be shown to the "
        "checker.\n"
        "!! Mark it binary in .gitattributes (`%s -diff`), or add a "
        "textconv\n"
        "!! driver to review it as text, then run the command again."
        % (name, pattern))


def _render(raw):
    """The tiered subject. The diff's per-file sections — each begins
    at a column-0 `diff --git ` line; every hunk line carries a ` `,
    `+`, `-` or `\\` prefix, so nothing inside one can open a section
    — pass through byte for byte unless the hunks (everything from
    the first `@@` line) exceed SUMMARY_THRESHOLD. Past it the section
    is its header lines verbatim, which under `--full-index` carry
    both whole blob ids, a SUMMARIZED line with the hunk size and
    line counts, and a clipped head and tail. Every field is computed
    from the bytes already in hand — no second git call whose timing
    could disagree with the first — so a content change still moves
    the digest through the post-image id: nothing is excluded from
    the record, something is compressed in the rendering. Split on LF
    alone (`bytes.splitlines` would split on `\\r` too); strict UTF-8
    over the raw bytes before any are dropped, which is what `_sha256`
    hashes — a diff that is not is refused with `NotUTF8`, naming its
    file.

    Returns `(subject, summarized)`, the latter `[(operand, bytes)]`
    in diff order — the `diff --git` line's operand text, which under
    the pinned `core.quotePath=true` is one line of ASCII by git's own
    quoting, so a receipt can carry it without `_display` and a rename
    shows both its endpoints. No path is ever decoded out of a diff."""
    # strict UTF-8 on the whole diff first, while every byte is still
    # here: validating the rendering instead would let an invalid byte
    # in an omitted middle, or past a clip, through unseen
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as bad:
        raise _not_utf8(raw, bad.start)
    parts = raw.split(b"\n")
    lines = [p + b"\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    sections, current = [], []
    for line in lines:
        if line.startswith(b"diff --git ") and current:
            sections.append(current)
            current = []
        current.append(line)
    if current:
        sections.append(current)
    out, summarized = [], []
    for sec in sections:
        first = next((i for i, l in enumerate(sec) if l.startswith(b"@@")),
                     None)
        hunks = sec[first:] if first is not None else []
        size = sum(len(l) for l in hunks)
        if size <= SUMMARY_THRESHOLD or not sec[0].startswith(b"diff --git "):
            out.extend(sec)
            continue
        added = sum(1 for l in hunks if l.startswith(b"+"))
        deleted = sum(1 for l in hunks if l.startswith(b"-"))
        out.extend(sec[:first])
        out.append(b"SUMMARIZED: %d bytes of hunks, +%d/-%d lines; the index "
                   b"line's blob ids bind the content, the hunks are omitted\n"
                   % (size, added, deleted))
        out.append(b"head:\n")
        out.extend(_clip(l.rstrip(b"\n")) + b"\n" for l in hunks[:PREVIEW_LINES])
        if len(hunks) > 2 * PREVIEW_LINES:
            out.append(b"tail:\n")
            out.extend(_clip(l.rstrip(b"\n")) + b"\n"
                       for l in hunks[-PREVIEW_LINES:])
        operand = sec[0][len(b"diff --git "):].rstrip(b"\n").decode("utf-8")
        summarized.append((operand, size))
    return b"".join(out).decode("utf-8"), summarized


_CTRL = {c: "\\x%02x" % c for c in [*range(0x20), 0x7f]}


def _display(name):
    """A path as a receipt field and a prompt line can carry it: one
    line, encodable, and still itself. The two escapes are the two
    things `-z` leaves raw that git's quoting would handle — an
    undecodable byte, which
    `_names` carries as a surrogate and no UTF-8 write can encode, and
    a control character, which would end the line early. Deliberately
    not git's quoting, which also escapes non-ASCII: an accented name
    reading as itself is the whole point of `-z`. Display only — a
    name is never read back out of a receipt, so the escape does not
    have to be reversible."""
    try:
        raw = name.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        # a lone *high* surrogate — `json.load` admits `"\ud800"` and
        # returns it — is outside what `surrogateescape` maps, and a
        # display function that raises ends `land` in a traceback
        # after the gates ran. Lossy and one-line is the contract
        raw = name.encode("utf-8", "backslashreplace")
    return raw.decode("utf-8", "backslashreplace").translate(_CTRL)


def _untracked():
    """Untracked paths, records excluded. Prompt context and a receipt
    fact — deliberately never part of the digest.

    Through `_names`, like every path read; these names are only ever
    displayed. `-z` hands back what git's quoting would contain, and
    both consumers are line-oriented — a name carrying a newline would
    break the receipt's `untracked:` field into forged fields and write
    its own lines into the checker's prompt. This is the one caller
    whose names are output, so it is the one that calls `_display`."""
    exclude = [":(exclude)%s" % d for d in (CHECKS, RECEIPTS, AUDITS)]
    return [_display(n) for n in
            _names("ls-files", "--others", "--exclude-standard",
                   "--", ".", *exclude)]


def _warn_same_model(cfg):
    """`status` and the end of `init` only. Not `check`, not `land`:
    the tool records what happened, it does not lobby, and a four-line
    block on every invocation of the commands the loop runs most is
    lobbying. Every receipt still reports what the reviews were."""
    if config.same_model(cfg):
        print(SAME_MODEL.format(name=cfg["worker"]["name"], path=config.PATH),
              file=sys.stderr)


AUDIT_OFFER = ("unaudited receipts: %d — `mergereceipt audit` is available "
               "when you want a second read. Optional; your call.")


def _audit_offer():
    """The offer, or — when a note or a receipt cannot be read — the
    sentence that the count is unavailable. Printed, not raised: the
    landing or the status report is done by the time this is said."""
    try:
        n = len(_unaudited())
    except UnreadableRecord as bad:
        return ("unaudited count unavailable — cannot read %s: %s"
                % (_display(bad.path), _cause(bad)))
    return AUDIT_OFFER % n if n else ""


def _receipts():
    if not os.path.isdir(RECEIPTS):
        return []
    return [os.path.join(RECEIPTS, fn) for fn in sorted(os.listdir(RECEIPTS))]


def _audited():
    """The receipt paths every readable audit note lists, spelled with
    `/` whatever platform wrote the note — a note is read on both
    sides of a checkout, and one written on Windows by a version that
    did not normalize carries backslashes."""
    audited = set()
    if os.path.isdir(AUDITS):
        for fn in sorted(os.listdir(AUDITS)):
            lines = _note_lines(os.path.join(AUDITS, fn))
            if lines is not None:
                audited |= {p.replace("\\", "/") for p in _read_block(lines)}
    return audited


def _unaudited():
    """Receipts no audit note lists in its `read:` block. The note
    records what it read, so coverage is read off the record rather
    than off a clock: a note's second-precision stamp compared
    against each receipt's `date:` would count a landing in the same
    second as the audit — ordinary at the speed the loop runs — as
    audited by tie, invisible to every audit after. A note that is
    not a note provides no coverage, so what it read is offered again
    and converges at the next audit; an entry that is not a receipt is
    not offered (`status` names it). A note or a receipt that cannot
    be read raises `UnreadableRecord`; each command words it."""
    audited = _audited()
    out = []
    for path in _receipts():
        if _receipt_lines(path) is None:
            continue
        # the note spells paths with `/` whatever wrote it, so a note
        # written on one platform covers on another
        if path.replace(os.sep, "/") not in audited:
            out.append(path)
    return out


def _annotated_log(n=30):
    """The recent log, each commit tagged with the receipt it carried.
    `land` stages the receipt into the landing commit itself, so the
    commit names its receipt — the one direction that works, since a
    receipt is written before the commit it belongs to exists and can
    never name it. Without this the auditor sees N receipts beside 30
    commits and infers the difference is unreceipted. `-z` is
    load-bearing, not tidiness: git quotes a path containing
    non-ASCII, a quote, a backslash or a control character, the quoted
    name then matches no receipt, and the prompt has the auditor
    *assert* that an unannotated commit carried none — a wrong guess
    turned into a stated wrong finding. `land` puts no charset
    constraint on the id, and NUL-separated output is the only form
    that quotes nothing at all.

    The onboarding commit is tagged for the same reason: an untagged
    boundary makes every commit from before this repository adopted the
    tool look like an unreceipted landing. The tag states only that
    the config in force began here, never that nothing below carries
    a receipt: a repo torn down and re-onboarded has an earlier era's
    receipts below the line, and a marker claiming otherwise would
    contradict the annotations printed beside them."""
    if _head() == EMPTY_TREE:
        return "(no commits yet)"
    carried, onboarded = _receipt_commits(), _onboarding_commits()
    rows = []
    for row in _log("--oneline", "-%d" % n).splitlines():
        h = row.split(" ", 1)[0]
        if h in carried:
            row += "  [receipt: %s]" % ", ".join(carried[h])
        # additive: onboarding and a first landing routinely share a
        # commit, and the boundary must not lose to the receipt tag
        if onboarded and h == onboarded[0]:
            row += "  [mergereceipt onboarded here — the config in force " \
                   "was added by this commit]"
        rows.append(row)
    return "\n".join(rows)


def _receipt_commits():
    """{short hash: [receipt ids]} for every commit that added a
    receipt — the one direction that works, since a receipt is written
    before the commit it belongs to exists and can never name it."""
    carried, commit = {}, None
    prefix = RECEIPTS.replace(os.sep, "/") + "/"
    # --no-renames: receipts share a template closely enough to score as
    # renames or copies of each other, and --diff-filter=A then drops the
    # commit — the new receipt attributed to nothing, its landing commit
    # reading as bare. Two ways in: a commit that removes one receipt
    # while adding another (git's default detection), and, under
    # diff.renames=copies, a commit that merely touches an existing
    # receipt while adding one, which scores the new file C and needs no
    # unusual staging at all. Both sides live under this pathspec, which
    # is why detection fires here and not on the config path below
    for field in _log("-z", "--format=%h", "--name-only", "--no-renames",
                      "--diff-filter=A", "--", RECEIPTS).split("\0"):
        # -z keeps the newline that separated the hash from its names
        field = field.lstrip("\n")
        if field.startswith(prefix):
            carried.setdefault(commit, []).append(field[len(prefix):])
        elif field:
            commit = field
    return carried


def _onboarding_commits():
    """Short hashes of the commits that added the config, newest first.
    Newest, not oldest: a repo can be onboarded, torn down and
    onboarded again, and the boundary that matters is where the
    config in force began — below a teardown there is no config and
    no receipts either way. No --no-renames here: a delete
    and re-add of the config in one commit is M rather than R, and a
    `git mv` into the config path reads as A either way because the
    pathspec excludes the rename source. That mv does displace the
    marker onto a commit that only moved the file — rare, and left
    alone deliberately."""
    return _log("--format=%h", "--diff-filter=A", "--", config.PATH).split()


UNRECEIPTED_WALK = 30
# UTF-8 bytes of a failed gate's escaped output the receipt keeps, per
# gate and per landing: the receipt as a whole must stay inside its
# reader's budget, and per-gate caps alone do not add up to that
GATE_TAIL_CAP = 2048
GATE_TAILS_CAP = 16 * GATE_TAIL_CAP


def _unreceipted(limit=None):
    """(rows, partial): the `<hash> <subject>` rows of commits above the
    newest receipt-carrying commit (or the onboarding commit, whichever
    is met first) that touch a path outside `.mergereceipt/`, newest
    first; and whether the walk ran out of its window before meeting
    either, in which case the rows are a floor, not a count. A refused
    `land` does not stop a `git commit` chained after it, so `status`
    names a commit that went in without a receipt. A record-only
    commit carries nothing to receipt; a clean merge shows no names of
    its own. Display only: a git failure answers nothing.

    While HEAD holds no config — right after `init`, which only
    intent-to-adds it — no commit adds the config, so the walk has no
    floor and would name every commit from before the tool. There is
    nothing above the onboarding commit until it exists, and every
    commit in history falls below it once the config is committed,
    so nothing is named."""
    limit = UNRECEIPTED_WALK if limit is None else limit
    try:
        if _head() == EMPTY_TREE or not _names(
                "ls-tree", "--name-only", "HEAD", "--",
                config.PATH.replace(os.sep, "/")):
            return [], False
        rows = _log("--format=%h %s", "-%d" % limit).splitlines()
        out = []
        receipts = RECEIPTS.replace(os.sep, "/") + "/"
        prefix = ".mergereceipt/"
        for row in rows:
            h = row.split(" ", 1)[0]
            # one `show` per commit answers both questions, so the walk
            # is its window and nothing else: no scan of the history
            # below it for the receipt-carrying and onboarding commits
            # (`_receipt_commits` and `_onboarding_commits` are those
            # scans; the same `A` under `--no-renames` is read here).
            # `-z --name-status` interleaves status and path. The two
            # flags are `_log`'s hazard class on `show`: a signed
            # commit under log.showSignature puts verification text
            # ahead of the first status letter, and diff.ignoreSubmodules
            # =all drops a gitlink change, so a commit that moved only a
            # submodule would vanish from the count — `untracked` is
            # the invariant SUBJECT_DIFF already pins
            fields = _names("show", "--format=", "--name-status",
                            "--no-renames", "--no-show-signature",
                            "--ignore-submodules=untracked", h)
            names = [n.replace(os.sep, "/") for n in fields[1::2]]
            added = [n for st, n in zip(fields[0::2], names)
                     if st.startswith("A")]
            if any(n.startswith(receipts) for n in added) or \
               config.PATH.replace(os.sep, "/") in added:
                return out, False
            if any(not n.startswith(prefix) for n in names):
                out.append(row)
        return out, len(rows) >= limit
    except (Exception, SystemExit):
        return [], False


def _tail_rows(lines, room, indent="      "):
    """(rows, bytes): receipt rows for lines of free text — a failed
    gate's output tail, the lines of the plan's `## Declined` items —
    and what they cost in the file. `room` is the budget in UTF-8
    bytes of the serialized rows — indent, text, newline and the
    `… (truncated)` marker all count, since the receipt reader's
    budget is on the file, not on the gate's text. Bytes, not
    characters: `_display` lets non-ASCII through, and a character can
    be four bytes. A tail that does not fit whole always ends in the
    marker — the marker's room is reserved before any row is kept, so
    an early long row cannot spend it and leave the final error
    silently absent. When the budget cannot hold even the marker, the
    tail is simply absent — a marker per gate past the landing cap
    would itself be an unbounded addition."""
    marker = indent + "… (truncated)"
    marker_cost = len(marker.encode("utf-8")) + 1
    rows = [indent + _display(line) for line in lines]
    costs = [len(row.encode("utf-8")) + 1 for row in rows]
    if sum(costs) <= room:
        return rows, sum(costs)
    if room < marker_cost:
        return [], 0
    budget, kept, used = room - marker_cost, [], 0
    for row, cost in zip(rows, costs):
        if used + cost > budget:
            text_room = budget - used - len(indent) - 1
            if text_room > 0:
                cut = (row[len(indent):].encode("utf-8")[:text_room]
                       .decode("utf-8", "ignore"))
                kept.append(indent + cut)
                used += len(indent) + len(cut.encode("utf-8")) + 1
            break
        kept.append(row)
        used += cost
    kept.append(marker)
    return kept, used + marker_cost


def _check_floor(skipped=None):
    """The consumption boundary: the newest check filename any receipt
    records as `checks-through`. A landing consumes every check that
    existed when it was made — otherwise one old check would cover
    unrelated later work forever, landing never-reviewed diffs as
    merely STALE. The receipt carries the boundary itself; check
    filenames are the tool's own fixed-width microsecond stamps, so
    the comparison is same-format and strict — no receipt-date
    parsing, no wall-clock ordering across record types.

    An entry that is not a receipt is skipped and, when a sink is
    passed, named in it: the floor may now be lower than the record
    meant, so `land` says so in its `seen and excluded` block. A
    receipt that cannot be read raises `UnreadableRecord` — the floor
    decides what binds, and nothing here falls back to a lower one."""
    floor = ""
    for path in _receipts():
        lines = _receipt_lines(path)
        if lines is None:
            if skipped is not None:
                skipped.append((path, "not a receipt"))
            continue
        for line in lines:
            if line.startswith("checks-through: "):
                floor = max(floor, line[16:].strip())
                break
    return floor


# The reader's budget for a check record's header. The writer is not
# held to it: `config.load` refuses a name by its characters, not its
# length. Names that run a header past the budget — a megabyte
# of them — write a record that reads as not a record, so it binds
# nothing and counts malformed: it fails safe and cannot forge.
HEADER_BUDGET = 1 << 20


class UnreadableRecord(Exception):
    """A regular file in a record directory that cannot be opened or
    read — `_read_entry`'s third answer. Raised rather than answered,
    because what it holds may decide what binds, and nothing may fall
    back to an older record in its place. Every command that
    meets one words it through `_cannot_read`."""

    def __init__(self, path, cause):
        super().__init__(path, cause)
        self.path, self.cause = path, cause


def _cause(bad):
    """The failure without the path `os.open` repeats into `str()`."""
    return getattr(bad.cause, "strerror", None) or str(bad.cause)


def _cannot_read(bad, verb, id_=None, worker=""):
    """The one wording for a record that is there and cannot be read:
    what, why nothing goes on without it, the fix, and the way through
    when it can't be fixed. A check gives way to a newer check, which
    binds before binding reaches the bad one, or to `--unchecked`,
    which cites no check; a receipt or an audit note comes back from
    git, since `land` and `audit` stage what they write. `land` and
    `audit` refuse with it; `status` prints it and goes on, with `<id>`
    for the id it does not have.

    The commands are for pasting, so each runs as printed. The path
    can be a receipt written by a version without the id rule, so any
    name: it is quoted as a shell word, which a space or a quote
    needs, and is a literal pathspec spelled with `/`, which `a*`
    needs, or git restores every receipt the glob matches over its
    unstaged edits. The id is one `land` accepted, a plain word under
    the rule, so its quoting and the `--` before it change nothing.
    `worker` is `land`'s typed `--worker-name`, as `_worker_flag`
    spells it: the unchecked landing is where that name is used."""
    path = _display(bad.path)
    where = os.path.dirname(bad.path)
    if where == CHECKS:
        stake = ("It may be the newest check, so nothing falls back to an "
                 "older one.")
        ways = [("mergereceipt check", "a new check takes over"),
                ('mergereceipt land --unchecked "<why>"%s -- %s'
                 % (worker, shlex.quote(id_) if id_ else "<id>"),
                 "land with no check cited")]
    else:
        if verb != "audit":
            stake = ("It may hold the last landing's boundary, so nothing "
                     "falls back to an older one.")
        elif where == AUDITS:
            stake = ("It may list receipts already audited, so nothing is "
                     "audited.")
        else:
            stake = ("An audit that left it out would misstate what it "
                     "read, so nothing is audited.")
        ways = [("git --literal-pathspecs restore %s"
                 % shlex.quote(path.replace(os.sep, "/")),
                 "puts back git's copy")]
    width = max(len(cmd) for cmd, _ in ways)
    rows = ["cannot read %s: %s" % (path, _cause(bad)), stake,
            "Fix it and run `%s` again (permissions, or retry a flaky "
            "drive)." % verb,
            "If it can't be fixed:"]
    rows += ["  %s   %s" % (cmd.ljust(width), what) for cmd, what in ways]
    return "\n".join("!! " + row for row in rows)


class Consumed(object):
    """What the consumed checks say about themselves: `counts` for the
    `models:` line — (same, differ, malformed) — and, per role, the
    names the records carry with how many reviews each did, in
    first-seen order. A record that is not a review names nobody."""

    def __init__(self):
        self.same = self.differ = self.malformed = self.vendor = 0
        self.workers, self.checkers = {}, {}
        # the consumed checks whose subject is the landing diff,
        # oldest first — more than one is a re-check of the same bytes
        self.same_subject = []
        # the regular files read, record or not — what the landing
        # commit carries — and, as (name, reason), the entries counted
        # malformed that it cannot carry: not a regular file, or one
        # `git add` could not read either
        self.files, self.unstaged = [], []

    @property
    def counts(self):
        return self.same, self.differ, self.malformed, self.vendor


def _check_records(names, digest=None):
    """Read the consumed checks for the receipt — the `models:` counts
    and the names behind `worker:`/`checker:`, and, given the landing
    digest, which of them reviewed exactly this diff. Counts reviews,
    so both modes count — a plan check is a review the landing consumed.

    A separate read from `_latest_check`, and that separation is the
    design rather than an oversight. Binding is lazy and stops at the
    first usable record; counting has to open all of them. Serving
    both from one pass would change *when* records are opened, which
    changes what a crash or a skip means for landing authorization —
    so this reads only for the count, and being wrong here can only
    produce a wrong count.

    What that buys is bounded, and the bound is worth stating: this
    pass does not rescue a landing from an entry `_latest_check`
    reaches first — it describes what was consumed, it does not decide
    what binds. Binding cannot hang on a stamped FIFO, since its open
    validates; the rules below are so that reading *everything*
    introduces no way to hang or fail on this side either.

    Only a name `_filestamp` could have written is read at all: an
    unrelated file is not a review, and counting it malformed would
    have the field claim a review that never happened. Every stamp-named
    entry is then one of `_read_entry`'s three answers, and all
    that are not a record count malformed: a review that cannot be
    classified. A regular file read goes in the landing commit, record
    or not. An entry that is not a regular file — a link, a pipe, a
    folder, one vanished since the listing — and a file that cannot be
    read stay out of it, and `land` names them: `git add` on the second
    would fail and hand one `chmod 000` the veto this pass refuses it."""
    seen = Consumed()
    for name in names:
        path = os.path.join(CHECKS, name)
        if not _is_stamp(name):
            continue
        # counting does not inherit binding's refusal, and the
        # difference is the whole reason these are two passes. Binding
        # is deciding what authorizes a landing, so a file it cannot
        # read must not quietly hand authority to an older record.
        # This is describing reviews, where being wrong can only
        # produce a wrong count — and where letting one flaky entry
        # abort `land` after the gates have run would give a single
        # unreadable file a veto over every landing
        try:
            lines = _read_entry(path, _header_lines)
        except UnreadableRecord as bad:
            seen.malformed += 1
            seen.unstaged.append((name, "cannot read: %s" % _cause(bad)))
            continue
        if lines is None:
            seen.malformed += 1
            seen.unstaged.append((name, "not a regular file"))
            continue
        seen.files.append(name)
        head = _parse_header(lines, name)
        if head is None:
            seen.malformed += 1
            continue
        pair = head[1], head[2]
        if config.same_name(*pair):
            seen.same += 1
        else:
            seen.differ += 1
            if config.same_vendor(*pair):
                seen.vendor += 1
        for names_, name_ in zip((seen.workers, seen.checkers), pair):
            names_[name_] = names_.get(name_, 0) + 1
        if digest is not None and head[0] == "work" and head[3] == digest:
            seen.same_subject.append(name)
    return seen


def _is_stamp(name):
    """A name `_filestamp` could have produced, round-tripped rather
    than pattern-matched — `\\d{8}T\\d{12}Z.md` also admits
    `99999999T999999999999Z.md`, which is not a date."""
    if not name.endswith(".md"):
        return False
    try:
        when = datetime.datetime.strptime(name[:-3], "%Y%m%dT%H%M%S%fZ")
    except ValueError:
        return False
    return when.strftime("%Y%m%dT%H%M%S%fZ") == name[:-3]


# Opening a record is itself the eligibility rule, so the flags matter
# more than they look. `O_NOFOLLOW` refuses a symlink, `O_NONBLOCK`
# stops a FIFO blocking the command forever. Absent on Windows, where
# `_read_entry` falls back to an `lstat` — see there.
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
# `open(path, "rb")` goes through `io.FileIO`, which adds this on
# Windows; `os.open` does not, and a text-mode descriptor there stops
# reading at a 0x1a byte — a valid record would silently read as
# truncated. The CRLF half is already handled by the normalization
# below, so this is the Ctrl-Z half
_O_BINARY = getattr(os, "O_BINARY", 0)


def _read_entry(path, read):
    """The one guarded read every reader of check records, receipts
    and audit notes shares, and its three answers. A regular
    file is read: `read(fh)` on the open file. An entry that is not a
    regular file answers `None`: a symlink, a FIFO, a folder, a socket,
    a device, or nothing at all — vanished since the listing. A regular
    file that cannot be opened or read raises `UnreadableRecord`.

    The open is the eligibility check, not a step before it. One
    `os.open` with `O_NOFOLLOW` and `O_NONBLOCK`, then `fstat` on the
    descriptor: a symlink is refused, a FIFO returns instead of
    hanging, and a folder, device or socket fails `S_ISREG`. Judging
    the descriptor rather than the path leaves no window between the
    check and the read — a name checked a moment earlier can be a
    different file by the time it is opened.

    When the open, the `fstat` or the read fails, the errno does not
    decide; what the entry is does, by one `lstat`. A list of errnos
    cannot: it meets entries nobody listed (`open` on a socket is
    `ENXIO`), and it sorts a permission error as "not a record", so a
    newest check nobody can read is skipped and an older one cited in
    its place. A regular file there is one that cannot be read; so is
    an entry the `lstat` cannot see either, since that is the side
    that falls back to nothing. Anything else is not a record.

    Where `O_NOFOLLOW` does not exist, which is Windows, an `lstat`
    runs before the open. That does leave the window open on that
    platform; the alternative is silently dropping the symlink rule,
    and a rule the tests assert should not evaporate by platform."""
    if not _O_NOFOLLOW:
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode):
                return None
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise UnreadableRecord(path, exc)
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_BINARY)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        fh, fd = os.fdopen(fd, "rb"), None   # fdopen owns it from here
        with fh:
            return read(fh)
    except OSError as exc:
        try:
            regular = stat.S_ISREG(os.lstat(path).st_mode)
        except FileNotFoundError:
            regular = False
        except OSError:
            regular = True
        if regular:
            raise UnreadableRecord(path, exc)
        return None
    finally:
        if fd is not None:
            # `fdopen` may close the descriptor on its own error path
            # and leave `fd` set; a second close must not raise
            try:
                os.close(fd)
            except OSError:
                pass


def _header_lines(fh):
    """A check record's six header lines as bytes, `\\r\\n` folded, or
    `[]` when one runs past the budget. The budget is spent while
    reading, so a multi-megabyte line is never allocated before it can
    be judged, and the body past the header is never read."""
    budget, lines = HEADER_BUDGET, []
    for _ in range(6):
        line = fh.readline(budget + 1)
        if len(line) > budget:
            return []
        budget -= len(line)
        lines.append(line.replace(b"\r\n", b"\n"))
    return lines


def _header(path, name):
    """The four header fields of a check record — (mode, worker,
    checker, digest) — or `None` when the entry is not a record;
    `UnreadableRecord` when it is a regular file that cannot be read.
    Counting reads the same lines through `_parse_header`, binding
    reads them here to decide what authorizes a landing, and a single
    definition of "this is a record" is the point."""
    return _parse_header(_read_entry(path, _header_lines), name)


def _parse_header(lines, name):
    """`_header_lines`' six lines as the four fields, or `None`.

    `cmd_check` writes exactly five header lines and a blank
    one, so that is what is required — the whole block, not a subset.
    A general "scan to the first blank line and count two headers"
    parser is both weaker and more elaborate: weaker because a stray
    carrying a `# check` line and two plausible names passes as a
    review with no mode and no digest at all, more elaborate because it
    invents bounds for a block whose real length is six lines. Six
    also rejects an injected extra header by construction — a model
    name carrying a newline writes a sixth line where a blank belongs.

    `\\r\\n` is normalized because `_write` uses text mode and a record
    written on Windows has CRLF. The header decodes strictly; nothing
    past it is decoded at all, so findings bytes can never raise. Not
    `errors="replace"` on metadata: replacement is lossy, so two
    *different* undecodable names would both become the replacement
    character and be counted a same-model pair — a wrong statement
    manufactured by the decoder.

    Why an entry is not a record is not reported: every answer is the
    same `None`, and the caller's one sentence — "not a check record" —
    is all a reader acts on."""
    # the sixth read must be an actual blank line. At EOF `readline`
    # returns b"", which decodes to "" and would otherwise pass the
    # emptiness test below — a record truncated right after its digest
    # counted as a whole one
    if not lines or lines[5] != b"\n":
        return None
    try:
        head = [l.decode("utf-8").rstrip("\n") for l in lines]
    except UnicodeDecodeError:
        return None
    if head[0] != "# check " + name[:-3] or head[5] != "":
        return None
    # positional, not a dict of whatever keys turn up: `cmd_check`
    # writes these four in this order, so accepting them reordered
    # would admit a stray the writer could not have produced
    fields = []
    for line, key in zip(head[1:5],
                         ("mode", "worker", "checker", "subject-digest")):
        prefix = key + ": "
        if not line.startswith(prefix):
            return None
        fields.append(line[len(prefix):])
    mode, worker, checker, digest = fields
    if mode not in ("plan", "work"):
        return None
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return None
    return mode, worker, checker, digest


def _lines(path, budget=HEADER_BUDGET):
    """A whole small record as a list of lines — a receipt or an audit
    note — or `None` when the entry is not one; `UnreadableRecord` when
    it is a regular file that cannot be read. Through `_read_entry`,
    read whole against one budget: these records are twelve lines,
    while a check record's body is never read past its header. Opened
    bare, a FIFO in `receipts/` hangs every command and a directory
    ends each in a traceback."""
    data = _read_entry(path, lambda fh: fh.read(budget + 1))
    if data is None or len(data) > budget:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text.replace("\r\n", "\n").split("\n")


def _receipt_lines(path):
    """`_lines` plus the name rule: the entry is `<name>.md` and line 1
    is `# receipt <name>` — so a publish temporary, a stray, or a
    receipt copied in under another name is not a receipt. The suffix
    is judged before the open: a name that cannot be a receipt is never
    read, so it cannot refuse a command by being unreadable."""
    name = os.path.basename(path)
    if not name.endswith(".md"):
        return None
    lines = _lines(path)
    if lines is None or lines[0] != "# receipt " + name[:-3]:
        return None
    return lines


def _note_lines(path):
    """An audit note, whole: a stamp-named entry whose line 1 names
    itself. A larger budget than a receipt's — the auditor's prose is
    the body."""
    name = os.path.basename(path)
    if not _is_stamp(name):
        return None
    lines = _lines(path, budget=HEADER_BUDGET * 16)
    if lines is None or lines[0] != "# audit " + name[:-3]:
        return None
    return lines


def _read_block(lines):
    """The receipt paths an audit note lists under `read:` — the
    structured block only: the first line starting `read:`, then each
    following line that starts with two spaces, ending at the first
    that does not. The auditor's prose begins after the blank line
    that ends the block, so a path it mentions marks nothing."""
    for i, line in enumerate(lines):
        if line.startswith("read:"):
            break
    else:
        return set()
    paths = []
    for line in lines[i + 1:]:
        if not line.startswith("  "):
            break
        paths.append(line[2:])
    return set(paths)


def _role_line(names, configured):
    """The receipt's `worker:` or `checker:` — the model the consumed
    reviews record in their own headers, not the config at land time:
    a checker swapped between the last check and the landing never saw
    the diff, and a receipt crediting it is false on its integrity
    claim. One name when every review agrees; each name with its
    review count when reviewing changed hands mid-landing, because
    silently picking one loses that it did; the config, labelled as
    such, only when there is no review to derive from.
    Through `_display`: a record's name is one line, but nothing in
    the header parser stops a control character from ending this one
    early and forging the next field."""
    if not names:
        return "%s (no checks consumed)" % _display(configured)
    if len(names) == 1:
        return _display(next(iter(names)))
    return ", ".join("%s (%d)" % (_display(n), c) for n, c in names.items())


def _models_line(counts):
    """The receipt's one line about the reviews, as counts rather than
    prose. Prose is ambiguous in the exact case this field exists to
    report: a receipt reading `worker: A` / `checker: B` with a line
    saying "worker and checker were the same" invites the reader to
    take those two names as its subject, when the subject is the pair
    recorded inside each consumed check.

    `same-vendor` is the sub-count of different-model pairs whose
    declared names share a vendor prefix (`config.same_vendor`): a
    sibling model standing in for an outaged checker is a different
    model, and the one line this tool exists to write should not read
    the same as a cross-vendor pair."""
    same, differ, malformed, vendor = counts
    parts = [("%d same-model" % same) if same else "",
             ("%d different-model%s"
              % (differ, " (%d same-vendor)" % vendor if vendor else ""))
             if differ else "",
             ("%d malformed" % malformed) if malformed else ""]
    return ", ".join(p for p in parts if p) or "none consumed"


def _outage(floor, now):
    """The sentence for a boundary later than the present clock, or
    None. A clock ahead at `check` and still ahead at `land` makes a
    future-stamped record the boundary; a rollback after a correct
    landing has the same effect; the two are not distinguishable from
    inside, so the sentence is cause-neutral. Until wall time passes
    the stamp, every new check sorts at or below the floor and nothing
    binds — the record it points at is the floor, so nothing is
    resurrected either; the whole damage is the outage, and unsaid
    it is silent: NOT YET CHECKED over a check just recorded. Only a
    stamp is rendered: a non-stamp floor is a hand edit, and a message
    never crashes."""
    if not (_is_stamp(floor) and floor > now):
        return None
    when = datetime.datetime.strptime(floor[:-3], "%Y%m%dT%H%M%S%fZ")
    return ("boundary %s is later than this clock: no check can bind "
            "until after %s UTC. Either this clock is behind, or the one "
            "at the landing that set it was ahead — check the clock "
            "first; nothing on the record needs editing for that. If "
            "neither clock was wrong, a receipt copied or edited in set "
            "it, and that line is the fix."
            % (floor[:-3], when.strftime("%Y-%m-%d %H:%M:%S.%f")))


def _excluded(skipped):
    """The terminal's sentence for what binding saw and did not use:
    one line per entry, name and reason. The same text at `status`
    and `land`; the undesirable path is loud, never silent."""
    return "seen and excluded from binding:\n" + "\n".join(
        "  %s: %s" % (name, reason) for name, reason in skipped)


def _latest_check(cutoff, skipped=None):
    """Newest work-mode check since the last landing: (path,
    subject-digest), or (None, None). Checks at or below the floor are
    consumed — each landing needs its own check.

    It reads `_header`, the same parser the models line uses, and
    nothing past the header, so the checker's prose gets no vote. A
    plan record whose findings begin `mode: work` must not bind as a
    work check: a plan's digest can never equal a diff's, so the
    landing would read STALE — a warning — where it should hit the
    no-check-on-record refusal. A checker quoting a header line back
    is not exotic; it is what reviewing this tool looks like.

    `cutoff` bounds the window from above, and `land` passes the
    same value here and to the boundary it records. Without it a
    future-dated record binds while sitting outside the boundary, so it
    is never consumed and authorizes landing after landing until the
    clock catches up — and a clock rollback produces that with no stray
    file involved. Two separate `_filestamp()` calls would leave the
    same gap in miniature, so the caller captures one.

    An entry that is not a record is skipped rather than fatal: a
    malformed file must not veto every landing in the repository. It is
    still reported, in the receipt's `models:` count. What that permits
    is worth naming — binding can reach an older check past the bad
    entry, and if that older check does not match the diff the landing
    proceeds as STALE. That is the tool's ordinary marker
    for work continuing past a check, and the record says so.

    A regular file that cannot be read is not skipped: it raises
    `UnreadableRecord`, because it may be the check that authorizes
    this landing, and binding must not fall through to an older one in
    its place. Newest first and stopping at the first usable work check
    is what makes `check` a way through: a fresh diff check binds
    before an older bad record is ever opened.

    `skipped`, when a list, collects `(name, reason)` for every
    stamp-named entry this pass saw and did not use for a reason other
    than "consumed" or "a plan review": dated after `cutoff`, or not a
    check record. Nothing here decides differently for it — it is the
    sentence the caller owes the user, or `status` prints NOT YET
    CHECKED over a record it could not use and says nothing of it."""
    if not os.path.isdir(CHECKS):
        return None, None
    floor = _check_floor()
    for fn in sorted(os.listdir(CHECKS), reverse=True):
        if fn <= floor:
            break
        if not _is_stamp(fn):
            continue
        if fn > cutoff:
            if skipped is not None:
                skipped.append((fn, "dated after this run's clock (%s) — "
                                    "outside the window; clock skew, or a "
                                    "record copied in" % cutoff[:-3]))
            continue
        path = os.path.join(CHECKS, fn)
        head = _header(path, fn)
        if head is None and skipped is not None:
            skipped.append((fn, "not a check record"))
        if head is None or head[0] != "work":
            continue
        return path, head[3]
    return None, None


def _pending_landed_as(digest):
    """The id of an uncommitted receipt whose diff-digest matches, or
    None. On disk but absent from HEAD is the land->commit window —
    and only that: a committed receipt whose diff recurs later (a
    revert of a revert has identical bytes) must not claim the work
    is already landed. Git state, not digest equality, defines the
    window.

    Both sides of that comparison have to be in git's spelling, or the
    window reads as open forever: a committed receipt then looks
    pending and `land` refuses a legitimate landing, naming a commit
    that already exists. `-z` (via `_names`) settles quoting. `os.sep`
    settles the separator — `_receipts()` builds POSIX paths here and
    backslashed ones on Windows, while `ls-tree` emits `/` on both, so
    unnormalized the Windows read misses every committed receipt
    rather than only the oddly named ones. The Windows half is
    unverified: it is the normalization `_annotated_log` uses,
    claimed no further."""
    committed = set(_names("ls-tree", "-r", "--name-only", _head(), "--",
                           RECEIPTS))
    for path in _receipts():
        if path.replace(os.sep, "/") in committed:
            continue
        lines = _receipt_lines(path)
        if lines is None:
            continue
        for line in lines:
            if line.startswith("diff-digest: "):
                if line[13:].strip() == digest:
                    return os.path.basename(path)[:-3]
                break
    return None


# --- records on disk -------------------------------------------------------

def _publish(path, data):
    """Written whole under a name every reader rejects, then renamed:
    no reader sees a partial record. The temporary is created
    exclusively in the same directory (`<name>.<random>.tmp`, which
    fails `_is_stamp` and the receipt name rule alike), so a planted
    `<name>.tmp` symlink is never followed and two writers never share
    one; a failure before the rename unlinks it, so a leftover means a
    crash. Serves check records, receipts and audit notes."""
    directory, name = os.path.split(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=name + ".", suffix=".tmp")
    try:
        # `mkstemp` creates 0600; the record is for every user of a
        # shared checkout, so it gets what `open` would have given it
        # under the process umask — otherwise another user's `status`
        # classifies a valid record as one it may not read
        mask = os.umask(0)
        os.umask(mask)
        os.chmod(tmp, 0o666 & ~mask)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# the word is bounded: whatever a checker writes after `verdict: ` is
# copied onto a receipt, and a receipt past the reader's budget is not a
# receipt — its `checks-through` boundary would be lost and the consumed
# check live again. The four words the prompts ask for are at most
# six letters
_VERDICT_RE = re.compile(rb"^verdict: ([a-z]{1,16})[ \t\r]*$", re.M)
# verdicts listed on a `same-subject:` line before the rest become a count
_SAME_SUBJECT_SHOWN = 20
# the plan block's mark, every shape: the bare one older records
# carry, and the framed one — the byte length of everything after the
# mark line and its digest, which is what lets `land` tell the
# writer's plan from a quote — which `_record` writes, naming the
# file the plan was read from, the default a later diff check
# re-reads. One source builds the readers' pattern and the findings
# escape, so the escape covers every shape a reader accepts; the path
# is lazy and the mark ends at `):`, so a path holding `):` parses
_PLAN_MARK_SRC = (r"^PLAN \(verbatim(?:, (\d+) bytes; (sha256:[0-9a-f]{64})"
                  r"(?:; from (.+?))?)?\):\r?$")
_PLAN_MARK = re.compile(_PLAN_MARK_SRC.encode("ascii"), re.M)
# a Markdown ATX heading: up to three spaces, one to six `#`, then a
# space or the end of the line — what opens and closes `## Declined`;
# and a fence opener, inside which nothing is a heading or a decline:
# a backtick fence's info string holds no backtick, so a line of inline
# code like ```x``` is a line, not a fence
_ATX_HEADING = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*))?$")
_FENCE = re.compile(r"^ {0,3}(?:(`{3,})[^`]*|(~{3,}).*)$")
# a Markdown list item's first line, matched with its tabs expanded to
# four columns: up to three spaces, a bullet or one to nine digits and
# `.` or `)`, spaces, then text; group 1 ends at the text column — what
# a decline is
_LIST_ITEM = re.compile(r"^( {0,3}(?:[-*+]|\d{1,9}[.)]) +)\S")
_PLAN_MARK_TEXT = re.compile(_PLAN_MARK_SRC, re.M)
VERDICT_BUDGET = HEADER_BUDGET * 64


def _record_data(path):
    """A check record's bytes for the display-only readers (`_verdict`,
    `_plan_declined`, `_window_plan`), or None: through `_read_entry`,
    and None for every answer that is not a record's bytes — not a
    regular file, a file that cannot be read, a record past the budget.
    These readers decide nothing, so "cannot read" is theirs to
    swallow; binding has already read the record it binds."""
    try:
        data = _read_entry(path, lambda fh: fh.read(VERDICT_BUDGET + 1))
    except UnreadableRecord:
        return None
    return None if data is None or len(data) > VERDICT_BUDGET else data


def _after_header(data):
    """Offset of the first byte after the six header lines, or None
    when the record has fewer."""
    start = 0
    for _ in range(6):
        nl = data.find(b"\n", start)
        if nl < 0:
            return None
        start = nl + 1
    return start


def _framed_plan(data):
    """The plan a check record carries and the file its mark names —
    `(text, path)`, path None on an older mark that names no file —
    or None. Only a framed mark vouches for a plan: the
    first mark-shaped line after the header must be the framed shape,
    declare the byte length of everything after it, and the digest of
    those bytes must match; one length compare and at most one hash.
    Nothing past that line is ever searched, so a mark inside the
    plan's own text is payload, a record whose first mark fails
    answers None though a later one would validate, and a legacy bare
    mark answers None — its block cannot be told from a quote.
    `_record` indents any mark-shaped findings line, so in a record it
    wrote the first mark is its own. Raises on a plan that is not
    UTF-8; its callers decide what that means. A name that is not
    answers None for the path alone — the plan still vouches."""
    start = _after_header(data) if data is not None else None
    if start is None:
        return None
    m = _PLAN_MARK.search(data, start)
    if not m or not m.group(1) or len(m.group(1)) > 20:
        return None
    # `$` matched before the mark line's newline; the framed bytes
    # begin after it
    if data[m.end():m.end() + 1] != b"\n":
        return None
    body = data[m.end() + 1:]
    if int(m.group(1)) != len(body):
        return None
    plan = body.decode("utf-8")
    if _sha256(plan) != m.group(2).decode("ascii"):
        return None
    try:
        named = m.group(3).decode("utf-8") if m.group(3) else None
    except UnicodeDecodeError:
        named = None
    return plan, named


def _plan_declined(path):
    """The list items under `## Declined` in the plan the record
    carries — the plan the checker saw — each as the list of its own
    lines, or []: the plan as `_framed_plan` vouches for it, so a
    quote lifts nothing. A decline is a list item: a placeholder
    such as `(none yet)` is no decline, and a decline wrapped over
    three lines is one. A line belongs to the open item when
    it is indented to the item's text column — a wrap, a nested item
    — or follows it with no blank line between, Markdown's lazy wrap;
    any other line is no decline, is not lifted, and ends the item.
    Display only: it decides nothing and never raises."""
    try:
        framed = _framed_plan(_record_data(path))
        if framed is None:
            return []
        plan = framed[0]
    except Exception:
        return []
    # `column`: the open item's text column, None with no item open;
    # `gap`: a blank line or a fence since the item's last line
    items, inside, fence, column, gap = [], False, None, None, False
    for line in plan.splitlines():
        line = line.rstrip("\r")
        # fenced text is an example: it neither opens nor closes the
        # section and none of it is a decline
        if fence:
            if re.match(r"^ {0,3}%s{%d,}[ \t]*$" % (fence[0], len(fence)), line):
                fence = None
            continue
        opened = _FENCE.match(line)
        if opened:
            fence = opened.group(1) or opened.group(2)
            gap = True
            continue
        heading = _ATX_HEADING.match(line)
        if heading:
            # exactly `## Declined` opens the section — level two, the
            # title alone, a closing `##` allowed only after a space —
            # and any heading closes it; `#123 — cosmetic` is a line,
            # not a heading
            title = (heading.group(2) or "").strip()
            # the closing `#` run, read from the end — a regex over
            # the whole title retries at every space of a long run
            bare = title.rstrip("#")
            if bare != title and bare[-1:] in (" ", "\t"):
                title = bare.rstrip()
            inside = heading.group(1) == "##" and title == "Declined"
            column = None
            continue
        if not inside:
            continue
        if not line.strip():
            gap = True
            continue
        text = line.expandtabs(4)
        indent = len(text) - len(text.lstrip(" "))
        item = _LIST_ITEM.match(text)
        if item and (column is None or indent < column):
            items.append([line])
            column = len(item.group(1))
        elif column is not None and (indent >= column or not gap):
            items[-1].append(line)
        else:
            column = None
        gap = False
    return items


def _verdict(path):
    """The word on the record's last exact `verdict: <word>` line, as
    the receipt reports it: `none` when the findings carry no such
    line, `unreadable` when the record could not be read. It never
    raises. The open is the validating one every reader uses; a FIFO,
    a socket, a symlink or a vanished entry answers `unreadable` rather
    than hanging or raising, and so does a record past the budget."""
    return _verdict_of(_record_data(path))


def _verdict_of(data):
    """`_verdict` on a record's bytes, None or past the budget reading
    `unreadable`. `_record` reads the bytes it is about to write through
    this: a reply that reads `none` is not a review (a bare "I'm
    online" would otherwise bind a diff) and is written as a stub,
    never a record — the one decision this makes, taken by the reader the
    receipt uses, so the two cannot read one record differently.

    The findings region is the bytes after the six header lines, ending
    at the first `PLAN (verbatim):` line, which `_record` appends after
    the findings on a plan-carrying check. That bound is by shape alone,
    and the residual is accepted: findings that quote that line at
    column one end the search there, and the field reads `none`."""
    if data is None or len(data) > VERDICT_BUDGET:
        return "unreadable"
    start = _after_header(data)
    if start is None:
        return "none"
    end = len(data)
    m = _PLAN_MARK.search(data, start, end)
    if m:
        end = m.start()
    # the findings are text or they are not a review that can be read:
    # a byte that is not UTF-8 answers `unreadable`, never a verdict
    # read past it and never `none`
    try:
        data[start:end].decode("utf-8")
    except UnicodeDecodeError:
        return "unreadable"
    last = None
    for m in _VERDICT_RE.finditer(data, start, end):
        last = m.group(1)
    return last.decode("ascii") if last else "none"


def _previous_check(cutoff):
    """The newest stamped entry in binding's window — above the floor,
    not later than `cutoff` — or None. Whatever its state: the
    already-checked note names the newest round, it does not reach past
    a bad one to an older check."""
    if not os.path.isdir(CHECKS):
        return None
    floor = _check_floor()
    names = [n for n in os.listdir(CHECKS)
             if _is_stamp(n) and floor < n <= cutoff]
    return max(names) if names else None


def _window_plan():
    """The newest plan check above the floor, as `(name, path)` — path
    None when its block does not validate or names no file, as an
    older record's mark does not — or None when this landing has no
    plan check. Only a plan check sets the default: it
    is the record that says the plan belongs to this landing, and the
    floor ends it, so a plan file a landed item left on disk never
    reaches the next diff. A fault reading the floor or a header
    propagates; the caller says it aloud."""
    if not os.path.isdir(CHECKS):
        return None
    floor = _check_floor()
    for name in sorted((n for n in os.listdir(CHECKS)
                        if _is_stamp(n) and n > floor), reverse=True):
        path = os.path.join(CHECKS, name)
        head = _header(path, name)
        if head is None or head[0] != "plan":
            continue
        try:
            framed = _framed_plan(_record_data(path))
        except Exception:
            framed = None
        if framed is None or framed[1] is None or _display(framed[1]) != framed[1]:
            return name, None
        return name, framed[1]
    return None


def _work_plan(explicit):
    """The plan a diff check carries, as `(path, text)`, or None, with
    one line saying which: `--plan` when given, else the file this
    landing's newest plan check reviewed, re-read as it stands — the
    worker writes `## Settled` and `## Declined` into it between rounds,
    and those lines must reach the bound check for `land` to lift them.
    The default never refuses and never raises: it is a convenience on
    top of a check the worker asked for, so a plan it cannot find is
    said aloud and the check runs without one. `--plan` refuses in the
    same words (`_named_plan`)."""
    if explicit:
        text = _named_plan(explicit)
        print("plan: %s (--plan)" % explicit)
        return explicit, text
    try:
        found = _window_plan()
    except UnreadableRecord as exc:
        found = "%s: %s" % (_display(exc.path), _cause(exc))
    except OSError as exc:
        found = str(exc)
    if isinstance(found, str):
        print("!! could not look up this landing's plan check (%s) — "
              "reviewing without a plan; pass --plan" % found,
              file=sys.stderr)
        return None
    if found is None:
        return None
    name, path = found
    if path is None:
        print("!! plan check %s names no plan file — reviewing without a "
              "plan; pass --plan" % name[:-3], file=sys.stderr)
        return None
    text, why = _read_plan(path)
    if not why:
        print("plan: %s (plan check %s)" % (path, name[:-3]))
        return path, text
    print("!! plan %s named by plan check %s %s — reviewing without it"
          % (path, name[:-3], why), file=sys.stderr)
    return None


def _read_plan(path):
    """A plan file's text as `(text, None)`, or `(None, why)` with `why`
    worded to follow the file's name: `is not on disk`, `is not a
    regular file`, or `could not be read: <cause>`. Every plan read
    words its failure here, so the default plan, said aloud and
    reviewed without, and a plan named on the command line, refused
    before the call, say the same thing.

    Opened without blocking and only as a regular file: a FIFO or a
    device where the plan was answers at once instead of hanging the
    check before the call. Not `_read_entry`: a link is followed — a
    plan is the worker's own file, not a record whose eligibility is
    the open — and the answer has to say which failure it was. Text mode, so
    line endings read the same whichever way the plan arrives."""
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | _O_NONBLOCK | _O_BINARY)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "is not a regular file"
        fh, fd = os.fdopen(fd, encoding="utf-8"), None
        with fh:
            return fh.read(), None
    except FileNotFoundError:
        return None, "is not on disk"
    except OSError as exc:
        # a folder opens on POSIX and is caught above; Windows refuses
        # the open itself, and the answer is the same one
        if os.path.isdir(path):
            return None, "is not a regular file"
        # `strerror` alone: `str()` repeats the path the line names
        return None, "could not be read: %s" % (exc.strerror or exc)
    except UnicodeDecodeError as exc:
        return None, "could not be read: %s" % exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _recordable_plan(path):
    """Refuse, before the checker is paid, a plan path the record's
    mark line cannot carry as itself: a control character would end
    the line early, and an undecodable byte (a surrogate here) would
    raise in `_record` after the call. The rule config names get."""
    if not config.recordable(path):
        raise SystemExit("a plan path the record cannot name: %s — "
                         "rename the file" % _display(path))
    return path


def _named_plan(path):
    """The text of a plan named on the command line — `check <file>`
    or `--plan <file>` — or one refusal line before the checker is
    paid: the worker asked for this file, so a review without it is
    not what was asked."""
    text, why = _read_plan(path)
    if why:
        raise SystemExit("plan %s %s — nothing checked" % (_display(path), why))
    return text


def _review(entry, prompt, mode):
    """One checker call, with the two things a long call owes the
    operator. Before: one line saying it started and how long it may
    take, so a wrapper with its own foreground cap knows to background
    it. On a timeout: a stub in the check directory naming the attempt
    — so the record shows every invocation, not only the ones that
    answered — then one retry, because a timeout is infrastructure,
    not a verdict, unless the processes under the call may still be
    running. The stub's name ends
    `.timeout.md`, which `_is_stamp` rejects: it is not a review, so
    it can never bind a diff or count toward `models:`; it is on disk
    for whoever reads the directory. Returns the findings."""
    size = len(prompt.encode("utf-8", "surrogateescape")) // 1024
    cap = agent.argv_cap(entry["command"])
    print("checker %s: reviewing %d KB, up to %gs per attempt%s..."
          % (entry["name"], size, agent.budget(entry),
             # beside the call it caps, so "Argument list too long"
             # is not read as a stdin limit
             ", through $(cat) — capped at %d KB by this kernel"
             % (cap // 1024) if cap else ""), flush=True)
    for attempt in (1, 2):
        try:
            return agent.run(entry, prompt)
        except agent.AgentTimeout as exc:
            stub = os.path.join(CHECKS, _filestamp() + ".timeout.md")
            _write(stub, "# check attempt aborted\nmode: %s\nchecker: %s\n"
                         "%s — no findings\n"
                         % (mode, entry["name"], exc))
            print("!! %s — attempt %d recorded as %s%s"
                  % (exc, attempt, stub,
                     "; not retried" if exc.survivors
                     else "; retrying once" if attempt == 1 else ""),
                  flush=True)
            if exc.survivors:
                # a retry would start a second paid call beside the
                # first, which may still be running
                raise SystemExit("%s — end those processes, then run "
                                 "the check again" % exc)
            if attempt == 2:
                raise


def _agents(cfg):
    """The checker, then the backup when the config names one: the
    order `check` and `audit` try them in."""
    return [cfg["checker"]] + ([cfg["backup"]] if "backup" in cfg else [])


def _falling_back(entry, why, nxt, stub=None):
    """The one loud line for a checker that could not answer and the
    backup taking its place — on the terminal, and in the stub when
    there is one. `why` is flattened: an agent error carries its
    output's last lines."""
    why = " / ".join(l.strip() for l in str(why).splitlines() if l.strip())
    print("!! checker %s unavailable (%s)%s — falling back to backup %s"
          % (entry["name"], why, " — recorded as %s" % stub if stub else "",
             nxt["name"]), file=sys.stderr, flush=True)


def _unavailable(mode, entry, exc, nxt):
    """A failed checker call, on the record before the backup runs: a
    stub named `.unavailable.md`, which `_is_stamp` rejects as it does
    `.timeout.md`, so it binds and counts nothing."""
    stub = os.path.join(CHECKS, _filestamp() + ".unavailable.md")
    _write(stub, "# checker unavailable\nmode: %s\nchecker: %s\n%s\n"
                 "— no findings; fell back to %s\n"
                 % (mode, entry["name"], exc, nxt["name"]))
    _falling_back(entry, exc, nxt, stub)


def cmd_check(args):
    cfg = config.load()
    worker = _worker_name(args, cfg)
    # The record carries the plan verbatim: the diff's bytes end up in the
    # landing commit, a plan file is scratch — overwritten per item, so the
    # per-item record is the only place its text survives.
    plan_text, plan_path = "", None
    if args.plan_file:
        mode = "plan"
        plan_path = _recordable_plan(args.plan_file)
        subject = plan_text = _named_plan(plan_path)
        prompt = PROMPT_PLAN.format(worker=worker, plan=subject)
    else:
        mode = "work"
        subject = _work_subject()
        untracked = _untracked()
        if not subject.strip():
            raise SystemExit(
                "nothing to check: no tracked changes against HEAD"
                + (" — %d untracked file(s); `git add -N <path>` brings a "
                   "new file's contents into the checked diff"
                   % len(untracked) if untracked else ""))
        plan_clause = plan_block = ""
        plan = _work_plan(args.plan and _recordable_plan(args.plan))
        if plan:
            plan_path, plan_text = plan
            plan_clause = " to implement the plan below"
            # the file's name lets the checker recognise the plan
            # among the untracked files, under whatever spelling
            plan_block = "\nPLAN (from %s):\n%s\n" % (
                _display(plan_path), plan_text)
        # the checker is told what it is not seeing; the note is prompt
        # context, not subject — the digest binds the diff alone
        shown = subject
        if untracked:
            shown += ("\nUNTRACKED (outside the diff and its digest; "
                      "`git add -N` to include):\n"
                      + "".join("  %s\n" % p for p in untracked))
        prompt = PROMPT_WORK.format(worker=worker, plan_clause=plan_clause,
                                    plan_block=plan_block, diff=shown)
    _note_same_subject(mode, _sha256(subject))
    # The checker, then the backup if the checker cannot answer. The
    # record names whichever answered; without a backup this is one
    # pass, as before there was one
    agents = _agents(cfg)
    for i, entry in enumerate(agents):
        nxt = agents[i + 1] if i + 1 < len(agents) else None
        try:
            findings = _review(entry, prompt, mode)
        except agent.AgentError as exc:
            if nxt is None:
                raise
            _unavailable(mode, entry, exc, nxt)
            continue
        if _record(mode, worker, entry["name"], subject, findings,
                   plan_text, plan_path, nxt):
            return


def _note_same_subject(mode, digest):
    """One stderr line before the checker is called when the newest
    record in the window reviewed these exact bytes — the tool has the
    digest before it spends the call. A note, not a refusal: a second
    round on an identical digest can find new defects, and it can
    also answer `land` on bytes an earlier round answered `fix` on.
    Best-effort: anything that cannot be
    read skips the note, which decides nothing."""
    try:
        prev = _previous_check(_filestamp() + ".md")
        if prev is None:
            return
        path = os.path.join(CHECKS, prev)
        head = _header(path, prev)
        if head is None or head[0] != mode or head[3] != digest:
            return
        print("note: this exact %s was already checked at %s (verdict %s) "
              "— a fresh reader may differ"
              % ("plan" if mode == "plan" else "diff", prev[:-3],
                 _verdict(path)), file=sys.stderr)
    except Exception:
        pass


def _record(mode, worker, checker, subject, findings, plan_text,
            plan_path=None, backup=None):
    """The check record: six header lines, the findings, and — on a
    check given a plan — the plan the checker saw, last (an empty one
    too, so its file is still named), under a mark that frames it:
    `PLAN (verbatim, N bytes; sha256:…; from <path>):` with the byte
    length and digest of everything after the mark line and the file
    the plan was read from. The frame is what lets `land`
    lift `## Declined` from it as the plan the bound check saw rather
    than text a checker quoted; the path is what a later diff check in
    the same landing re-reads by default. The findings are verbatim
    but for one character on one line shape: a findings line shaped
    like a plan mark (any shape) is indented one space, so the first
    mark in a record this wrote is always its own.

    A reply with no verdict line is kept as a stub; with a `backup`
    entry still to try it returns False, the caller's cue to call it,
    and otherwise it refuses. True when a review was recorded."""
    stamp = _filestamp()
    path = os.path.join(CHECKS, stamp + ".md")
    findings = _PLAN_MARK_TEXT.sub(lambda m: " " + m.group(0), findings)
    plan_block = ("\nPLAN (verbatim, %d bytes; %s%s):\n%s"
                  % (len(plan_text.encode("utf-8")), _sha256(plan_text),
                     "; from %s" % plan_path if plan_path else "",
                     plan_text) if plan_text or plan_path else "")
    data = ("# check %s\nmode: %s\nworker: %s\nchecker: %s\n"
            "subject-digest: %s\n\n%s\n%s"
            % (stamp, mode, worker, checker, _sha256(subject),
               findings, plan_block)).encode("utf-8")
    if _verdict_of(data) == "none":
        # A reply with no verdict line is not a review — a session hook
        # can make a checker answer "I'm online", and a record of that
        # must not bind the diff. On disk under a name `_is_stamp`
        # rejects, as a timeout's stub is, so it binds and counts
        # nothing. Not retried: a hook answers the same way every time
        stub = os.path.join(CHECKS, stamp + ".noverdict.md")
        _publish(stub, data)
        print(findings)
        if backup is not None:
            # a different command is not a retry: the reason a
            # no-verdict reply is not re-asked is that the same
            # command answers the same way
            _falling_back({"name": checker}, "no verdict line", backup,
                          stub)
            return False
        raise SystemExit(
            "!! the reply carries no verdict line, so it is not a review.\n"
            "!! Recorded as %s, which binds nothing\n"
            "!! and counts toward nothing. If the checker answered\n"
            "!! something other than a review, fix its command in\n"
            "!! %s; then re-run." % (stub, config.PATH))
    _publish(path, data)
    print(findings)
    print("\ncheck recorded: %s" % path)
    _count(path)
    return True


def _count(path):
    # The count is visibility, not authorization — WORKFLOW.md holds the
    # ceiling it feeds. The guard soaks up an I/O fault: a check already
    # paid for must not fail over its own counter (it cannot hang —
    # `_check_floor` reads through the validating open).
    try:
        receipts = _receipts()
        floor = _check_floor()
        outage = _outage(floor, os.path.basename(path))
        if outage:
            # the record just written sorts at or below the floor:
            # the counter line that follows is true, and this is why
            print("!! " + outage, file=sys.stderr)
        count = sum(1 for fn in os.listdir(CHECKS)
                    if _is_stamp(fn) and fn > floor)
        # worded on whether a receipt exists, not on `floor`: a
        # landing that consumed no checks records no boundary
        print("check %d%s" % (count, " since the last landing"
                              if receipts else "; nothing landed yet"))
    except Exception:
        pass


# The landing id rule. Explicit ASCII ranges: `\w` and `\d` take
# any script's letters and digits
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
# where the clean-up cuts
_ID_CUT = 30


def _id_problem(id_):
    """Why `id_` cannot be a landing id, or None. The id is a filename
    (`<id>.md` under `receipts/`), a header key (`# receipt <id>`, which
    `_receipt_lines` compares to the filename), a git pathspec when
    `land` stages the receipt, and a word in the commands `land` prints
    for pasting. Each of those needs its own escaping for some id:
    `land ../outside/x` writes a receipt nothing scans, `land
    $'x\rchecks-through: 2099…'` forges the floor, `:` on Windows opens
    a data stream rather than an entry, a space or a leading `-` breaks
    a printed command, `a*` stages every receipt it globs, and
    `café.md` may list in another form on HFS+. So one plain rule
    stands in for them: letters, digits, `.`, `_` and `-`, starting
    with a letter or digit — the empty id, the path separators, control
    characters and undecodable bytes all fail it. Validated rather
    than escaped: a receipt whose line 1 does not name its own file is
    not a receipt to any reader. Only `land` applies the rule; a
    receipt written by a version without it is read as it is. Windows
    reserved names (`CON`) fit the rule and are left to the filesystem
    or git."""
    if _ID.fullmatch(id_):
        return None
    return "use letters, digits, . _ - and start with a letter or digit"


def _clean_id(text):
    """`text` made into a landing id, or "" when nothing of it is left:
    lowercased; each run of characters the rule refuses, with any `-`
    beside them, made one `-`; `-`, `.` and `_` trimmed from both ends,
    since the rule wants a letter or digit first; then, past `_ID_CUT`
    characters, cut at the last `-` that fits, or at the limit when
    there is none. The default id from a plan's title and the
    suggestion in a refusal both come from here."""
    id_ = re.sub(r"[^a-z0-9._]+", "-", text.lower()).strip("-._")
    if len(id_) > _ID_CUT:
        cut = id_.rfind("-", 0, _ID_CUT + 1)
        id_ = id_[:cut if cut > 0 else _ID_CUT].strip("-._")
    return id_


def _free_id(base):
    """`base`, or `base-2`, `base-3`, … — the first no receipt has, by
    the test `land` refuses a taken id with."""
    id_, n = base, 1
    while os.path.exists(os.path.join(RECEIPTS, id_ + ".md")):
        n += 1
        id_ = "%s-%d" % (base, n)
    return id_


def _plan_title(text):
    """The plan's first `#` heading, stripped — a line that is `#` then
    a space, a tab or nothing — or None when it has none. A byte-order
    mark some editors write first is not part of line 1."""
    for line in text.lstrip("﻿").splitlines():
        if line == "#" or line.startswith(("# ", "#\t")):
            return line[1:].strip()
    return None


def _default_id():
    """The id `land` picks when given none, before it is made free, and
    where it came from: the title of this landing's plan (`_window_plan`,
    the plan check `check` follows), cleaned up; else the date and
    time, UTC because the receipt's `date:` is, and cut from the same
    clock (`20261103T201500Z` → `20261103-2015`). Never refuses, like
    the plan `check` carries by default: what it could not use is said
    in the source, and what an unreadable record means for the landing
    is the dry run's call."""
    try:
        found = _window_plan()
    except UnreadableRecord as exc:
        found = "%s: %s" % (_display(exc.path), _cause(exc))
    except OSError as exc:
        found = str(exc)
    if isinstance(found, str):
        why = "could not look up this landing's plan check (%s)" % found
    elif found is None:
        why = "no plan check"
    elif found[1] is None:
        why = "plan check %s names no plan file" % found[0][:-3]
    else:
        path = found[1]
        text, failed = _read_plan(path)
        title = None if failed else _plan_title(text)
        base = _clean_id(title) if title else ""
        if base:
            return base, "from %s's title" % path
        why = ("%s %s" % (path, failed) if failed
               else "%s has no title" % path if title is None
               else "%s's title leaves nothing" % path)
    date = _utcstamp()
    return "%s-%s" % (date[:8], date[9:13]), "UTC date and time: " + why


def _worker_name(args, cfg):
    """The worker's name for this run: `--worker-name` when typed, else
    the config's. A typed name passes the rule a configured one does,
    and refuses here — before any agent call or gate — since `check`
    writes it into a record header."""
    name = args.worker_name
    if name is None:
        return cfg["worker"]["name"]
    if not name.strip() or not config.recordable(name):
        raise SystemExit("--worker-name is %r — a check record carries the "
                         "name on one line, so give plain text with no line "
                         "break or other control character, such as "
                         "vendor/model" % name)
    return name


def _worker_flag(args):
    """The typed `--worker-name`, as a printed command carries it — in
    the `--flag=<value>` form, quoted — or nothing. Dropping it from a
    command the tool suggests would silently revert that run to the
    configured name."""
    if args.worker_name is None:
        return ""
    return " --worker-name=%s" % shlex.quote(args.worker_name)


def _id_refusal(args, why):
    """`land`'s refusal of an id outside the rule, with the command to
    run instead. The command runs as printed: the id is the clean-up of
    the one typed, made free, or none when nothing is left, so `land`
    picks one; and it carries the reasons typed with it, each in the
    `--flag=<reason>` form, since argparse reads a separate word that
    starts with `-` as an option."""
    fixed = _clean_id(args.id)
    argv = ["mergereceipt", "land"] + ([_free_id(fixed)] if fixed else [])
    for flag, reason in (("--unchecked", args.unchecked),
                         ("--stale-ok", args.stale_ok)):
        if reason is not None:
            argv.append("%s=%s" % (flag, shlex.quote(reason)))
    if args.worker_name is not None:
        argv.append(_worker_flag(args).strip())
    prose = '"%s" is not a landing id: %s. Try:' % (_display(args.id), why)
    rows = textwrap.wrap(prose, 66, break_on_hyphens=False)
    rows.append("  " + _display(" ".join(argv)))
    return "\n".join("!! " + row for row in rows)


def _land_binding(args, say):
    """What `land` binds on the tree as it stands — `(summarized,
    digest, cutoff, floor, check_line, bound)` — or its refusal, raised;
    notes go to `say`. `cmd_land` runs it before the gates as a dry run,
    so a landing that would refuse does so before any gate runs, and
    after them for real, with its own subject and cutoff: a gate's edit
    still lands STALE over the post-gate digest, and a check written
    during the gates still binds or is consumed here. Nothing that
    changes during the gates rescues a dry-run refusal."""
    subject, summarized = _subject_details()
    digest = _sha256(subject)
    # One cutoff for binding and for the boundary `cmd_land` records
    # with it. Two calls would let a check written between them be
    # consumed without ever having been considered for binding, and a
    # clock rollback between them would bind a record the boundary
    # then fails to consume.
    #
    # It is a filename, not the bare stamp `_filestamp` returns: the
    # window is compared against directory entries, so one unit
    cutoff = _filestamp() + ".md"

    def landed_as():
        # the receipts read for "already landed" can fail the same way
        # the floor's can, and it is the same refusal
        try:
            return _pending_landed_as(digest)
        except UnreadableRecord as worse:
            raise SystemExit(_cannot_read(worse, "land", args.id,
                                          _worker_flag(args)))

    skipped, unread, floor = [], None, ""
    check_path = check_digest = None
    try:
        floor = _check_floor(skipped)
        check_path, check_digest = _latest_check(cutoff, skipped)
    except UnreadableRecord as bad:
        unread = bad
    if skipped:
        # once, here — the entries passed over before a read failed
        # too; the refusals below refer to it rather than repeating it
        say(_excluded(skipped))
    if unread and (os.path.dirname(unread.path) != CHECKS
                   or not args.unchecked):
        if os.path.dirname(unread.path) == CHECKS:
            # "you already landed this, go commit" outranks the
            # refusal: `_pending_landed_as` reads receipts, so an
            # unreadable *check* says nothing about it, and sending the
            # user to the filesystem when the real next step is `git
            # commit` is the wrong command on a path that already costs
            # them a detour
            landed = landed_as()
            if landed:
                raise SystemExit(
                    "!! this diff already landed as %s — commit that "
                    "landing.\n!! (reading %s also failed: %s — worth a "
                    "look, but it is\n!! not what is blocking you.)"
                    % (landed, _display(unread.path), _cause(unread)))
        # `--unchecked` passes an unreadable *check* — it cites none,
        # so nothing falls back to an older one — but not a receipt:
        # without it the boundary, and so the window, is unknown
        raise SystemExit(_cannot_read(unread, "land", args.id,
                                      _worker_flag(args)))
    outage = _outage(floor, cutoff)
    if outage:
        # before binding's decision, so it precedes whichever refusal
        # follows; the --unchecked remedy those carry is the one way
        # to land during the outage, and its reason belongs on record
        say("!! " + outage)
    bound = None  # the check the receipt references — the one to stage
    if check_path and check_digest == digest:
        check_line = "check: %s — verdict: %s, matches this diff" % (
            check_path, _verdict(check_path))
        bound = check_path
        if args.unchecked:
            say("note: a matching check covers this diff — --unchecked "
                "ignored")
        if args.stale_ok:
            say("note: the check matches this diff — --stale-ok ignored")
    elif args.unchecked:
        # the reason the user typed outranks a stale check: an explicit
        # --unchecked must never be silently dropped from the record
        check_line = ("check: NONE — landed unchecked: %s"
                      % _display(args.unchecked))
        if args.stale_ok:
            say("note: --unchecked outranks --stale-ok, which was ignored")
    elif check_path and args.stale_ok:
        # the ordinary path — fixing what a check found moves the digest
        # — gets the rationale channel --unchecked has: the STALE
        # marker stays, the reason goes beside it, and the nudge to
        # re-check is dropped because the author has already answered
        # it. Through `_display`: the reason is display-only prose, and
        # a control character in it must not forge the next field
        check_line = ("check: %s — verdict: %s, STALE, the diff changed "
                      "after it: %s"
                      % (check_path, _verdict(check_path),
                         _display(args.stale_ok)))
        bound = check_path
    elif check_path:
        check_line = ("check: %s — verdict: %s, STALE, the diff changed "
                      "after it" % (check_path, _verdict(check_path)))
        bound = check_path
        say("!! the diff changed after its last check — consider re-running "
            "`mergereceipt check`, or record why it moved:\n"
            "!!   mergereceipt land %s --stale-ok \"<why>\"%s"
            % (args.id, _display(_worker_flag(args))))
    else:
        landed = landed_as()
        if landed:
            raise SystemExit(
                "!! this diff already landed as %s — commit that landing."
                % landed)
        if args.stale_ok:
            say("note: --stale-ok applies to a stale check, and there is "
                "no check at all")
        if skipped:
            # "no check on record" would be false: one is on record and
            # was passed over. Say which, and name the window it was
            # judged against
            raise SystemExit(
                "!! no check on record binds this diff — %d entr%s seen and\n"
                "!! excluded (listed above); window: %s through %s.\n"
                "!! A landing consumes the checks before it. Run\n"
                "!! `mergereceipt check`, or put a reason on the permanent\n"
                "!! record and land anyway:\n"
                "!!   mergereceipt land %s --unchecked \"<why>\"%s"
                % (len(skipped), "y" if len(skipped) == 1 else "ies",
                   "above %s (the last landing's boundary)" % floor[:-3]
                   if floor else "from the first record (nothing landed yet)",
                   cutoff[:-3], args.id, _display(_worker_flag(args))))
        raise SystemExit(
            "!! no check on record for this diff — a landing consumes the\n"
            "!! checks before it. Run `mergereceipt check`, or put a reason\n"
            "!! on the permanent record and land anyway:\n"
            "!!   mergereceipt land %s --unchecked \"<why>\"%s"
            % (args.id, _display(_worker_flag(args))))
    return summarized, digest, cutoff, floor, check_line, bound


def cmd_land(args):
    cfg = config.load()
    worker = _worker_name(args, cfg)
    # the usage checks on the flags come first, so the command an id
    # refusal prints never carries a flag that refuses
    if args.stale_ok is not None and not args.stale_ok.strip():
        # a blank reason defeats the flag, and dropping a typed flag
        # silently is worse — refuse before any gate runs
        raise SystemExit("--stale-ok needs a reason")
    if args.unchecked is not None and not args.unchecked.strip():
        # the same rule: `""` would fail binding's truthiness tests
        # and land STALE with no note — a typed flag silently dropped
        # from the permanent record
        raise SystemExit("--unchecked needs a reason")
    if args.id is None:
        # decided before the dry run and the gates, so every command a
        # refusal prints names it
        base, source = _default_id()
        args.id = _free_id(base)
        if args.id != base:
            source += "; %s is taken" % base
        print("landing id: %s (%s)" % (args.id, source))
    else:
        why = _id_problem(args.id)
        if why:
            # a usage error, before any gate runs
            raise SystemExit(_id_refusal(args, why))
    path = os.path.join(RECEIPTS, args.id + ".md")
    if os.path.exists(path):
        # a usage error; catch it before any gate runs
        raise SystemExit("%s exists — pick another id" % path)
    # the dry run's notes print with its refusal; on a pass the run
    # after the gates prints its own, about what the receipt records
    notes = []
    try:
        _land_binding(args, notes.append)
    except SystemExit:
        for note in notes:
            print(note, file=sys.stderr)
        raise
    gate_rows, gate_failed, tails_used = [], False, 0
    for g in cfg["gates"]:
        # a gate is any program: its output is read through
        # `agent.text`, never a traceback
        proc = agent.captured(g, shell=True)
        # through `_display`: the command is config text, and a newline
        # in it would write a second `checks-through:` line into the
        # receipt
        gate_rows.append("  %s -> exit %d" % (_display(g), proc.returncode))
        if proc.returncode != 0:
            gate_failed = True
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-5:]
            print("!! gate failed (exit %d): %s\n%s"
                  % (proc.returncode, g, "\n".join(tail)), file=sys.stderr)
            # the same tail rides the receipt, so the record of a
            # failed gate carries its error lines. Indented past any
            # field prefix and through `_display`, so no line of it can
            # forge a receipt field; capped in bytes, because a receipt
            # past its reader's budget is not a receipt and would lose
            # the consumption boundary
            rows, used = _tail_rows(
                tail, min(GATE_TAIL_CAP, GATE_TAILS_CAP - tails_used))
            gate_rows.extend(rows)
            tails_used += used

    summarized, digest, cutoff, floor, check_line, bound = _land_binding(
        args, lambda note: print(note, file=sys.stderr))
    untracked = _untracked()

    # one listing for both the boundary and the counts: two scans let a
    # check written between them land inside the recorded boundary but
    # outside the counts. The two still describe different sets on
    # purpose — the boundary consumes every record present, the counts
    # describe only the reviews among them.
    #
    # The window is the entries this landing could actually have
    # consumed: stamps, and none later than `cutoff` — the same bound
    # binding used. A `zzzz.md` is not a review, so it has nothing to
    # consume and no business being the boundary; a future-dated stamp
    # is not a review this landing could have consumed, so it stays
    # above the floor rather than becoming it. Recording either would
    # put a name above every real stamp into `checks-through`, after
    # which every later check sorts below the floor and nothing binds
    # again — permanently. Skipping an unreadable record instead of
    # crashing on it is what makes that reachable
    all_checks = [n for n in sorted(os.listdir(CHECKS))
                  if _is_stamp(n) and n <= cutoff] \
        if os.path.isdir(CHECKS) else []
    lifted = _plan_declined(bound) if bound else []
    consumed = [n for n in all_checks if n > floor]
    seen = _check_records(consumed, digest)
    receipt = (
        "# receipt %s\n"
        "date: %s\n"
        "tool: mergereceipt %s\n"
        # all three from the reviews this landing consumed, not the
        # config in force while it ran: a landing consumes every check
        # before it, so a field computed from config.json could read
        # "different models" over a window that was mostly one model
        # reviewing itself — or credit a checker that never saw the
        # diff
        "worker: %s\n"
        "checker: %s\n"
        "models: %s\n"
        "%s\n"
        "%s"
        "%s"
        "diff-digest: %s\n"
        "%s"
        "%s"
        "%s"
        "gates:\n%s\n"
        % (args.id, _utcstamp(), __version__,
           _role_line(seen.workers, worker),
           _role_line(seen.checkers, cfg["checker"]["name"]),
           _models_line(seen.counts),
           check_line,
           # more than one consumed check of these exact bytes is a
           # re-check, and fix rounds can be re-rolled into a land on
           # an unchanged diff; the verdicts in order are what a reader
           # needs to tell the two apart
           "same-subject: %d checks of this exact diff — verdicts %s%s\n"
           % (len(seen.same_subject),
              ", ".join(_verdict(os.path.join(CHECKS, n))
                        for n in seen.same_subject[:_SAME_SUBJECT_SHOWN]),
              ", +%d more" % (len(seen.same_subject) - _SAME_SUBJECT_SHOWN)
              if len(seen.same_subject) > _SAME_SUBJECT_SHOWN else "")
           if len(seen.same_subject) > 1 else "",
           # the plan's `## Declined` items, counted and copied whole,
           # from the plan the bound check saw. Through `_display` and
           # byte-bounded like a gate tail: free text must not forge a
           # field, and a receipt past its reader's budget is not a
           # receipt
           ("declined: %d item(s) under ## Declined in the plan the bound "
            "check saw\n%s\n"
            % (len(lifted), "\n".join(_tail_rows(
                [line for item in lifted for line in item],
                GATE_TAIL_CAP, "  ")[0])))
           if lifted else "",
           digest,
           # the consumption boundary: every stamp-named entry this
           # landing could have consumed — bound or not, plan or work,
           # and none later than `cutoff`, the window binding used.
           # Stamp-*named*, because `_is_stamp` tests the name: a
           # directory or a symlink called `<stamp>.md` is in the
           # window and can be the boundary. Harmless, and checked —
           # the floor stays at or below `cutoff` either way, so a
           # later check still binds
           "checks-through: %s\n" % all_checks[-1] if all_checks else "",
           # five names then a count: the one-screen receipt outranks
           # naming every file
           "untracked: %s — contents outside the diff-digest\n"
           % (", ".join(untracked[:5])
              + (", +%d more" % (len(untracked) - 5)
                 if len(untracked) > 5 else "")) if untracked else "",
           # the sections the checker saw as stanzas, same shape; the
           # operand is git's own one-line quoting, see `_render`
           "summarized: %s — bound by blob id, hunks omitted from the "
           "checker's view\n"
           % (", ".join("%s (%d bytes of hunks)" % x for x in summarized[:5])
              + (", +%d more" % (len(summarized) - 5)
                 if len(summarized) > 5 else "")) if summarized else "",
           "\n".join(gate_rows) if gate_rows else "  (none declared)"))
    # every check the landing consumed rides its commit, not only the
    # bound one: the rounds that found something are the evidence, the
    # bound record is where the plan and its disposition trail survive,
    # and the receipt's counts are over this set. Staged before the
    # receipt is published: a failed add then writes nothing, and the
    # window is still live for the same command run again
    records = [os.path.join(CHECKS, n) for n in seen.files]
    if bound and bound not in records:
        records.append(bound)
    if seen.unstaged:
        print("!! not staged, counted malformed on the receipt:\n"
              + "\n".join("!!   %s: %s" % (_display(n), why)
                          for n, why in seen.unstaged), file=sys.stderr)
    if records:
        proc = agent.captured(["git", "add", "--", *records])
        if proc.returncode != 0:
            raise SystemExit(
                "!! staging this landing's check records failed — nothing "
                "was written:\n%s\n!! Run the same `mergereceipt land` "
                "again once git can add them." % proc.stderr.strip())
    # published whole: a reader never sees a receipt without its
    # boundary line
    _publish(path, receipt.encode("utf-8"))
    _git("add", "--", path)
    print(receipt)
    print(("receipt and %d check record(s) staged" % len(records)
           if records else "receipt staged")
          + " — `git add` your own changes, then commit them together.")
    if bound is None and consumed:
        # every landing consumes the checks before it; said aloud when
        # an unchecked one takes a review of other work with it
        print("note: %d earlier check(s) went with this unchecked landing "
              "— work they reviewed needs a fresh check." % len(consumed))
    print(_audit_offer())
    if gate_failed:
        raise SystemExit(1)


def _todo_items():
    """(items, None) — the `- `/`* ` lines of TODO.md at column 0,
    nested bullets excluded — or (None, why) when the path is not a
    readable regular file. The one reader for both the next item and
    the count, and the guarded shape: `O_NOFOLLOW|O_NONBLOCK` then
    `fstat`, because a FIFO opens nonblocking and reads EOF (zero
    items, silently) and a directory opens too; a bounded read, so a
    runaway file cannot stall a landing after its gates; and a decode
    failure is a reason, not a traceback."""
    try:
        fd = os.open("TODO.md",
                     os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_BINARY)
    except OSError as exc:
        return None, exc.strerror or str(exc)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "not a regular file"
        with os.fdopen(fd, "rb") as fh:
            fd = None
            data = fh.read(HEADER_BUDGET + 1)
    except OSError as exc:
        return None, exc.strerror or str(exc)
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > HEADER_BUDGET:
        return None, "too large (over %d KB)" % (HEADER_BUDGET // 1024)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, "not UTF-8 (%s)" % exc.reason
    return [l[2:].strip() for l in text.splitlines()
            if l.startswith(("- ", "* "))], None


def _queue_next(cfg):
    """One line of orientation: the queue's top item. The queue is
    read-only to the tool — TODO.md by convention, or any command
    (e.g. `bd ready`) that prints what's next."""
    q = cfg["queue"]
    if q["kind"] == "command":
        proc = agent.captured(q["command"], shell=True)
        if proc.returncode != 0:
            return "queue command failed (exit %d): %s" % (proc.returncode,
                                                           q["command"])
        lines = proc.stdout.strip().splitlines()
        if lines:
            return "next (%s):\n%s" % (q["command"],
                                       "\n".join("  " + l for l in lines[:5]))
    elif q["kind"] == "todo":
        if not os.path.lexists("TODO.md"):
            return ("queue: TODO.md doesn't exist yet — an ordered list, "
                    "top item next")
        items, why = _todo_items()
        if items is None:
            return "queue: TODO.md unreadable (%s)" % why
        if items:
            return "next: %s (TODO.md) — queue: %d open" % (items[0],
                                                            len(items))
        return "queue: 0 open (TODO.md)"
    return None


def _new_config_only():
    """True when the whole tracked diff is a config HEAD has never seen
    — the canonical minute after `init`, when NOT YET CHECKED would
    read as an alarm. A config *edit* in an onboarded repo is not this:
    tamper visibility (a gutted gate, a swapped checker) must keep its
    loud line.

    Through `_names`, like every path read; the config path is ASCII,
    so quoting never fires on it. The separator normalization is not
    decoration though: `config.PATH` is `os.path.join`ed, so on
    Windows it never equals git's `/` form, and unnormalized the
    post-`init` line is unreachable there."""
    exclude = [":(exclude)%s" % d for d in (CHECKS, RECEIPTS, AUDITS)]
    names = _names("diff", "--name-only", "--ignore-submodules=untracked",
                   _head(), "--", ".", *exclude)
    return names == [config.PATH.replace(os.sep, "/")] and not _names(
        "ls-tree", "--name-only", _head(), "--", config.PATH)


def cmd_status(args):
    if subprocess.run(["git", "rev-parse", "--git-dir"],
                      capture_output=True).returncode != 0:
        print("not a git repository — run `git init`, "
              "then `mergereceipt init`")
        return
    if not os.path.exists(config.PATH):
        print("not initialized — run `mergereceipt init`")
        return
    cfg = config.load()
    _warn_same_model(cfg)

    nxt = _queue_next(cfg)
    if nxt:
        print(nxt)

    told = set()   # paths whose cannot-read lines are already printed
    try:
        subject = _work_subject()
    except NotUTF8 as bad:
        # the lines `check` and `land` refuse with; `status` prints
        # them and goes on, as it does a record it cannot read. With no
        # digest there is no verdict on the working diff to add
        print(bad.code)
        subject = None
    if subject is None:
        pass
    elif not subject.strip():
        un = _untracked()
        print("working tree: no tracked changes (%d untracked file(s) "
              "outside the checked diff)" % len(un) if un
              else "working tree: clean")
    else:
        digest = _sha256(subject)
        landed = None
        unknown = False
        check_path = check_digest = None
        skipped, now, floor = [], _filestamp() + ".md", ""
        try:
            landed = _pending_landed_as(digest)
            floor = _check_floor()
            check_path, check_digest = _latest_check(now, skipped)
        except UnreadableRecord as bad:
            # `status` blocks nothing and runs no gates, so it prints
            # `land`'s lines and carries on: the way through is the
            # same, and this is the command whose job is to explain the
            # state.
            #
            # `unknown` rather than `check_path = None`, which
            # collapses "cannot tell" into "no check": the state
            # reported as undeterminable and then determined, one line
            # apart, over a repository holding a good matching check
            unknown = True
            told.add(bad.path)
            print(_cannot_read(bad, "status"))
        if skipped:
            # before the verdict, so NOT YET CHECKED follows its reason
            print(_excluded(skipped))
        outage = _outage(floor, now)
        if outage:
            print(outage)
        if landed:
            print("working diff: landed as %s — commit it" % landed)
        elif check_digest == digest:
            print("working diff: checked (%s)" % check_path)
        elif check_path:
            print("working diff: changed since its last check")
        elif unknown:
            pass          # said above, and there is no verdict to add
        elif _new_config_only():
            print("working diff: the new mergereceipt config — commit it "
                  "(`git add .mergereceipt`) and you're on the path")
        else:
            print("working diff: NOT YET CHECKED")

    unchecked, strays = [], []
    for path in _receipts():
        try:
            lines = _receipt_lines(path)
        except UnreadableRecord as bad:
            # possibly a receipt, so not a stray: its own lines, once
            if bad.path not in told:
                told.add(bad.path)
                print(_cannot_read(bad, "status"))
            continue
        if lines is None:
            # the one place `status` names a stray — a publish
            # temporary left by a crash included
            strays.append("  %s: not a receipt" % path)
            continue
        for line in lines:
            if line.startswith("check: NONE"):
                unchecked.append(os.path.basename(path)[:-3])
    if unchecked:
        # a count, not a roll-call: landing unchecked with a reason is
        # the worker's normal call on a basic change, and an itemized
        # forever-list prices it like a confession. The reasons stay
        # on the receipts; the audit judges them.
        print("unchecked landings: %d — reasons on the receipts, "
              "the audit reads them" % len(unchecked))
    if strays:
        print("in the receipts directory, not receipts:")
        print("\n".join(strays))

    rows, partial = _unreceipted()
    if rows:
        print("unreceipted: %s%d commit(s) since the last landing touch "
              "files outside .mergereceipt/%s:"
              % ("at least " if partial else "", len(rows),
                 " (%d commits walked, none carried a receipt)"
                 % UNRECEIPTED_WALK if partial else ""))
        for row in rows[:3]:
            print("  " + _display(row))
        if len(rows) > 3:
            print("  ... +%d more" % (len(rows) - 3))

    offer = _audit_offer()
    if offer:
        print(offer)

    for line in _docs_status_lines():
        print(line)


def cmd_audit(args):
    cfg = config.load()
    every, texts = [], {}
    for path in _receipts():
        try:
            lines = _receipt_lines(path)
        except UnreadableRecord as bad:
            # nothing is sent over a record that could not be read: an
            # audit that silently omitted a receipt would be a wrong
            # statement about coverage
            raise SystemExit(_cannot_read(bad, "audit"))
        if lines is None:
            print("skipped (not a receipt): %s" % path)
            continue
        every.append(path)
        texts[path] = "\n".join(lines)
    if args.all:
        paths = every
    else:
        try:
            audited = _audited()
        except UnreadableRecord as bad:
            raise SystemExit(_cannot_read(bad, "audit"))
        # filtered from the one snapshot above, never a second scan of
        # the directory: two scans can disagree, and the scope line
        # would then say a receipt was read earlier when it simply
        # vanished between them
        paths = [p for p in every if p.replace(os.sep, "/") not in audited]
    if not paths:
        raise SystemExit("nothing new to audit — `audit --all` re-reads everything"
                         if every else "no receipts to audit")
    # the scope the auditor is handed, in the harness's own numbers — a
    # partial read introduced as "this repository's receipts" turns a
    # covered landing into a flagged one
    scope = ("" if len(paths) == len(every)
             else " — the rest were read by an earlier audit")
    sent = ("all %d of this repository's receipts" % len(every) if not scope
            else "%d of this repository's %d receipts%s"
                 % (len(paths), len(every), scope))
    receipts = "\n".join(texts[p] for p in paths)
    prompt = PROMPT_AUDIT.format(sent=sent, receipts=receipts,
                                 log=_annotated_log())
    agents = _agents(cfg)
    for i, auditor in enumerate(agents):
        try:
            note = agent.run(auditor, prompt)
            break
        except agent.AgentError as exc:
            # a call whose processes may still be running gets no
            # backup beside it — the double spend `_review` refuses
            if i + 1 == len(agents) or getattr(exc, "survivors", False):
                raise
            _falling_back(auditor, exc, agents[i + 1])
    stamp = _filestamp()
    path = os.path.join(AUDITS, stamp + ".md")
    # the same scope on the record, and the paths read: `_unaudited`
    # reads coverage off this block, so a later reader counting seven
    # paths against eight files on disk should not have to guess why
    _publish(path, ("# audit %s\nauditor: %s\nread: %d of %d receipts%s\n%s\n\n%s\n"
                    % (stamp, auditor["name"], len(paths), len(every),
                       scope, "".join("  %s\n" % p.replace(os.sep, "/")
                                      for p in paths).rstrip("\n"),
                       note)).encode("utf-8"))
    print(note)
    # staged like a receipt: `_audited` reads coverage off these notes,
    # so one left uncommitted reads as never run on every other clone.
    # A failed add does not fail the audit — it ran, and the note on
    # disk is valid
    proc = agent.captured(["git", "add", "--", path])
    if proc.returncode != 0:
        print("\naudit recorded: %s" % path)
        print("!! could not stage it: %s\n!! stage it by hand: git add %s"
              % (proc.stderr.strip(), path), file=sys.stderr)
        return
    print("\naudit recorded and staged: %s — commit it; a record-only "
          "commit needs no receipt." % path)


# --- onboarding ------------------------------------------------------------

# Known information, so the user never has to know a vendor's flags: pick
# the CLI, name a model, and the command is composed — then shown, editable,
# and verified by the ping. The contract stays universal (prompt on stdin,
# answer on stdout), so "other" admits any command; identity stays
# self-declared either way.
KNOWN_CLIS = {
    # `models` is the fallback for when the CLI's own list cannot be
    # read (`_models_for`): names that never go stale, not versions.
    # For claude those are the CLI's aliases for its latest models.
    "claude": {"vendor": "claude",
               "template": "claude -p --model {model}",
               "models": ["opus", "sonnet", "fable", "haiku"]},
    # codex: `-` reads the prompt on stdin. Passed as an argument
    # through "$(cat)" it would hit Linux's 128 KB per-argument cap and
    # fail as `Argument list too long` (`agent.argv_cap` names that
    # ceiling for a config that carries that form). `default` composes
    # no -m, so codex runs whatever its own config names.
    "codex": {"vendor": "openai",
              "template": "codex exec -s read-only -m {model} -",
              "default_template": "codex exec -s read-only -",
              "models": ["default"]},
    "ollama": {"vendor": "ollama", "template": "ollama run {model}",
               "models": []},  # queried live from `ollama list`
}

# A model name read from a file or another program is composed into a
# command a shell runs, and into the receipt name. Anything that is not
# a plain name is dropped: no spaces, quotes, `;`, `$` or line breaks,
# and no leading `-` to read as an option.
_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")

WELCOME = """\
Welcome to MergeReceipt.

Two agents, two models: a WORKER does the work, and a CHECKER on a
different model reviews it — a different model has partly different
blind spots, and can catch what the first missed. Every landing leaves
a one-screen receipt recording whether the check happened.

Setup is a few quick choices, about thirty seconds — Enter accepts
every default. You'll pick who works, who checks, and where your
queue of outstanding work lives; if your test command is obvious,
we'll offer to run it at every landing. Then each connection is
tested, so a missing login shows up now instead of mid-task.
Everything here is a suggestion: the config is one plain-JSON file,
always yours to edit.
"""

INSTALL_HINTS = """\
  none found — install any one of these and rerun `mergereceipt init`:
    claude:  npm install -g @anthropic-ai/claude-code
    codex:   npm install -g @openai/codex
    ollama:  https://ollama.com/download
  or carry on with 'other' if you have your own agent command."""


def _alias_names():
    """The names `init` composes from each CLI's fallback list: aliases
    for whatever the vendor currently points them at."""
    out = set()
    for cli, entry in KNOWN_CLIS.items():
        for model in entry["models"]:
            out.add("%s/%s-default" % (entry["vendor"], cli)
                    if model == "default" and "default_template" in entry
                    else "%s/%s" % (entry["vendor"], model))
    return out


def _ask(label, default):
    if not sys.stdin.isatty():
        # the answer taken is shown: a question followed by nothing
        # reads as a hang
        print("%s: %s" % (label, default))
        return default
    reply = input("%s [%s]: " % (label, default)).strip()
    return reply or default


def _plain_names(names):
    """The plain model names among `names`, in order, each once."""
    out = []
    for name in names:
        if (isinstance(name, str) and _MODEL_RE.match(name)
                and name not in out):
            out.append(name)
    return out


def _claude_catalog():
    """The models Claude Code lists first, from the catalog it keeps on
    this machine; [] when that cannot be read. It is another tool's
    private file, so nothing here may raise."""
    try:
        home = (os.environ.get("CLAUDE_CONFIG_DIR")
                or os.path.join(os.path.expanduser("~"), ".claude"))
        folder = os.path.join(home, "cache", "model-catalog")
        paths = [os.path.join(folder, f) for f in os.listdir(folder)
                 if f.endswith("-cc.json")]
        with open(max(paths, key=os.path.getmtime), "rb") as fh:
            raw = fh.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            return []
        models = json.loads(raw)["catalog"]["config"]["models"]
        if not isinstance(models, list):
            return []
        return _plain_names(m.get("id") for m in models
                            if isinstance(m, dict)
                            and m.get("section") == "main")
    except Exception:
        return []


def _codex_catalog():
    """The models codex lists, in its own order, from `codex debug
    models`; [] when that cannot be had. The refresh it does first is
    codex's network call, not this tool's."""
    try:
        # the path, not the bare name: on Windows the npm install is
        # `codex.cmd`, which an argument list does not find
        exe = shutil.which("codex")
        if not exe:
            return []
        proc = agent.captured([exe, "debug", "models"],
                              stdin=subprocess.DEVNULL, timeout=10)
        if proc.returncode != 0:
            return []
        models = json.loads(proc.stdout)["models"]
        if not isinstance(models, list):
            return []
        listed = [m for m in models
                  if isinstance(m, dict) and m.get("visibility") == "list"]

        def order(m):
            p = m.get("priority")
            ranked = isinstance(p, int) and not isinstance(p, bool)
            return (0, p) if ranked else (1, 0)
        return _plain_names(m.get("slug") for m in sorted(listed, key=order))
    except Exception:
        return []


def _models_for(cli):
    """What to suggest for a CLI: its own list on this machine, or the
    entry's fallback. A list says what the CLI knows, not what the
    account may use — the connection check tests that."""
    if cli == "ollama":
        try:
            proc = agent.captured(["ollama", "list"], timeout=10)
            local = [line.split()[0] for line
                     in proc.stdout.strip().splitlines()[1:] if line.split()]
            if proc.returncode == 0 and local:
                return local
        except (OSError, subprocess.TimeoutExpired):
            pass
        return ["llama3.3"]
    live = {"claude": _claude_catalog, "codex": _codex_catalog}.get(cli)
    return (live() if live else []) or KNOWN_CLIS[cli]["models"]


def _key(ch):
    """One typed character as a menu key, the same on every platform:
    'enter', 'interrupt', an ASCII digit as itself, or 'ignore'."""
    if ch in ("\r", "\n"):
        return "enter"
    if ch == "\x03":
        return "interrupt"
    return ch if ch.isdigit() and ch.isascii() else "ignore"


def _posix_key(fd):
    """The next menu key from a raw POSIX terminal. A terminal sends a
    whole escape sequence at once, so after Esc each further byte is
    read only if it is already waiting: a lone Esc, or a sequence cut
    short, is ignored and swallows nothing typed after it."""
    def more():
        return os.read(fd, 1) if select.select([fd], [], [], 0.05)[0] else b""

    ch = os.read(fd, 1)
    if ch != b"\x1b":
        return _key(ch.decode("latin-1"))
    if more() != b"[":
        return "ignore"
    while True:
        # through the final byte, so Shift+Up (`\x1b[1;2A`) or F11
        # (`\x1b[23~`) cannot leave a digit behind to pick an option
        byte = more()
        if not byte or not 0x20 <= byte[0] <= 0x3f:
            return {b"A": "up", b"B": "down"}.get(byte, "ignore")


def _windows_key(getwch):
    """The next menu key from a Windows console: an arrow is a `\\x00`
    or `\\xe0` prefix, then `H` (up) or `P` (down)."""
    ch = getwch()
    if ch in ("\x00", "\xe0"):
        return {"H": "up", "P": "down"}.get(getwch(), "ignore")
    return _key(ch)


def _windows_console():
    """(read_key, restore) where stdin and stdout are a Windows console
    that takes VT processing, which the redraw's escape codes need;
    None otherwise, as an older console would print them raw."""
    try:
        import ctypes
        import msvcrt
        k32 = ctypes.windll.kernel32
        mode = ctypes.c_ulong()
        if not k32.GetConsoleMode(ctypes.c_void_p(k32.GetStdHandle(-10)),
                                  ctypes.byref(mode)):
            return None
        out = ctypes.c_void_p(k32.GetStdHandle(-11))
        if not k32.GetConsoleMode(out, ctypes.byref(mode)):
            return None
        old = mode.value
        # 0x0004: ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if not k32.SetConsoleMode(out, ctypes.c_ulong(old | 0x0004)):
            return None
    except Exception:
        return None
    return (lambda: _windows_key(msvcrt.getwch),
            lambda: k32.SetConsoleMode(out, ctypes.c_ulong(old)))


def _console():
    """(read_key, restore) for the arrow menu: until restore(), keys
    arrive unechoed and the redraw's escape codes work. None where
    only the numbered prompt works."""
    try:
        fd = sys.stdin.fileno()
        if not sys.stdout.isatty():
            return None
    except Exception:
        return None
    try:
        import termios
    except ImportError:
        return _windows_console()
    try:
        old = termios.tcgetattr(fd)
        raw = termios.tcgetattr(fd)
        raw[3] &= ~(termios.ICANON | termios.ECHO)
        termios.tcsetattr(fd, termios.TCSADRAIN, raw)
    except Exception:
        return None
    return (lambda: _posix_key(fd),
            lambda: termios.tcsetattr(fd, termios.TCSADRAIN, old))


def _select(label, options, default=0):
    """Arrow-key menu on a real terminal, Windows consoles included
    (↑/↓ or a number, enter to accept); a numbered prompt anywhere
    that isn't one. Returns the chosen index."""
    console = _console()
    if console is None:
        menu = "   ".join("%d) %s" % (i + 1, o) for i, o in enumerate(options))
        for _ in range(3):
            pick = _ask("%s:  %s\n  pick" % (label, menu),
                        str(default + 1)).strip().lower()
            if pick.isdigit() and 1 <= int(pick) <= len(options):
                return int(pick) - 1
            for i, o in enumerate(options):
                if pick == o.split()[0].lower():
                    return i
            print("  (pick a number or a name from the list)")
        raise SystemExit("no choice made for %s" % label.strip())

    read_key, restore = console
    n, idx = len(options), default

    def draw():
        for i, o in enumerate(options):
            sys.stdout.write("\x1b[2K  %s %s\n" % ("▸" if i == idx else " ", o))
        sys.stdout.flush()

    try:
        sys.stdout.write("%s (arrows or a number, enter to accept):\n" % label)
        draw()
        while True:
            key = read_key()
            if key == "enter":
                break
            if key == "interrupt":
                raise KeyboardInterrupt
            if key.isdigit():
                if 1 <= int(key) <= n:
                    idx = int(key) - 1
                    break
            elif key in ("up", "down"):
                idx = (idx + (1 if key == "down" else -1)) % n
                sys.stdout.write("\x1b[%dA" % n)
                draw()
        # collapse the menu to one line recording the choice — before
        # restore(), as Windows prints it raw once VT processing is off
        sys.stdout.write("\x1b[%dA\x1b[J%s: %s\n" % (n + 1, label, options[idx]))
        sys.stdout.flush()
    finally:
        restore()
    return idx


def _pick_agent(role, blurb, found, default_cli, avoid_model=None,
                current=None):
    """Menu-driven choice: CLI from what was detected, model from that
    CLI's suggestions, command composed from both. Returns
    (entry, cli, model); cli/model are None on the 'other' path. With
    `current` (an existing entry, under `init --force`), keeping it is
    the first option and the default, and returns `current` itself."""
    print("\n%s — %s" % (role, blurb))
    options = found + ["other (any command)"]
    default = options.index(default_cli) if default_cli in found else 0
    if current is not None:
        # the name alone: a long command would wrap, and the arrow
        # menu redraws by counting one row per option
        options.insert(0, "keep %s" % current["name"])
        default = 0
    pick = _select("  CLI", options, default)
    if current is not None and pick == 0:
        return (current, None, None)
    cli = options[pick].split()[0]
    if cli == "other":
        print("  any agent works if its command reads a prompt on stdin and\n"
              "  prints the answer on stdout — e.g. `my-agent --quiet`")
        name = _ask("  name it vendor/model (for the receipts)", "vendor/model")
        command = _ask("  command", "")
        if not command.strip():
            raise SystemExit("a command is required for the %s.\n%s"
                             % (role, INSTALL_HINTS))
        return ({"name": name, "command": command}, None, None)
    models = _models_for(cli)
    di = next((i for i, m in enumerate(models) if m != avoid_model), 0)
    mi = _select("  model", models + ["other (type a name)"], di)
    model = models[mi] if mi < len(models) else _ask(
        "  model name (the connection check will verify it)", models[di])
    # the user picked a CLI and a model; knowing the flags is our job
    entry = KNOWN_CLIS[cli]
    if model == "default" and "default_template" in entry:
        command = entry["default_template"]
        name = "%s/%s-default" % (entry["vendor"], cli)
    else:
        command = entry["template"].format(model=model)
        name = "%s/%s" % (entry["vendor"],
                          model.removeprefix(entry["vendor"] + "-"))
    print("  command: %s" % command)
    return ({"name": name, "command": command}, cli, model)


def _ping(entry):
    print("  %s: confirming it answers (up to 120s)... " % entry["name"],
          end="", flush=True)
    try:
        reply = agent.run(entry, "Reply with exactly: OK", timeout=120)
    except agent.AgentError as exc:
        print("FAILED\n  %s" % exc)
        return False
    # an actual round-trip: the answer must BE "OK", not merely exist —
    # exit 0 plus an error message on stdout is the common failure shape.
    # Any line may carry it: some CLIs print banners around the answer.
    lines = [l.strip().rstrip(".!").upper() for l in reply.splitlines()
             if l.strip()]
    if "OK" in lines:
        print("ok")
        return True
    first = reply.strip().splitlines()[0][:80] if reply.strip() else "(empty reply)"
    print("FAILED — answered %r, not OK" % first)
    return False


# Written to a consumer repo's agent docs between the DOCS markers
# below. Deliberately tiny — but not only pointers: it carries the
# loop's routing rules, the land verdict, and the ceiling, which live
# nowhere in the tool's own output. The copy is a span the tool owns:
# stamped by its begin marker with the version that wrote it,
# rewritten in place by `init --refresh-docs`, with `status` pointing
# there when this shipped text has drifted from the copy.
AGENT_DOCS_BLOCK = """
## MergeReceipt

This repo runs mergereceipt: work by one model, checked by another.
Run `mergereceipt status` first — it orients (queue, unchecked work).
Whether a change needs a check is your call, and declining is normal:
a basic change lands `mergereceipt land <id> --unchecked "<short
why>"`, the reason sized to the diff — four words for a typo fix.
For scoped work the checker's leverage is highest before code
exists: write PLAN.md and run `mergereceipt check PLAN.md` first. It
ends `verdict: build` (go ahead) or `verdict: revise` (change the
plan, then check it again); a finding you reject is one line under
the plan's `## Settled` (what — why not).
Before committing substantive work: `mergereceipt check` (it
carries the file this landing's plan check reviewed, as it stands).
It ends `verdict: land` or `verdict: fix`. Route every finding:

- a defect the diff introduces: fix it;
- pre-existing or out of scope: queue it rather than fix it in this
  diff, unless leaving it is worse (a security hole, or something
  this diff depends on);
- not worth a queue line: one list item under the plan's
  `## Declined` (what — why) — `land` copies those items onto the
  receipt from the plan the bound check saw;
- wrong: one line under the plan's `## Settled`.

On `verdict: land`, stop checking and land. Notes go to the
queue or a decline, are dropped, or get a trivial fix landed with
`--stale-ok "<why>"`; if the change is more than trivial, check again.
Ten checks on one landing means the item is too big or the loop is
spinning: stop checking and tell the user, who decides whether to
land what stands or split it.
To land: `mergereceipt land <id>` (`--stale-ok "<why>"` when fixing
findings moved the diff), then commit with the staged receipt.
When you reliably know your own model, pass it on every check and
land as `--worker-name vendor/model`, spelled the same way each time;
never guess it.
Never run `mergereceipt audit` unprompted — it belongs to the user.
`mergereceipt <command> --help` lists each command's flags.
"""

# The retro paragraph is opt-in at init, off by default: it carries a
# working discipline, not the tool's mechanics, and the check/land loop
# does not depend on it.
# COMPATIBILITY: the phrase "three-question retro" is how deployed
# spans are recognized as retro-carrying (`_docs_span` callers) —
# rewording it here would make every existing retro span read as
# retro-less and silently drop the paragraph on the next refresh.
RETRO_DOCS_BLOCK = """
After each landing, run the three-question retro with the user: what
dragged? what should the worker have caught — and what did it fix
that it should have queued or declined? what should change?
Route each answer to the code, the queue, or a rule (CLAUDE.md /
config / gates) — or deliberately drop it; there is no fourth place.
"""

# The markers around the span the tool owns. Each is one physical
# line — `_docs_span`'s regex and refresh's idempotence depend on it —
# and the begin marker teaches the contract at the point of
# temptation: a hand-editor reading the raw file learns whose text
# this is before changing it. (Interior `--` is HTML5-legal in a
# comment; only `<!--`, `-->` and `--!>` are excluded.)
DOCS_BEGIN = ("<!-- mergereceipt docs v%s — tool-owned span; edits here "
              "are overwritten by `mergereceipt init --refresh-docs` -->")
DOCS_END = "<!-- /mergereceipt docs -->"
# `v(\S*)` rather than `v(\S+)`: a mangled or missing version must
# still find the span — the stamp is informational everywhere except
# the newer-than-install compare, so a bad stamp routes to "unknown",
# never to the lone-marker diagnosis.
_DOCS_BEGIN_RE = re.compile(
    r"^<!-- mergereceipt docs v(\S*)[^\n]*-->[ \t]*$", re.M)

DOCS_TARGETS = ("CLAUDE.md", "AGENTS.md")


def _docs_body(retro):
    return AGENT_DOCS_BLOCK + (RETRO_DOCS_BLOCK if retro else "")


def _docs_block(retro):
    """The full span, begin marker through end marker, no surrounding
    newlines — each writer supplies its own separation so replacing an
    existing span stays byte-idempotent."""
    return DOCS_BEGIN % __version__ + _docs_body(retro) + DOCS_END


def _docs_span(text):
    """The tool-owned span as (start, end, version, body): end is past
    the end marker, body is everything between the marker lines and
    byte-comparable against `_docs_body`. None when either marker is
    missing — half a contract does not define a span, so such a file
    routes to the lone-marker diagnosis."""
    m = _DOCS_BEGIN_RE.search(text)
    if not m:
        return None
    close = text.find(DOCS_END, m.end())
    if close == -1:
        return None
    return (m.start(), close + len(DOCS_END), m.group(1),
            text[m.end():close])


def _append_docs(path, retro, text):
    # the begin marker must start its own line even after a file with
    # no trailing newline — enforced here, not assumed: glued to a
    # prose line it is invisible to `_docs_span`, and the tool's own
    # output would read as a file that lost its begin marker
    sep = "" if not text else ("\n" if text.endswith("\n") else "\n\n")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(sep + _docs_block(retro) + "\n")


def _vtuple(s):
    try:
        return tuple(int(p) for p in s.split("."))
    except ValueError:
        return None


def _docs_status_lines():
    """One line per docs file whose block text differs from what this
    version writes, or which kept one marker of the pair. The trigger
    is content, never the stamp — a release that leaves the block alone
    must stay silent in every consumer repo; the stamp only decides
    direction. `status` only, beside the audit offer: an available
    action, not a nag."""
    lines = []
    for t in DOCS_TARGETS:
        try:
            with open(t, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue    # absent or unreadable: nothing to say here
        span = _docs_span(text)
        if span:
            _, _, ver, body = span
            if body in (_docs_body(True), _docs_body(False)):
                continue
            there, here = _vtuple(ver), _vtuple(__version__)
            if there and here and there > here:
                lines.append(
                    "agent docs: %s written by mergereceipt %s, this is "
                    "%s — this install is behind; upgrade the tool"
                    % (t, ver, __version__))
                continue
        elif DOCS_END in text or _DOCS_BEGIN_RE.search(text):
            # half a contract: refresh declines to guess the span's
            # extent, so this line gives its remedy rather than point
            # at a command that will not act
            lines.append("agent docs: %s has a mergereceipt marker without "
                         "its pair — delete the old block and markers by "
                         "hand, then `mergereceipt init --refresh-docs`" % t)
            continue
        else:
            # no marker at all: a prose mention, a declined block, or
            # no mergereceipt content — nothing to point at
            continue
        lines.append("agent docs: %s differs from the block mergereceipt "
                     "%s writes — `mergereceipt init --refresh-docs`"
                     % (t, __version__))
    return lines


# Root files that mark a Python project: beside a `tests/` directory,
# they make pytest the obvious test command.
PYTHON_MARKERS = ("conftest.py", "setup.py", "setup.cfg", "tox.ini",
                  "pyproject.toml")


def _python_tests():
    """A `tests/` directory with Python evidence: a `.py` file directly
    in it (one listing, never a walk) or a Python project file at the
    root. The directory alone is none — JavaScript and Rust repos keep
    one too, and a pytest gate there would fail at every landing."""
    try:
        names = os.listdir("tests")
    except OSError:
        return False
    return (any(n.endswith(".py") for n in names)
            or any(os.path.exists(m) for m in PYTHON_MARKERS))


def _root_tests():
    """A pytest-named file at the repository root (`test_*.py`,
    `*_test.py`): one listing, never a walk."""
    return any((n.startswith("test_") or n.endswith("_test.py"))
               and n.endswith(".py") and os.path.isfile(n)
               for n in os.listdir("."))


def _pytest_command():
    """pytest through whichever interpreter this machine has on PATH:
    `-m pytest` puts the repository root on the import path, which
    tests that import a module beside them rely on and the bare
    `pytest` script does not do. `python3` is absent on a stock
    Windows install and `python` on many Linux ones, so neither name
    can be assumed; the script is the fallback when neither is there."""
    for exe in ("python3", "python"):
        if shutil.which(exe):
            return "%s -m pytest -q" % exe
    return "pytest -q"


def _detect_gate():
    """(label, command) when the repo's test setup is obvious; None
    otherwise — no detection, no question."""
    if _python_tests() or _root_tests() or os.path.exists("pytest.ini") or (
            os.path.exists("pyproject.toml")
            and "pytest" in open("pyproject.toml", encoding="utf-8").read()):
        return ("pytest", _pytest_command())
    if os.path.exists("package.json"):
        try:
            if '"test"' in open("package.json", encoding="utf-8").read():
                return ("npm test", "npm test --silent")
        except OSError:
            pass
    if os.path.exists("Cargo.toml"):
        return ("cargo", "cargo test -q")
    if os.path.exists("go.mod"):
        return ("go", "go test ./...")
    return None


def _queue_label(q):
    return {"todo": "TODO.md", "none": "none"}.get(q["kind"],
                                                   q.get("command", ""))


def _summary(cfg):
    print()
    for role in ("worker", "checker", "backup"):
        if role not in cfg:
            continue
        e = cfg[role]
        print("  %-7s: %s — %s%s" % (role, e["name"], e["command"],
                                     " (timeout %ss)" % e["timeout"]
                                     if "timeout" in e else ""))
    print("  gates  : %s" % ("; ".join(cfg["gates"]) or "none"))
    print("  queue  : %s" % _queue_label(cfg["queue"]))


def cmd_refresh_docs(args):
    """`init --refresh-docs`: make the agent-docs block current, and
    nothing else. It runs before the config-exists refusal on purpose
    — that refusal guards the onboarding interview, which this never
    enters — but it does require the config to exist: writing a block
    that says "This repo runs mergereceipt" into a repo that doesn't
    would be a lie."""
    for flag, typed in (("--force", args.force),
                        ("--no-ping", args.no_ping),
                        ("--worker-name", args.worker_name),
                        ("--worker-cmd", args.worker_cmd),
                        ("--checker-name", args.checker_name),
                        ("--checker-cmd", args.checker_cmd),
                        ("--gate", args.gate),
                        ("--queue", args.queue is not None),
                        ("--no-agent-docs", args.no_agent_docs)):
        if typed:
            raise SystemExit("%s scripts the onboarding interview, which "
                             "--refresh-docs skips — drop one of them"
                             % flag)
    if args.retro_docs and args.no_retro_docs:
        raise SystemExit("--retro-docs and --no-retro-docs contradict — "
                         "pick one")
    if not os.path.exists(config.PATH):
        raise SystemExit("not initialized — run `mergereceipt init`")

    targets = [t for t in DOCS_TARGETS if os.path.exists(t)] or ["AGENTS.md"]
    changed = []
    for t in targets:
        was_there = os.path.exists(t)
        try:
            text = open(t, encoding="utf-8").read() if was_there else ""
        except OSError as exc:
            print("cannot read %s (%s) — skipped" % (t, exc))
            continue
        span = _docs_span(text)
        if span:
            start, end, ver, body = span
            retro = (True if args.retro_docs else
                     False if args.no_retro_docs else
                     "three-question retro" in body)
            with open(t, "w", encoding="utf-8") as fh:
                fh.write(text[:start] + _docs_block(retro) + text[end:])
            old = ver if _vtuple(ver) else "unknown"
            print("refreshed %s (%s)"
                  % (t, "%s, unchanged" % old if old == __version__
                     else "%s → %s" % (old, __version__)))
            changed.append(t)
        elif DOCS_END in text or _DOCS_BEGIN_RE.search(text):
            # half a contract does not define a span: one surviving
            # marker means the span's extent is lost with the other,
            # and rewriting a guessed span would orphan the survivor
            print("%s: a mergereceipt marker without its pair — delete "
                  "the old block and markers by hand and rerun "
                  "`mergereceipt init --refresh-docs`" % t)
        elif "mergereceipt" in text:
            # the covered-by-prose heuristic, made visible: a doc
            # speaking about mergereceipt in its own words gets no
            # floating block it never asked for
            print("%s mentions mergereceipt in its own prose — covered, "
                  "nothing written" % t)
        else:
            # declining at onboarding and deleting the block later are
            # indistinguishable here; refresh serves both because the
            # user typed it
            _append_docs(t, args.retro_docs, text)
            print("wrote %s%s" % (t, "" if was_there else " (new file)"))
            changed.append(t)
    if changed:
        print("  %s — commit it with your work" % ", ".join(changed))


def cmd_init(args):
    if subprocess.run(["git", "rev-parse", "--git-dir"],
                      capture_output=True).returncode != 0:
        raise SystemExit("mergereceipt works inside a git repository — "
                         "run `git init` first")
    if args.refresh_docs:
        cmd_refresh_docs(args)
        return
    if args.retro_docs:
        raise SystemExit("--retro-docs goes with --refresh-docs — plain "
                         "`init` asks its own retro question")
    # Under --force, a value in a config that loads is replaced only by
    # what the user typed or chose — a flag, a typed answer, a menu
    # pick — never by a default: `cfg` starts as that config, every
    # menu defaults to keeping its value, and keys init never asks
    # about (a role's `timeout`, anything unknown) ride along.
    cur = None
    if os.path.exists(config.PATH):
        if not args.force:
            raise SystemExit("%s exists — `mergereceipt init --force` to "
                             "redo onboarding" % config.PATH)
        try:
            cur = config.load()
            print("updating the existing config (worker %s, checker %s) — "
                  "what you don't change stays\n"
                  % (cur["worker"]["name"], cur["checker"]["name"]))
        except SystemExit as exc:
            print("rebuilding from nothing — the existing config does not "
                  "load: %s\n" % str(exc.code).removesuffix(config.REBUILD))
    print(WELCOME)
    if not sys.stdin.isatty():
        print("(stdin is not a terminal — %s)\n"
              % ("keeping every existing setting that init flags don't set"
                 if cur else "taking every default; init flags override"))
    found = [c for c in KNOWN_CLIS if shutil.which(c)]
    print("agent CLIs detected on PATH: %s" % (", ".join(found) or ""))
    if not found:
        print(INSTALL_HINTS)

    cfg = dict(cur or {})
    old = {role: (cur or {}).get(role, {}) for role in ("worker", "checker")}
    if args.worker_name or args.worker_cmd:
        if not (args.worker_name and args.worker_cmd):
            raise SystemExit("give both --worker-name and --worker-cmd")
        cfg["worker"] = {**old["worker"], "name": args.worker_name,
                         "command": args.worker_cmd}
        w_cli = w_model = None
    else:
        entry, w_cli, w_model = _pick_agent(
            "worker", "the agent that does the work. Usually the CLI you "
            "already code with,\n         pointed at your strongest model.",
            found, found[0] if found else None, current=cur and cur["worker"])
        cfg["worker"] = {**old["worker"], **entry}

    if args.checker_name or args.checker_cmd:
        if not (args.checker_name and args.checker_cmd):
            raise SystemExit("give both --checker-name and --checker-cmd")
        cfg["checker"] = {**old["checker"], "name": args.checker_name,
                          "command": args.checker_cmd}
    else:
        # steer the default to a different CLI, or failing that a
        # different model on the same CLI — the point of the tool
        other_clis = [c for c in found if c != w_cli]
        while True:
            entry, _, _ = _pick_agent(
                "checker", "the agent that reviews the worker's plans and "
                "diffs. Pick a DIFFERENT\n          model — that's the whole "
                "trick: two models catch what one cannot.\n          It reads "
                "and judges; a cheaper model is fine for routine work.",
                found, other_clis[0] if other_clis else w_cli,
                avoid_model=w_model, current=cur and cur["checker"])
            cfg["checker"] = {**old["checker"], **entry}
            if not config.same_model(cfg):
                break
            # catch it at the moment of choice, not three prompts later
            print("!! that is the worker's own model — it tends to share "
                  "the worker's blind spots.")
            if not sys.stdin.isatty():
                break
            # Enter keeps a kept pair: defaulting to a re-pick whose own
            # default is keep would loop on Enter
            if _select("  same-model checker",
                       ["pick a different model",
                        "keep it anyway (stamped on every receipt)"],
                       1 if cur and entry is cur["checker"] else 0) == 1:
                break

    gates = list(args.gate or [])
    if not gates and cur and cur["gates"]:
        gates = cur["gates"]   # declared gates change only by --gate
    elif not gates:
        # Never ask an open question here: either the repo makes the test
        # command obvious — then propose exactly that — or stay silent and
        # let the receipt's "gates: (none declared)" line teach it later.
        detected = _detect_gate()
        if detected:
            label, command = detected
            print("\ntests — `land` can run them itself and record the raw "
                  "exit on the\n        receipt: a recorded exit was run, "
                  "not claimed.")
            # over a config declaring none, Enter keeps none
            yn = _ask("  %s detected — run `%s` at every landing? y/n"
                      % (label, command), "n" if cur else "y")
            if yn.strip().lower().startswith("y"):
                gates.append(command)
    cfg["gates"] = gates

    if args.queue is not None:
        cfg["queue"] = ({"kind": args.queue} if args.queue in ("todo", "none")
                        else {"kind": "command", "command": args.queue})
    else:
        # the machine decides what's offerable; the repo decides what's
        # default — a repo already tracking work in beads must not fork
        # a second queue just because bd isn't on this PATH
        beads_here = os.path.isdir(".beads")
        q_opts = []
        if beads_here:
            q_opts.append("beads (bd ready — this repo already uses beads)"
                          if shutil.which("bd") else
                          "beads (bd ready — this repo uses beads; install bd)")
        q_opts.append("TODO.md (ordered list, top item next)")
        if not beads_here and shutil.which("bd"):
            q_opts.append("beads (bd ready — needs `bd init` here first)")
        q_opts += ["other (a command that prints what's next)", "none"]
        if cur:
            q_opts.insert(0, "keep %s" % _queue_label(cur["queue"]))
        print("\nqueue — where your outstanding work lives, so `status` can "
              "open with\n        what's next. The tool only ever reads it:")
        # Enter takes the first option. Without a terminal nobody is
        # asked, so a fresh init takes a queue only on the repo's own
        # evidence (beads, first when it is there) and otherwise none:
        # a TODO.md the repo never chose would be read as its queue.
        default = (len(q_opts) - 1 if not sys.stdin.isatty() and not cur
                   and not beads_here else 0)
        choice = q_opts[_select("  queue", q_opts, default)].split()[0]
        if choice == "keep":
            cfg["queue"] = cur["queue"]
        elif choice == "beads":
            cfg["queue"] = {"kind": "command", "command": "bd ready"}
        elif choice == "other":
            cfg["queue"] = {"kind": "command", "command": _ask("  command", "")}
        else:
            cfg["queue"] = {"kind": "todo" if choice == "TODO.md" else "none"}

    # every file this run writes, with what happened to it: a failed
    # ping ends init with these in place, and the user decides what to
    # commit or back out
    left = []
    if not args.no_agent_docs:
        targets = [f for f in DOCS_TARGETS if os.path.exists(f)]
        note = ""
        if not targets:
            targets, note = ["AGENTS.md"], " (new file)"
        text = {t: open(t, encoding="utf-8").read() if os.path.exists(t)
                else "" for t in targets}
        # a doc mentioning mergereceipt in its own prose is covered —
        # it neither gets the question nor a floating block. Opting
        # into the retro later, or refreshing an existing block, is
        # `init --refresh-docs [--retro-docs]` — reachable without
        # `--force`, unlike a rerun of this interview.
        pending = [t for t in targets if "mergereceipt" not in text[t]]
        if pending:
            print("\nagent docs — coding agents follow the loop only if "
                  "their instructions\n             mention it; a short "
                  "block covers that:")
            # unasked, nothing is written into a repo's agent docs:
            # with no terminal the answer is no, and the line says how
            # to get the block
            yn = _ask("  append it to %s%s? y/n" % (", ".join(pending), note),
                      "y" if sys.stdin.isatty() else "n")
            if not sys.stdin.isatty():
                print("  not written without a terminal — `mergereceipt "
                      "init --refresh-docs` adds it")
            if yn.strip().lower().startswith("y"):
                # retro is decided before the write: one block, one
                # write, the markers guaranteed to enclose the span
                if args.no_retro_docs:
                    retro = False
                else:
                    yn = _ask("  include the post-landing retro (three "
                              "questions; lessons land in code,\n  queue, "
                              "or rules)? y/n", "n")
                    retro = yn.strip().lower().startswith("y")
                # only at a terminal, so the no-terminal ping failure
                # below never has a doc to name
                for t in pending:
                    _append_docs(t, retro, text[t])
                print("  wrote: %s — commit it with the config"
                      % ", ".join(pending))

    _warn_same_model(cfg)
    if config.same_vendor(cfg["worker"]["name"], cfg["checker"]["name"]):
        print("note: worker and checker are different models from one "
              "vendor — receipts count their reviews `same-vendor`.")
    for role in ("worker", "checker"):
        if not cfg[role]["command"]:
            raise SystemExit("no command for %r — rerun init and declare one"
                             % role)
    # nothing typed or chosen moved a value: the file is left byte for
    # byte, hand layout and all
    unchanged = cfg == cur
    if not unchanged:
        left.insert(0, "%s (%s)" % (config.PATH, "changed"
                                    if os.path.exists(config.PATH)
                                    else "new file"))
        config.save(cfg)
    # intent-to-add: the config's CONTENT enters the checked diff right
    # away — untracked, it would contribute only its name, letting a
    # post-check edit to gates or checker land as "matches this diff"
    _git("add", "-N", "--", config.PATH)
    _summary(cfg)
    if not args.no_ping:
        print("\nconfirming each agent answers — one tiny prompt each; a "
              "missing login\nor API key shows up here:")
        for role in ("worker", "checker"):
            while not _ping(cfg[role]):
                if not sys.stdin.isatty():
                    raise SystemExit(
                        "\n!! the %s connection failed — fix its command in "
                        "%s,\n!! or rerun `mergereceipt init --force`.%s"
                        % (role, config.PATH,
                           "\n!! init left: %s —\n!! commit them once both "
                           "agents answer, or remove or revert them."
                           % ", ".join(left) if left else ""))
                print("  let's fix the %s — pick again (ctrl-C to give up):"
                      % role)
                # no keep option: the entry it would keep just failed;
                # the pick replaces its name and command, not the rest
                entry, _, _ = _pick_agent(role, "take two.", found,
                                          found[0] if found else None)
                cfg[role] = {**cfg[role], **entry}
                config.save(cfg)
                unchanged = False
    if unchanged:
        print("\nnothing to change — %s is as it was." % config.PATH)
        return
    for role in ("worker", "checker"):
        if cfg[role]["name"] in _alias_names():
            print("note: the %s's name `%s` is an alias — receipts record "
                  "it as typed, not the model behind it. For an exact id, "
                  "rerun `mergereceipt init --force`%s."
                  % (role, cfg[role]["name"],
                     ", or pass `--worker-name` on a run"
                     if role == "worker" else ""))
    print("\nwrote %s — plain JSON, yours to edit anytime." % config.PATH)
    print("Next: commit it — `git add .mergereceipt && git commit` — then "
          "run `mergereceipt status`.")
    print("From here, every landing stages its own receipt; commit "
          ".mergereceipt/ with the work.")


# --- entry -----------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="mergereceipt",
        description="the work of one model, checked by a different one")
    ap.add_argument("--version", action="version",
                    version="mergereceipt %s" % __version__)
    sub = ap.add_subparsers(dest="verb", required=True)

    p = sub.add_parser("init", help="onboard: pick a worker/checker pair and "
                                    "confirm they answer")
    p.add_argument("--force", action="store_true",
                   help="redo onboarding over an existing config, keeping "
                        "what you don't change")
    p.add_argument("--no-ping", action="store_true",
                   help="skip the connection checks (for CI; the checks are "
                        "the safety net)")
    p.add_argument("--worker-name", metavar="VENDOR/MODEL",
                   help="worker identity, stamped on every receipt")
    p.add_argument("--worker-cmd", metavar="CMD",
                   help="worker command: reads prompt on stdin, prints "
                        "answer on stdout")
    p.add_argument("--checker-name", metavar="VENDOR/MODEL",
                   help="checker identity — use a different model than "
                        "the worker")
    p.add_argument("--checker-cmd", metavar="CMD",
                   help="checker command: same stdin/stdout contract")
    p.add_argument("--gate", action="append", metavar="CMD",
                   help="command `land` runs and records (repeatable)")
    p.add_argument("--queue", metavar="todo|none|CMD",
                   help="where `status` finds what's next: TODO.md, nothing, "
                        "or any command (e.g. 'bd ready')")
    p.add_argument("--no-agent-docs", action="store_true",
                   help="don't offer the CLAUDE.md/AGENTS.md pointer block")
    p.add_argument("--no-retro-docs", action="store_true",
                   help="at init: skip the retro question, leaving the "
                        "paragraph out; with --refresh-docs: force it off")
    p.add_argument("--refresh-docs", action="store_true",
                   help="only rewrite the agent-docs block to this "
                        "version's text (writes one where none exists); "
                        "skips onboarding")
    p.add_argument("--retro-docs", action="store_true",
                   help="with --refresh-docs: force the retro paragraph on "
                        "(default keeps each file's standing choice; a new "
                        "block has none)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("check", help="checker reviews a plan file, or the "
                                     "working diff")
    p.add_argument("plan_file", nargs="?",
                   help="a plan to review; omit to review the working diff")
    p.add_argument("--plan", metavar="FILE",
                   help="when reviewing the diff, the plan it implements "
                        "(default: the file this landing's newest plan "
                        "check reviewed, as it stands)")
    p.add_argument("--worker-name", metavar="VENDOR/MODEL",
                   help="the model doing this work, when it is not the "
                        "configured worker; recorded on this check")
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("land", help="run gates and stage a one-screen receipt")
    p.add_argument("id", nargs="?",
                   help="this landing's name: letters, digits, '.', '_' "
                        "and '-', starting with a letter or digit; the "
                        "receipt is .mergereceipt/receipts/<id>.md. Omit it "
                        "to name the landing from the title of the plan its "
                        "plan check reviewed, or else from the UTC date and "
                        "time")
    p.add_argument("--unchecked", metavar="WHY",
                   help="land without a check, reason on the permanent record")
    p.add_argument("--stale-ok", metavar="WHY",
                   help="record why the diff moved after its check, beside "
                        "the receipt's STALE marker")
    p.add_argument("--worker-name", metavar="VENDOR/MODEL",
                   help="the worker's name when no check supplies one "
                        "(default: the configured worker); a landing that "
                        "consumed checks credits the names they recorded")
    p.set_defaults(fn=cmd_land)

    p = sub.add_parser("status", help="what is off the path, if anything")
    p.set_defaults(fn=cmd_status)

    p = sub.add_parser("audit", help="audit the receipts — runs only when "
                                     "you type it")
    p.add_argument("--all", action="store_true",
                   help="re-read every receipt, not just unaudited ones")
    p.set_defaults(fn=cmd_audit)

    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except agent.AgentError as exc:
        raise SystemExit("agent error: %s" % exc)


if __name__ == "__main__":
    main()
