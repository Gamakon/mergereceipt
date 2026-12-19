# MergeReceipt

One observation, made cheap to act on: **a model reviewing its own
work tends to share its own blind spots; a different model brings
partly different ones, so a second look from another model can catch
things the first would miss.** MergeReceipt is the minimal harness
for that. A worker agent does the work; a checker agent on a different
model reviews the plan and the diff; every landing leaves a one-screen
receipt saying whether that happened. It is an extra check, not a
guarantee, and it does not replace your tests.

It is deliberately small, and how much of it a change needs is the
worker's call: the checker's leverage is highest on a plan, before
code exists; a substantive diff gets a check; a basic change lands
with a short reason and no check at all — a normal landing, not an
exception. What is never quiet is the record: every landing says what
reviewed it, or why nothing did, and pointing the checker at the
worker's own model is recorded too — with your reason or without one.

## Install

Stdlib-only Python, 3.10+, and git 2.31+ (the release that added
`git --config-env`, which the diff digest uses; exercised here on
2.32.7, and an older git fails loudly rather than silently). No runtime
dependency; the tool itself never touches the network — your agent
commands do.

```
pipx install mergereceipt
# or: pip install mergereceipt
cd your-repo
mergereceipt init
```

For the unreleased tip, install from the repo:
`pipx install git+https://github.com/Gamakon/mergereceipt.git`.

`init` is the onboarding: it detects agent CLIs on your PATH (claude,
codex, ollama), walks you through picking a worker/checker
pair on **different models** — arrow-key menus on a real terminal,
Windows consoles too, numbered prompts anywhere else — composes each
CLI's command for you, confirms each connection actually answers, and
writes `.mergereceipt/config.json`. An "other" option is always on
the menu for any CLI it doesn't know, and every suggestion is
overridable — the config is yours.

`init --force` redoes it over an existing config and changes only
what you set: without a terminal, only its flags change anything; at a
terminal, every menu defaults to keeping the current value; a role's
`timeout` and keys init never asks about stay. A config that does not
load is rebuilt from nothing.

Any agent CLI works, detected or not. The whole contract is:

> the command reads its prompt on stdin and prints its answer on stdout.

The prompt is written as UTF-8. The answer is read as UTF-8, or in
your locale's encoding when it is not valid UTF-8.

```json
{
  "worker":  {"name": "claude/opus-5-5",
              "command": "claude -p --model claude-opus-5-5"},
  "checker": {"name": "openai/codex-default",
              "command": "codex exec -s read-only -"},
  "gates": ["python3 -m pytest -q"],
  "queue": {"kind": "todo"}
}
```

Either agent entry may also carry `"timeout"`, the seconds one call may
take before it is abandoned; omitted, it is 3600. Raise it if your
checker reviews large diffs — the failure is asymmetric, since a check
that runs long and returns findings is worth more than one that returns
nothing, and nothing blocks on it. A timeout is retried once, and each
aborted attempt leaves a `<stamp>.timeout.md` stub beside the checks —
on the record, never a review that could bind a diff. A timed-out
call is ended together with the processes under it; if that cannot be
established, `check` says so and does not retry. A process that
detached itself from the command is beyond that reach. `check` prints
its budget as it starts, so a wrapper with its own foreground cap knows
to background it.

An optional `"backup"` entry, the same shape as the checker's (`name`,
`command`, optional `timeout`), is the agent `check` and `audit` call
when the checker cannot answer: a usage-limit window, a CLI that is
not installed, a timeout (in `check`, after its one retry; `audit`
does not retry), or — in `check` — a reply with no verdict line. A
`!!` line says so as it happens, the failed call leaves a
`<stamp>.unavailable.md` stub (or the `.noverdict.md` one) that binds
nothing, and the check record names the backup as its checker, so the
receipt's `checker:` line and `models:` counts describe the model that
actually reviewed. Pick one on a different model than the worker: the
receipt counts a backup that matches the worker `same-model`, as it
does a checker. A checker whose processes could not be ended gets no
backup beside it. Without a backup entry, a checker that cannot answer
stops the check, as before.

```json
  "backup":  {"name": "claude/fable-5-2",
              "command": "claude -p --model claude-fable-5-2"}
```

A `{session}` in a command is replaced per call with a throwaway name
(as in `--session-id {session}`). An unknown key is ignored.

Model suggestions come from each CLI on this machine: ollama's
installed models, codex's catalog (`codex debug models`) and the
catalog Claude Code keeps. Where one cannot be read, the suggestions
are the CLI's own aliases for its latest models (claude) or its
default model (codex). A list says what the CLI knows, not what your
account may use — the connection check is the test of that: whatever
you pick is verified by an actual round-trip, and any model name can
be typed in. The trailing `-` makes codex read its prompt on stdin. A
command that passes the prompt as an argument through `"$(cat)"` is
capped by Linux at 128 KB, and `check` names that ceiling if your
config carries one. A checker sandboxed
read-only reviews statically: it reads the diff and the tree, and
when it cannot run your tests its record says so. Tests run in the
gates, not in the check.

`name` is self-declared — the tool never guesses what a command runs;
it records your claim and holds you to it in the receipt. One thing it
does read off the claim: the leading word before `/` or `-` is taken as
the vendor, so a worker `claude/opus-5-5` checked by `claude-fable-5-1`
— a different model, and the pair a Codex outage tends to produce — is
counted `same-vendor` on the receipt beside `different-model`. A rule on
the string you typed, nothing more.

The configured worker is a default. When the model doing the work is
another one — a session on a different model, a config shared by
people with different agents — say so for that run:
`mergereceipt check --worker-name vendor/model`. The check record
carries that name, and the receipt takes its `worker:` line from the
checks a landing consumed. `land --worker-name` names the worker only
when no check supplies one (an unchecked landing); it does not rename
checks already recorded. Spell a model the same way every time: the
same-model and same-vendor counts compare the names as typed. Nothing
is written to the config.

## The loop

```
mergereceipt check PLAN.md     checker reviews the plan before work starts
<work>
mergereceipt check             checker reviews the working diff
                               (against the plan your plan check reviewed)
<fix what it found>
mergereceipt land [<id>]       runs your gates, stages a one-screen receipt
git add <your changes>         `land` stages the records, not your work
git commit                     the receipt lands with the work
```

`check` records the checker's findings verbatim under
`.mergereceipt/checks/`, bound to a digest of the exact diff it saw.
`land` compares that digest to what is actually landing:

- **matches** — the receipt says so; done.
- **diff changed after the check** — landed, with a stale warning on
  the receipt; `land <id> --stale-ok "fixed what it found"` records
  why beside the marker, since fixing a check's findings is exactly
  what moves the digest.
- **no check since the last landing** — refused, unless the receipt
  says why: `land <id> --unchecked "doc typo, 13 lines"`. Whether a
  change needs a check is the worker's call, and declining one for a
  basic change is the loop working, not a deviation — the reason is
  sized to the diff, not to the record: for a four-word doc fix, four
  words is a complete reason. A plan document its plan checks already
  reviewed lands this way, its reason naming their stamps; so does
  bulk generated output, its reason naming what generated it. `status`
  shows a count of unchecked landings; the reasons live on the
  receipts, and the audit — when you run it — judges proportionality,
  not length. A refusal is a stop: a commit made past one carries no
  receipt at all, and `status` names such commits since the last
  landing.
- **a record that cannot be read** — a check, receipt or audit note
  that is there but will not open or read (permissions, a lock, a
  failing drive): refused, naming the file, because it may be the
  newest check and nothing falls back to an older one. Fix it and run
  the command again. If it can't be fixed, the refusal names the way
  through: a fresh `check` binds before the bad record is reached,
  `land <id> --unchecked "<why>"` lands citing no check, and a receipt
  or note comes back from git — the refusal prints the `git restore`
  that does it. `status` prints the
  same lines and carries on. An entry that is not a regular file — a
  link, pipe or folder — or a file that reads but is not a record is
  skipped instead, named, and counted malformed.

A landing consumes every check since the last one, and `land` stages
them all with the receipt — the rounds that found something, not
only the round that bound — so the receipt's counts and the stamps a
commit message cites are files in history.

The id names the receipt, `.mergereceipt/receipts/<id>.md`, and is
optional. One you give is letters, digits, `.`, `_` and `-`, starting
with a letter or digit; `land` refuses anything else before any gate
runs and prints a cleaned-up command to run instead. With none, `land`
takes the title (the first `#` heading) of the plan this landing's
plan check reviewed, lowercased, with other characters made `-` and
cut at a word break: `# Docs: delete the markerless-block migration`
gives `docs-delete-the-markerless`. With no plan check, or no
title, it takes the UTC date and time, as in `20261103-2015`. A taken
id gets `-2`, `-3` and so on, and `land` prints the id it chose and
where it came from.

A review ends with a `verdict:` line: `build` or `revise` for a plan
check, `land` or `fix` for a diff check. A reply without one is not
a check: `check` keeps it as a `<stamp>.noverdict.md` stub that binds
nothing, and exits non-zero. It is not retried: the usual cause is
something answering in the checker's place, such as a session hook
printing "I'm online", and that answers the same way every time. Fix
the command, then re-run. With a `backup` configured, the backup is
asked instead — a different command, not a retry — and the stub stays
on the record.

**Every check is a fresh session.** A fresh reader cannot be anchored
by its own past acceptance, and it catches defects in the fixes for
its own earlier findings. There is no resumed round.

A finding the checker raises has three routes: fix it, queue it, or
decline it — one list item under `## Declined` in the plan (what —
why). Once a plan check has run, the plan rides every diff check of
that landing — the file as it stands, re-read each round, and
`check` prints `plan: PLAN.md (plan check <stamp>)` saying so;
`--plan <file>` names another. The plan file is scratch: delete it
or ignore it once the work has landed, or `status` and later receipts
keep listing it as untracked. So the next fresh checker meets
the decline as a position and re-raises it only with a consequence
the line does not answer. The checker is asked to tell a *finding* —
something a user would see go wrong — from a *note*, and only
findings set its verdict. `land` copies the `## Declined` items onto
the receipt from the plan the bound check saw — the record the
checker was shown, not the file on disk — so a decline no checker met
is not on the receipt, and an unchecked landing carries none. A
decline is landing-local: a fresh checker may raise the finding
again, and the next receipt records it again — recurrence on the
record is the signal.

A landing consumes every check before it — the receipt records the
boundary, and the next landing needs its own check. Work the checker
never saw can never ride an earlier item's check.

The receipt is ~12 lines: worker, checker, a count of the checks this
landing consumed and how many of them had the worker and checker on
the same model — and, among the rest, how many paired two names from
one vendor (`2 different-model (1 same-vendor)`) — the check it binds
to with that check's verdict (`verdict: land, matches this diff`), the
plan's `## Declined` items as the bound check saw them, the diff
digest, raw gate exits. When
more than one consumed check reviewed these exact bytes, one more line
says so with the verdicts in order (`same-subject: 3 checks of this
exact diff — verdicts fix, fix, land`): a re-check of an unchanged diff
is sometimes a fresh reader finding more, and sometimes a re-roll, and
the record lets the reader tell which. `check` also says it before
spending the call: `note: this exact diff was already checked at
<stamp> (verdict fix)`. Worker, checker and the counts all describe
the reviews, not the config — a landing consumes every check before
it, and some of them may have run under a different pair than the one
in force when you typed `land`; a checker swapped after the last check
never saw the diff and is not credited with it. A failed gate is
recorded honestly and exits nonzero; it does not block the receipt, and
the last lines of its output ride the receipt under its exit row, so a
reader meets the error and not only its number.

New files: `git add -N <path>` brings an untracked file's contents
into the diff the checker sees — and into the digest the check binds
to. Until then a new file rides along as a name only: the checker is
told it exists, the receipt records that its contents were outside the
digest, and it can never make a check stale — scratch files appearing
or changing don't invalidate reviewed work. `-N` records only that the
file exists: `git add <path>` it before the commit, like the rest of
your work.

Large files: a file whose hunks exceed 128 KiB is shown to the
checker as a summary — its headers with both blob ids, the hunk size
and line counts, a clipped head and tail — instead of its hunks, so a
17 MB artifact beside a small authored change is reviewed for
presence and shape, not content. Nothing leaves the digest: the blob
ids bind the content, so a change inside the summarized file still
reads STALE, and the receipt names the summarized set. The threshold
is fixed — a file you want reviewed in full is split, not exempted.
The receipt's `tool:` line is the subject's version: any change to
what the digest is computed over ships under a new one.

The plan file is scratch — one item, one plan, overwritten each time.
The check record carries the plan verbatim, so the file accumulates
no history and needs no committing. The record's plan mark names the
file, which is how a later diff check in the same landing finds it;
the landing ends that, so a plan left on disk reaches no later
landing's check until a new plan check names it. If the named file
is gone or unreadable, `check` says so with a `!!` line and reviews
the diff without a plan.

A finding you judge wrong is not declined: it gets one line under
`## Settled` in the plan (what — why not). The checker is asked to
read both sections as the worker's standing positions, so it raises
a settled point again only with a consequence the line does not
answer. Settled lines stay in the plan and its check records; only
`## Declined` items are copied onto the receipt.

Outstanding work lives in one queue the tool only reads: `TODO.md`
(an ordered list, top item next), beads or any command that prints
what's next, or none, chosen at onboarding. Without a terminal `init`
asks nothing, so it takes none unless the repo already uses beads or
`--queue` names one. `status`
opens with the top item as `next:` and, for `TODO.md`, the open
count. [WORKFLOW.md][workflow] has optional conventions for the queue
and a post-landing retro.

## Audit — optional, yours

`mergereceipt audit` sends the unaudited receipts (`--all` for every
receipt) and recent history to the checker for an after-the-fact
read: receipts contradicted by history, evasive unchecked-reasons,
gate failures passed over in silence. Its note is staged like a
receipt, because the notes are how a later audit, on any clone, knows
what was already read. The history goes annotated —
each commit tagged with the receipt it carried, since `land` stages
the receipt into the landing commit — so coverage is read off the
record rather than guessed from how many receipts were sent. It runs
**only when you type it**. `land` and `status` mention the unaudited
count so the decision is in front of you — and that is all they do;
skipping the audit is a normal choice, not a recorded deviation.

## In your other repos

Install once, `mergereceipt init` per repo. The tool's behavior
upgrades everywhere at once with the package — `status` orients,
`land` refuses unchecked work, `<command> --help` lists the flags.
Besides
`.mergereceipt/config.json` and its own records, the one thing init
offers to add is a short block in CLAUDE.md/AGENTS.md carrying the
loop's working rules (when a check is the worker's call, plan review
first on scoped work, route findings, land on a land verdict, the
check ceiling); it is deliberately tiny, skippable with
`--no-agent-docs`. Without a terminal `init` does not write it and
says so; `mergereceipt init --refresh-docs` adds it. A second y/n, off by default, adds the post-landing
retro from WORKFLOW.md for repos that want lessons routed, not just
landings checked.

That block is a copy, and it is the one version-stamped thing a
consumer repo carries: it lives between two HTML-comment markers
(invisible in rendered markdown) recording the version that wrote
it. The span between the markers belongs to the tool — put your own
prose outside them.

## Upgrading

The tool never checks for releases — offline is a design rule — so
upgrading is deliberate and per machine: `git pull` in an editable
checkout, or reinstall via pipx/pip. Versions follow semver: a patch
asks nothing of you; a minor means the docs block, the subject
definition, the command surface or the binding rules moved, and the
receipt's `tool:` line is where a reader sees which era a record is
from; 1.0.0 will be the PyPI release. After that, each consumer
repo's block catches up with one command:

```
mergereceipt init --refresh-docs
```

It rewrites the marked span to the new text (add `--retro-docs` /
`--no-retro-docs` to change the retro choice while you're there),
and writes a fresh block where none exists — except into a doc that
discusses mergereceipt in its own words, which is covered by its own
prose and gets a skip line instead. You don't have to
remember it: `status` — the loop's first command — prints a one-line
pointer whenever a block's text differs from what your installed
version writes, and stays silent when releases don't touch the
block. The stamp also works in reverse: pull a repo whose block was
written by a newer version than yours — and whose block text also
changed — and `status` says your install is behind: the repo itself
carries the news, no network required. A file that has lost one of
the two markers gets a line from both commands asking you to delete
the old block and its markers by hand, then refresh.

## Spending

Compared to working without it, the marginal cost is one checker call
per check you ask for — there are no hidden agent calls, no
per-session ceremonies, no multi-agent pyramids. Match the checker to
the stakes: a cheap fast model for routine diffs, a strong one for
risky work, changed in one line of config. The records it writes are
one screen each; no session ever needs to read old ones.

## License

Apache-2.0, with DCO sign-off ([LICENSE][license], [DCO][dco]).

[workflow]: https://github.com/Gamakon/mergereceipt/blob/main/WORKFLOW.md
[license]: https://github.com/Gamakon/mergereceipt/blob/main/LICENSE
[dco]: https://github.com/Gamakon/mergereceipt/blob/main/DCO
