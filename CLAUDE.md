# MergeReceipt

A minimal harness for one observation: a checker agent on a
**different model** than the worker can catch what the worker's model
missed.
The manual is [README.md](README.md); the loop is [WORKFLOW.md](WORKFLOW.md).

Design rules the tool must keep:

- **Stdlib-only, offline.** No runtime dependency; the tool never
  makes network calls — the agent commands do.
- **The happy path stays lean, and checking is the worker's call** —
  plan check on scoped work, diff check on substantive work, a short
  reason instead of a check on a basic change; declining is normal.
  Never quantify the promise (counts go stale). Friction goes on the
  undesirable path only, as loud permanent record — never as
  blocking, ceremony, or nagging.
- **Audit is user-triggered.** `land` and `status` surface the
  unaudited count as a decision for the user — the tool never runs it,
  never nags, and declining is not a deviation.
- **Adapters are transport only** — prompt on stdin, answer on stdout;
  identity is self-declared, never inferred from the command.
- **No machinery to satisfy its own paperwork.** Propose deletions
  before additions; any added check must beat a vanilla LLM workflow
  on clear ROI.

Versioning — semantic versioning (semver.org), read for a 0.x tool:

- **Patch** (`0.10.0 → 0.10.1`): nothing a consumer has to do. Bug
  fixes, messages, docs, defaults, additive text on records (a new
  receipt line or clause a reader can ignore). Most landings are
  patches or carry no bump at all.
- **Minor** (`0.10.1 → 0.11.0`): a consumer may have to act, or the
  record's meaning moved. Any edit to `AGENT_DOCS_BLOCK` (consumers
  refresh); any change to the subject or digest definition (receipts
  across the boundary stop being comparable, and the `tool:` line is
  how a reader knows); a command, flag or config key added, removed
  or renamed; any change to what binds, refuses or consumes.
- **Major** (`1.0.0`): the first PyPI release. After it, standard
  semver: a major is a breaking change (a record an older reader
  cannot parse, a removed flag), a minor is a compatible addition, a
  patch is a fix.
- The classes above say what a change *earns*; the bump is taken at a
  release point, not per landing. Landings accumulate without touching
  the version — each commit body names the class it earns, so the
  record carries it — and when the owner calls the batch drained (the
  queue worked through), one bump of the
  highest class earned since the last one lands on its own, in
  `mergereceipt/__init__.py` and `pyproject.toml` together (a test
  holds them equal); that commit's subject opens with the version
  (`0.11.0: …`) and it is tagged `v<version>`. Many landings between
  bumps is the normal shape; the version counts releases, not
  landings. The owner decides when; never bump unasked.

Derive repository state from the checkout, never from prose or memory.

This repo is onboarded: work goes through its own loop
— `mergereceipt check`, route findings (WORKFLOW.md step 3),
`mergereceipt land <id>`, commit with the receipt. The CLI here must be installed editable
(`pip install -e .`): a plain install runs stale code through the
loop silently, and a landing's own receipt is then written by the
previous version of the tool. The repo's receipts and check records
begin with its public history.
