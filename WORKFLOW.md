# The workflow

For any agent working in a repository that uses MergeReceipt.
[README.md](README.md) is the tool's manual.

1. **Plan.** How much of the loop a change needs is your call, and
   declining is normal: a basic change — a typo, a comment, a
   straightforward rename — needs no plan and no check; land it with
   a short reason (step 4). For scoped work, write the plan down (a
   short file is fine) and run `mergereceipt check PLAN.md` — an
   independent checker on a different model reviews it before work
   starts; its leverage is highest here, before code exists. It ends
   `verdict: build` (go ahead) or `verdict: revise` (change the plan,
   then check it again). Fix what must change; a finding you reject
   becomes one line under `## Settled` (what, and why not), and any
   requirement text it supersedes is rewritten, not left to
   contradict it. The file is scratch — one
   item, one plan, overwritten each time; the check record keeps it
   verbatim.
2. **Work.** The tool adds nothing here.
3. **Check.** `mergereceipt check` — once this landing has a plan
   check, every diff check carries that plan file as it stands and
   prints `plan: <file>` (`--plan <file>` names another): a
   disposition the checker never sees cannot stop a re-raise. It
   ends `verdict: land` or `verdict: fix`. Route every finding, no
   exceptions:
   - a defect this diff introduces → fix it now;
   - anything pre-existing or out of scope → queue it rather than fix
     it in this diff, unless leaving it is worse: a security hole, or
     something this diff depends on;
   - not worth a queue line → one list item under `## Declined` in
     the plan (what — why), so the next fresh checker sees it as a
     position rather than the worker re-arguing it alone; `land`
     copies those items onto the receipt from the plan the bound
     check saw;
   - wrong → one `## Settled` line in the plan.
   A finding names a consequence a user would see; what the checker
   lists under `Notes` never sets the verdict — queue it, decline it,
   or drop it. A disposition written after the last check is seen
   only by the next check, so record it, then check.
   **On `verdict: land`, stop checking and land.** Notes go to the
   queue or a decline, are dropped, or get a trivial fix landed with
   `--stale-ok "<why>"`. If the change is more than trivial, check
   again.
4. **Land.** `mergereceipt land [<id>]`; then stage your work
   (`land` stages only the records) and commit — the staged
   receipt and every check record since the last landing ride the
   landing commit. Re-check first only if the diff changed more than
   trivially since the check. The id is optional: with none, `land`
   names the landing from the plan's title, or from the date and time
   when there is no plan check. One you give is letters, digits, `.`,
   `_` and `-`, starting with a letter or digit.

Rules:

- The checker runs on a **different model** than the worker. That is
  the point of the tool.
- **Ten checks on one landing** — the count `check` prints — means
  the item is too big or the loop is spinning. Stop checking and tell
  the user, who decides whether to land what stands or split it.
- Verify before you claim: "impossible" needs the failing command,
  and a regression test proves nothing until you have watched it fail
  without the fix. A test of a prescribed remedy must perform the
  remedy, not match its message.
- When round N's finding is round N-1's with a different noun, stop
  fixing instances and name the class. Sweep the class before
  re-checking and expect more than the checker named — a reviewer's
  N is a lower bound. When a plan keeps getting patched, rewrite
  it — find the coupling generating the findings.
- Never land around a refusal silently: `land --unchecked "<why>"`
  puts the reason on the record. On a basic change it is the normal
  path, not an exception — declining a check is the worker's call.
  Use it when honest, never to shrug off findings — and size the
  reason to the diff: a four-word fix earns a four-word reason, not
  a paragraph. Every landing takes the checks before it along, so an
  unchecked landing in the middle of other work uses up that work's
  plan check: land the work in progress first, or re-check it after.
- `mergereceipt status` answers "am I off the path, and what's
  next?" — a refused `land` is a stop, and a `git commit` that went
  past one shows there as an unreceipted commit. Audit belongs to the
  user: never run it unprompted, and declining it is not a deviation.
- Old records under `.mergereceipt/` are history, not context.

Optional conventions — useful habits the tool does not depend on:

- **Retro.** After a landing, three questions: what dragged? what
  should the worker have caught — and what did it fix that it should
  have queued or declined? what should change? Send each answer to
  the code, the queue, or a rule (CLAUDE.md/config/gates), or
  deliberately drop it. `init` offers to add this to your agent docs;
  it is off by default.
- **Queue.** Keep one queue per repo, so `status` has one answer. With
  `TODO.md`: ordered, top item next, one line per item; deleting done
  items leaves git history as the archive. A commit that only edits
  the queue shows in `status` as unreceipted unless you land it first:
  `land <id> --unchecked "queue edit"`.
- **Several agents on one repo** — for whoever starts them: a worktree
  and branch each, one item per worktree. Land and commit before
  integrating another landing; a landing pulled in first may consume
  your check — `land` says so; re-check. The spawner integrates with
  `git merge --no-commit`: if it fast-forwards, you are done — that
  tree was already landed; otherwise the integration is a landing —
  `check` if anything was resolved by hand, then `land` so the gates
  run on the combined tree, nothing hand-resolved landing
  `--unchecked "merge: <id>, <id>"`. For any agent: `git status`
  before editing and before each `check`; tracked changes or
  untracked files you did not make — whatever made them — mean stop,
  name the paths, tell the user; never review or land around them.
