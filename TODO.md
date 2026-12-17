# Queue — ordered; done items deleted. History: `git log -- TODO.md`

- A first check with no plan on a non-trivial diff gets one printed
  line naming `check PLAN.md` — a note, never a nag, never a block;
  skip it when the worker's call is that no plan is needed.
- `status` could print the round count for the current working
  diff — the number the tool possesses. The semantic half (new-vs-
  repeated findings, "only prose findings since round N") is declined:
  findings are prose, and inferring yield needs parsing or a model
  call — machinery to satisfy paperwork.
- Frozen until someone runs an audit. Audit-side scrutiny of
  over-compliance: deferred until receipts carry evidence of what the
  rounds did — a bare check count invites the auditor's
  derive-claims-from-prose failure (see the next item).
- Frozen until someone runs an audit. The auditor derives claims the
  record doesn't make (reading the id as the subject; reading retro
  prose as validation evidence). Candidate fix is one `PROMPT_AUDIT`
  clause; another instance decides it.
- Teach, once verified against receipts from real use: byte-sync landings,
  checker swaps during an outage, scoping a plan to one increment,
  command chains that stop on failure, gates that cover the change,
  and that a later `land` does not resolve earlier findings.
- A finding judged wrong has no recorded home when the item has no
  plan file — nothing carries the disposition to the next fresh
  checker session, so it can re-raise forever. Wants a non-plan
  channel or a documented convention (a minimal plan file just for
  Settled is the candidate; it goes in WORKFLOW once it has proved
  itself in use).
- The check record could carry prompt bytes and transport, so an
  auditor can weigh a "too big to check" rationale — needs the strict
  six-line header to admit a field; not worth it until a second
  reader wants one.
- Frozen until someone runs an audit. Explore audit-time digest
  recompute; it must use the subject definition the receipt's `tool:`
  line names — every subject change ships under a new version, so
  that line is the subject version.
