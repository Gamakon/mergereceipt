# receipt backup-checker
date: 20261219T075008Z
tool: mergereceipt 1.1.0
worker: claude/opus-5-5
checker: claude/sonnet-5-5
models: 4 different-model (4 same-vendor)
check: .mergereceipt/checks/20261219T074900907771Z.md — verdict: land, STALE, the diff changed after it: dropped the temporary backup entry from this repo's config.json; nothing else moved
diff-digest: sha256:acf2fd9732ccf7ec72eb6e785414328bf28bd6585ed631fa04a87129f01c870c
checks-through: 20261219T074900907771Z.md
untracked: PLAN.md — contents outside the diff-digest
gates:
  pytest -q -> exit 1
      
      /home/user/mergereceipt/tests/test_mergereceipt.py:3251: AssertionError
      =========================== short test summary info ============================
      FAILED tests/test_mergereceipt.py::test_subject_fixture_witnesses_every_pin
      1 failed, 519 passed, 13 skipped in 59.05s
