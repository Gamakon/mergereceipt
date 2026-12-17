# Contributing

MergeReceipt is one small package and one test file. The suite is the
same on Linux, macOS and Windows, and CI runs it on all three for
every pull request and every push to `main`, so you only need the
system you have.

## Setup

Work in a virtual environment, so the `pytest` and `mergereceipt`
commands are on your PATH:

```
python3 -m venv .venv            # Windows: python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e . pytest
```

The install must be editable (`-e`): the repo lands its own changes
with the tool, and a plain install would run an older copy of it.

## Tests

```
pytest -q
```

Tests that need something a machine does not have (a FIFO, a symlink,
file modes, an unusual file name) skip there and say why. They are
not separate tests per system: write a test once, and if it needs
such a thing, probe for it the way the suite's existing probes do.

Fake agents and gates in tests are built with the `py(...)` helper,
which runs a Python one-liner in the current interpreter. Don't call
`python3`, `cat`, `sh` or other system commands from a test. (The
few diff-driver tests hand git a `sh` or `od` command line; git runs
those through the shell it ships with, on Windows too.)

## Landing a change

The loop in [WORKFLOW.md](WORKFLOW.md) is how changes land here:
`mergereceipt check`, route the findings, `mergereceipt land`, and
commit with the staged receipt. The committed
`.mergereceipt/config.json` names the maintainers' two agents. To use
your own, run `mergereceipt init --force` and leave the config change
out of your pull request; the checker should be a different model
from the one doing the work. A basic change can land with
`--unchecked "<short why>"`.

No agent CLIs? Send the pull request anyway, tested and signed off. A
maintainer runs the check and adds the receipt when it lands.

Sign off your commits (`git commit -s`): contributions are accepted
under the [Developer Certificate of Origin](DCO).
