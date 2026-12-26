# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

An Ansible playbook (`omarchy-harden.yml`) that hardens an Omarchy / Arch Linux
workstation. Requirements: `docs/PRD.md`. Verified upstream behaviour:
`docs/upstream-baseline.md`. Pending security decisions: `docs/open-decisions.md`. What a run changes for
the user, how to undo it, and what is untested: `docs/operating-notes.md`. Everything still open for
implemented work: `docs/open-items.md`; delete a row when you close it.
Where local data lives (what is tracked, what must never be deleted, what is
rebuildable, what sits outside the repo): `CLAUDE.md`, "Where project data
lives".

Threat model: `docs/threat-model.md`
Current status: `docs/open-items.md`

## Rules

- **Never implement a stub role until its decision in `docs/open-decisions.md`
  is marked Decided.** These are security trade-offs and the owner makes them.
- **Check upstream before encoding it.** Any claim about what Omarchy does must
  cite a file at a pinned commit in `docs/upstream-baseline.md`. The PRD is
  wrong about some of it (SSH, kernel).
- **Every role verifies after it applies.** Read back the state that is actually
  in force (live sysctl, PAM file contents, `ufw status`) and `assert` on it.
  A task that can silently match nothing — `lineinfile`/`replace` regexes —
  must be followed by such a check.
- Roles must be idempotent and must work under `--check --diff`.
- Audit-only checks append findings (`{id, status, detail}`, status
  PASS/INFO/WARN/FAIL) to `aegis_findings` and never fail directly;
  `audit_report` decides. Every new check needs a planted-problem test in
  `tests/container/inside.sh` that proves it fires.
- A setting with a real trade-off ships behind a variable that defaults to
  Omarchy's current behaviour, with an Open entry in `docs/open-decisions.md`.
- Variables are named `aegis_<area>_*` (see `.ansible-lint` for why the
  role-prefix rule is skipped).
- Pin everything: collections in `requirements.yml`, Python tooling in
  `uv.lock`, GitHub Actions and pre-commit hooks by commit SHA, the test image
  by digest.

## Verify a change

```bash
uv run yamllint --strict . && uv run ansible-lint
uv run ansible-playbook omarchy-harden.yml --syntax-check
tests/container/run.sh        # must end with "N/N checks passed"
```

CI runs the container test as three shards (`run.sh 1` to `3`), cut at the
section titles in `SHARD_STARTS` in `tests/container/run.sh`. Everything
before the first shard runs in each, so state that later sections need
(users, helper functions) belongs there, not inside a section. Renaming a
listed section title means updating `SHARD_STARTS`; `run.sh` fails if one
is missing.

Roles that change the boot, install packages or need systemd (kernel,
apparmor, opensnitch, agent_containment, drift_check, tetragon,
control_panel) are tested only in the VM; `tests/vm/tetragon.sh` checks each
Tetragon policy against its technique, `tests/vm/panel.sh` the panel's polkit
flow and plugin. Run `tests/vm/run.sh` from the `pre-aegis-450` snapshot
(Omarchy 4.5.0-3; see `tests/vm/README.md`), and do not edit `roles/` while
it runs: the D-11 copy would change between runs and fail the idempotence
check.

The panel helper (`roles/control_panel/files/aegis.py`) runs as root on
request: like the egress collector it is held to every ruff rule, strict
mypy and its unit tests (`tests/panel`, pre-commit `panel-tests`).

Do not edit `tests/container/inside.sh` while the container test runs: bash
reads the script as it executes it.

If you add a check to `tests/container/inside.sh`, bump `checks_total`.

## Docs

Update `README.md` (role status table), `CHANGELOG.md`, and the affected
`docs/` file in the same change as the code. A change the user will notice,
or one that cannot be undone, also goes in `docs/operating-notes.md`.

## Merging

Merge pull requests with a merge commit (`gh pr merge N --merge`), never
rebase or squash: the history is a run of "Merge pull request #N" commits
(owner, 2026-11-21, confirmed 2026-11-28). Merge only after every check on
the PR's head commit passes. GitHub deletes the head branch on merge (repo
setting `delete_branch_on_merge`, on since 2026-11-28), so do not pass
`--delete-branch`.
