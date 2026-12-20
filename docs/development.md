# Developing and testing

Moved here from the README on 2026-12-17 unchanged.

## Set up and test

You need [uv](https://docs.astral.sh/uv/) and podman (the container test
uses podman only).
The `mermaid` pre-commit hook also needs mermaid-cli
(`npm install -g --allow-scripts=puppeteer @mermaid-js/mermaid-cli`): `scripts/check-mermaid.py`, copied
from SOTA-skills (its header names the commit), fails on a Mermaid diagram that does not parse and on a
missing renderer. CI's lint job skips this hook (`SKIP: gitleaks,mermaid` in
`.github/workflows/ci.yml`; the runner has no renderer), so diagrams are checked only at commit time.

```bash
uv sync                                    # locked ansible-core, ansible-lint, yamllint
uv run ansible-galaxy collection install -r requirements.yml
uvx pre-commit install --hook-type pre-commit --hook-type pre-push
uv run ansible-lint && uv run yamllint --strict .
tests/container/run.sh                     # planted-problem checks in a pinned Arch image; ends "N/N checks passed"
tests/container/run.sh 2                   # one of the 3 shards CI runs in parallel (setup, then its sections)
```

`tests/container/run.sh` seeds the PAM and ufw state Omarchy leaves behind,
using snippets vendored from Omarchy at a pinned commit. It then runs the
roles, checks the result with `grep`, `ufw status`, `faillock` and real `su`
logins driven by `expect` (not with the roles' own asserts). It then runs
everything a second time to prove idempotence. Each audit check is also
exercised with a planted problem: an unsigned repo, a weak `SigLevel` inside
an `Include=` file, a plain-HTTP mirror, an unowned setuid binary, a modified
package binary, docker group membership. It also checks that every sysctl key
exists on a real kernel. Keys visible only in the host network namespace are
checked in a second, read-only container.

Applying sysctls to a live kernel changes the host, some settings until reboot,
so `tests/container/sysctl-apply.sh` refuses to run unless
`AEGIS_ALLOW_HOST_SYSCTL=1`. CI runs it on a throwaway VM. `tests/vm/` runs the
playbook against a real Omarchy install in VirtualBox, including a reboot
through the LUKS prompt (see `tests/vm/README.md`).

CI (`.github/workflows/ci.yml`) runs the lint, a full-history gitleaks scan,
the container test, and the live sysctl apply.

## Layout

```
omarchy-harden.yml        entry playbook
roles/<name>/             one role per PRD item (defaults/ + tasks/)
tests/container/          container test harness
tests/vm/                 VirtualBox test against a real Omarchy install
tests/fixtures/omarchy/   upstream snippets (MIT, pinned commit)
docs/PRD.md               requirements
docs/upstream-baseline.md what Omarchy really ships (verified)
docs/open-decisions.md    security decisions each stub is waiting on
docs/operating-notes.md   before/after a run: effects, rollback, untested areas, VM test
docs/threat-model.md      what each control protects against, its evidence, and what it does not stop
docs/roadmap.md           ranked backlog merged from the reviews below
docs/open-items.md        what is still untested or waiting on the owner
docs/research/            the source reviews (Securix-Linux, secureblue, Kicksecure, SnowflakeOS)
docs/adr/                 architecture decisions
```
