# Omarchy-Hardened (codename Aegis)

An Ansible playbook that retrofits defence in depth onto an
[Omarchy](https://github.com/basecamp/omarchy) / Arch Linux workstation:
kernel and sysctl lockdown, a stricter login lockout, a tighter firewall,
package-signature auditing, AppArmor, Flatpak auditing and AI agent
containment. It keeps the Hyprland desktop Omarchy gives you. The
requirements are in [docs/PRD.md](docs/PRD.md). What each control protects
against, and what it does not, is in [docs/threat-model.md](docs/threat-model.md).

**Status: alpha.** Every role except `hardened_malloc` (deferred) is
implemented. Each is tested in a container, in a VirtualBox install of Omarchy,
or both (see the table in [docs/operating-notes.md](docs/operating-notes.md)).
Nothing has run on real hardware yet. Do not run it on a machine you cannot
recover.

## What it does today

| Role | PRD | Status | What it changes |
|---|---|---|---|
| `become_check` | — | ✅ implemented | Nothing. Runs first, without sudo: stops a non-root run when sudo has `pam_u2f` and a FIDO2 key is plugged in, and says to run it as root (D-04) |
| `preflight` | — | ✅ implemented | Nothing. Refuses non-Arch hosts, finds the Omarchy install, prints the baseline |
| `sysctl` | 3.1 | ✅ implemented | Renders `/etc/sysctl.d/99-zz-aegis-hardened.conf` from one variable: the PRD set (`dmesg_restrict`, `kptr_restrict`, `kexec_load_disabled`, `yama.ptrace_scope`) plus roadmap Tier 1 (BPF, perf, userfaultfd, ldisc, `protected_fifos/regular=2`, `suid_dumpable=0`, IPv4/IPv6 redirect and source-route off, loose `rp_filter`, syncookies, rfc1337, IPv6 privacy addresses), plus decisions D-15 to D-17 (`sysrq=16`, ASLR `mmap_rnd_bits=32`/`compat=16`, `oops_limit=100`). Applies it, re-applies on runtime drift, reads every value back, and asserts `vm.mmap_min_addr >= 65536`. A key the kernel is built without (`kexec_load_disabled`, `unprivileged_userfaultfd` on `linux-hardened`) is reported, not failed (D-29); in check mode, live values that differ from the file are reported as changed, so the drift check sees them (D-32) |
| `pam_faillock` | 3.2 | ✅ implemented | Sets `deny=10` (Omarchy's count), `unlock_time=900` (Omarchy: 120 s) and a persistent tally dir in `faillock.conf` **and** in the inline arguments Omarchy puts in `system-auth` and the lock-screen PAM stack; routes `su` through `system-auth`, restricted to wheel; locks root too (`even_deny_root`, D-19); lets polkit's sandboxed PAM helper write the tally (D-27); WARNs when a polkit PAM stack skips faillock (D-28, audit only); then verifies |
| `firewall` | 3.4 | ✅ implemented | ufw default-deny incoming; removes LocalSend (53317) and the opt-in SSH rule; keeps Docker DNS (configurable); sets ufw's own `rp_filter` to the sysctl role's 2, so ufw does not reset it at boot (D-31) |
| `pacman_integrity` | 3.5 | ✅ audit only | Emits findings: weak `SigLevel` (including `Include=` files), non-HTTPS mirrors, last full upgrade older than 7 days, setuid files no package owns, world-writable and unowned files, `pacman -Qkk` drift (known-benign and permission-tightening changes reported as INFO, D-22), NOPASSWD sudoers rules, members of docker/libvirt/disk/input; sockets listening beyond loopback that are not in `aegis_integrity_listeners_known` (roadmap #29) |
| `audit_report` | — | ✅ implemented | Runs last: prints every finding, writes `/var/lib/aegis/audit.jsonl` (0600), fails on any FAIL not listed in `aegis_audit_skip` |
| `drift_check` | — | ✅ implemented | D-11: after every pacman transaction, runs a root-owned copy of this playbook in `--check` mode, saved with the settings you applied, and warns in the journal and on the desktop if anything would change, or if the check itself broke (D-33). Never re-applies; ufw is checked from its files, and commit signing and agent egress are left to a manual run |
| `kernel` | 3.1 | ✅ implemented | D-02: installs `linux-hardened` **alongside** `linux-omarchy` with its own Limine entry; `linux-omarchy` stays the default until you switch it, and the audit names the default entry. Keeps unprivileged user namespaces on under it (D-01) |
| `hardened_malloc` | 3.1 | ⏸ deferred | D-03: AUR-only; not built from a root playbook |
| `fido2` | 3.2 | ✅ implemented | D-04: reports FIDO2 status. Once every wheel user has ≥2 keys, sudo needs key **and** password (`pam_u2f` `required` instead of Omarchy's `sufficient`). Login, polkit and LUKS untouched |
| `apparmor` | 3.3 | ✅ implemented | D-05: installs AppArmor, adds it to `lsm=` through a Limine drop-in (active after a reboot), every profile in complain mode; WARNs if `bpf` is no longer an active LSM (roadmap #28) |
| `flatpak` | 3.3 | ✅ implemented | D-06: no apps moved. If Flatpak is installed: Flathub limited to verified apps, apps with host/home/device/bus access reported |
| `agent_containment` | 3.3 | ✅ implemented | D-07: rootless Podman and `aegis-agent`, which runs an agent with only the current project mounted, no `$HOME`, no capabilities and no user namespaces inside (D-01). D-26: its HTTP(S) goes through a Smokescreen proxy, `report` by default (allows all, logs hosts outside the allowlist), `enforce` on request. WARNs when the running kernel has no unprivileged overlayfs, where it cannot run (`linux-hardened`, D-30) |
| `commit_signing` | 3.3 | ✅ implemented | D-08: SSH signing of release tags for a public key you name (hardware `sk-` key required by default); commits are signed only with `aegis_commit_signing_commits: true`. Reports only until a key is set |
| `opensnitch` | 3.4 | ✅ implemented | D-09: OpenSnitch running with default action `allow` (an unanswered prompt allows too), seeded rules for pacman/Tailscale/time/DNS, prompt UI autostarted. D-25: `aegis-egress-collector` records which program connected where (no command lines) and the audit WARNs on programs no package owns |
| `tetragon` | — | ✅ implemented, opt-in | D-37: `aegis_tetragon_enabled: true` installs Tetragon v1.8.0 from the cosign-verified release image (layers pinned by digest) and six monitor-only policies adapted from upstream examples: credential-store reads, persistence writes, kernel modules from outside `/usr/lib/modules`, BPF loads, ptrace/process injection, programs run from `/tmp` or memory. No enforcement action and no network listener; the export keeps only policy events, with command-line secrets redacted. The audit WARNs per policy (`tetragon.*`) with the program and object, never the command line |
| `control_panel` | — | ✅ implemented, opt-in | D-38: `aegis_panel_enabled: true` adds the `aegis.status` Omarchy shell plugin (a shield in the bar, a panel with each component's state, issues, pause, resume, logs and disable), the `aegis` command, and a root helper with a fixed set of actions. "Admin mode": one polkit authentication covers pause and logs for a few minutes (`auth_admin_keep`); resume needs none; disable only with `sudo` in a terminal. A pause ends on its own (≤120 min); a disable lasts until the next apply. Both are WARN findings meanwhile, logged to the journal and announced |
| `overlay_network` | 3.4 | ✅ implemented | D-10: reports Tailscale; opt-in `aegis_overlay_ssh_on_tailscale` adds a ufw rule on `tailscale0`, which Tailscale's default netfilter mode bypasses, so the audit WARNs (D-24). Audits sshd password logins and non-hardware keys |

Immutability (PRD 3.6) is aspirational and has no role yet.

Next candidates, ranked by risk to Omarchy, are in [docs/roadmap.md](docs/roadmap.md).
That list merges a 2026 re-check of Securix-Linux and reviews of secureblue,
Kicksecure security-misc and SnowflakeOS, plus an evaluation of eBPF
(Tetragon), sandboxing and network-isolation proposals.

The PRD's picture of Omarchy differs from the real thing in two places: SSH is
**not** opened by default (it is opt-in), and the kernel is `linux-omarchy`,
not mainline `linux`. The verified baseline is in
[docs/upstream-baseline.md](docs/upstream-baseline.md).

## Use

On the Omarchy machine:

```bash
sudo pacman -S --needed ansible-core
git clone git@github.com:martinholovsky/Omarchy-Hardened.git
cd Omarchy-Hardened
ansible-galaxy collection install -r requirements.yml

# 1. Dry run. Read the diff.
ansible-playbook omarchy-harden.yml --check --diff --ask-become-pass

# 2. Apply one area at a time.
ansible-playbook omarchy-harden.yml --tags sysctl --ask-become-pass
ansible-playbook omarchy-harden.yml --tags auth   --ask-become-pass
ansible-playbook omarchy-harden.yml --tags network --ask-become-pass
```

If sudo asks for your FIDO2 key (`omarchy-setup-security-fido2`) and the key is
plugged in, run the same commands as root instead, without `--ask-become-pass`:
`sudo ansible-playbook omarchy-harden.yml --check --diff`. That takes one touch
for the whole run. Run as your user, sudo would wait for a touch on every task,
so the playbook stops before its first sudo and says this.

Tags: `p0` `p1` `p2`, area tags (`kernel`, `auth`, `isolation`, `network`,
`monitoring`, `supply-chain`), and one tag per role. All the tunables are in each role's
`defaults/main.yml` and are named `aegis_<area>_*`.

**Before applying `auth`:** the lockout policy is:

- **threshold:** 10 consecutive failures
- **window:** within 900 s (`fail_interval`, pam_faillock's default)
- **lockout:** 15 minutes (`unlock_time = 900`)
- **counter:** shared by console, sudo, `su` and the lock screen. SSH counts too, but only for password logins; Omarchy's opt-in sshd is key-only.
- **root:** locks after the same 10 failures, also for 15 minutes (`even_deny_root`). Omarchy gives root your password, so this caps guessing at a root prompt. The rescue shell (`sulogin`) does not use PAM, so a lock cannot block recovery.
- **unlock:** wait 15 minutes, or run `faillock --user "$USER" --reset` as root.

Keep a second logged-in TTY open the first time you apply it.

**Read [docs/operating-notes.md](docs/operating-notes.md) before the first
run.** It covers what changes for you, which settings stay until a reboot,
how to undo each change, what is still untested, and how to test in a
VirtualBox VM.

**What `pam_faillock` also changes:** failure records live in
`/var/lib/faillock`, so a lockout survives a reboot, unless SDDM autologin
(Omarchy's default with disk encryption) clears it on the next login
(accepted, decision D-23). `su`/`su-l` now
authenticate through `system-auth`, so they are counted too, and only members
of `wheel` may use `su`. Root is locked too after 10 failures
(`even_deny_root`, decision D-19).

**Audit findings:** every run ends with a summary and writes
`/var/lib/aegis/audit.jsonl`. A FAIL stops the run. If you accept a FAIL (for
example you chose sudoless Docker), add its id to `aegis_audit_skip`, e.g.
`-e '{"aegis_audit_skip": ["groups.docker"]}'`. It is then reported as
ACCEPTED. Package files that differ from their package also FAIL (D-21).
The benign changes a default Omarchy install makes are accepted (D-22).

**After every `omarchy-update`:** run the playbook again. Omarchy's update
scripts rewrite some PAM files (D-11).

## Develop

You need [uv](https://docs.astral.sh/uv/) and podman (the container test
uses podman only).

```bash
uv sync                                    # locked ansible-core, ansible-lint, yamllint
uv run ansible-galaxy collection install -r requirements.yml
uvx pre-commit install --hook-type pre-commit --hook-type pre-push
pipx install 'zizmor==1.33.1'              # the pre-commit zizmor gate fails closed without it
uv run ansible-lint && uv run yamllint --strict .
tests/container/run.sh                     # planted-problem checks in a pinned Arch image; ends "N/N checks passed"
tests/container/run.sh 2                   # one of the 3 shards CI runs in parallel (setup, then its sections)
```

The pre-commit hook `zizmor-gate` (`scripts/zizmor-gate.sh`) audits the CI
configuration with zizmor 1.33.1 and blocks the commit on any finding: offline
audits on every commit, plus the online ones (impostor commits, known-vulnerable
actions) with your `gh auth token` when a file under `.github/` or
`.pre-commit-config.yaml` is staged. It fails if zizmor is missing or another
version, or if `gh` is not logged in while CI config is staged
(`ZIZMOR_GATE_OFFLINE=1` skips only the online audits). It runs locally only; CI
skips it.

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

## Licence

Apache-2.0. The fixture files in `tests/fixtures/omarchy/` are from Omarchy
(MIT), and their licence is kept next to them.
