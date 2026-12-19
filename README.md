# Omarchy-Hardened (codename Aegis)

**Makes an [Omarchy](https://github.com/basecamp/omarchy) / Arch Linux workstation harder to
break into, without giving up the Hyprland desktop Omarchy gives you.** One Ansible playbook
adds layers of protection, checks that each one took effect, and reports anything that still
needs your decision.

```mermaid
flowchart LR
    N["Someone on your network<br/>(café, office, a hacked device)"] --> F["Incoming connections refused"]
    B["Bad code running as you<br/>(a plugin, an install script,<br/>a hijacked AI agent)"] --> K["Kernel locked down:<br/>no reading other programs' memory,<br/>fewer exploit paths"]
    B -->|"if started with aegis-agent"| C["Agent sees only its project,<br/>not your home folder"]
    B -.-> O["Outgoing connections logged,<br/>not blocked"]
    P["Someone who knows<br/>your password"] --> L["Locked out after 10 tries;<br/>sudo also needs your FIDO2 key<br/>once you have two keys enrolled"]
    T["A tampered package<br/>or mirror"] -.-> S["Unsigned sources and<br/>altered files flagged in the audit"]
```

Solid arrow: blocked after a run, with a test that shows it. Dotted arrow: reported, not
stopped. Tailnet peers, a stolen laptop and what each control does not stop:
[`docs/threat-model.md`](docs/threat-model.md).

- **Why.** A stock desktop install favours convenience. This closes the common gaps (kernel
  information leaks, weak login lockout, open ports, unsigned packages, coding agents with
  full access to your home folder) and says what each control does *not* stop:
  [`docs/threat-model.md`](docs/threat-model.md).
- **Status: alpha.** 18 of 19 roles are implemented; each is tested in a container, a
  VirtualBox install of Omarchy, or both. **Nothing has run on real hardware yet. Do not run
  it on a machine you cannot recover.**
- **Reversible.** Every change and how to undo it is in
  [`docs/operating-notes.md`](docs/operating-notes.md). Licence: Apache-2.0.

## Quick start

On the Omarchy machine, read [`docs/operating-notes.md`](docs/operating-notes.md) first, then:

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

Three things to know before you apply it:

- **Keep a second logged-in terminal open** the first time you apply `auth`: 10 failed logins
  lock the account, root included, for 15 minutes.
- **A FAIL in the audit stops the run.** Accept one you chose (sudoless Docker, say) with
  `aegis_audit_skip`.
- **Run it again after every `omarchy-update`**, which rewrites some login files.

With a FIDO2 key on sudo, tags, every tunable, and the lockout policy in full:
[`docs/usage.md`](docs/usage.md).

## What it changes

| Area | Roles | Effect |
|---|---|---|
| Kernel | `sysctl`, `kernel` | locks down kernel settings; installs `linux-hardened` alongside, not as the default |
| Login | `pam_faillock`, `fido2` | stricter lockout everywhere you type a password; sudo needs key and password once every admin user has two keys |
| Network | `firewall`, `opensnitch`, `overlay_network` | default-deny incoming; records which program connected where |
| Isolation | `apparmor`, `flatpak`, `agent_containment`, `commit_signing` | AppArmor in complain mode; `aegis-agent` runs a coding agent in a container with only the project mounted |
| Packages | `pacman_integrity` | audit only: weak signatures, plain-HTTP mirrors, modified package files |
| Monitoring | `audit_report`, `drift_check`; opt-in `tetragon`, `control_panel` | the report, a re-check after each package update, optional kernel event monitoring and a status panel |

Every role, what it changes and the decision behind it: [`docs/roles.md`](docs/roles.md).

## Where to go next

| Want to | Read |
|---|---|
| know what changes for you and how to undo it | [`docs/operating-notes.md`](docs/operating-notes.md) |
| see what each control protects against | [`docs/threat-model.md`](docs/threat-model.md) |
| read the requirements | [`docs/PRD.md`](docs/PRD.md) |
| see what is planned or still untested | [`docs/roadmap.md`](docs/roadmap.md), [`docs/open-items.md`](docs/open-items.md) |
| develop, test, or find your way around the repository | [`docs/development.md`](docs/development.md) |
| use it from a coding agent | [`AGENTS.md`](AGENTS.md) |

## Licence

Apache-2.0. The fixture files in `tests/fixtures/omarchy/` are from Omarchy (MIT), and their
licence is kept next to them.
