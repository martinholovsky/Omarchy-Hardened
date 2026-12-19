# Running the playbook

The full instructions, moved here from the README on 2026-12-17 unchanged. Read [operating-notes.md](operating-notes.md) before the first run.

## Install and run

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

**Read [docs/operating-notes.md](operating-notes.md) before the first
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
