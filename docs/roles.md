# What each role does

The role status table, moved here from the README on 2026-12-17 unchanged. Keep it current in the same change as the role (AGENTS.md, Docs).

## Roles

| Role | PRD | Status | What it changes |
|---|---|---|---|
| `become_check` | — | ✅ implemented | Nothing. Runs first, without sudo: stops a non-root run when sudo has `pam_u2f` and a FIDO2 key is plugged in, and says to run it as root (D-04) |
| `preflight` | — | ✅ implemented | Nothing. Refuses non-Arch hosts, finds the Omarchy install, prints the baseline |
| `sysctl` | 3.1 | ✅ implemented | Renders `/etc/sysctl.d/99-zz-aegis-hardened.conf` from one variable: the PRD set (`dmesg_restrict`, `kptr_restrict`, `kexec_load_disabled`, `yama.ptrace_scope`) plus roadmap Tier 1 (BPF, perf, userfaultfd, ldisc, `protected_fifos/regular=2`, `suid_dumpable=0`, IPv4/IPv6 redirect and source-route off, loose `rp_filter`, syncookies, rfc1337, IPv6 privacy addresses), plus decisions D-15 to D-17 (`sysrq=16`, ASLR `mmap_rnd_bits=32`/`compat=16`, `oops_limit=100`). Applies it, re-applies on runtime drift, reads every value back, and asserts `vm.mmap_min_addr >= 65536`. A key the kernel is built without (`kexec_load_disabled`, `unprivileged_userfaultfd` on `linux-hardened`) is reported, not failed (D-29); in check mode, live values that differ from the file are reported as changed, so the drift check sees them (D-32) |
| `pam_faillock` | 3.2 | ✅ implemented | Sets `deny=10` (Omarchy's count), `unlock_time=900` (Omarchy: 120 s) and a persistent tally dir in `faillock.conf` **and** in the inline arguments Omarchy puts in `system-auth` and the lock-screen PAM stack; routes `su` through `system-auth`, restricted to wheel; locks root too (`even_deny_root`, D-19); lets polkit's sandboxed PAM helper write the tally (D-27); WARNs when a polkit PAM stack skips faillock (D-28, audit only); then verifies |
| `firewall` | 3.4 | ✅ implemented | ufw default-deny incoming; removes LocalSend (53317) and the opt-in SSH rule; keeps Docker DNS (configurable); sets ufw's own `rp_filter` to the sysctl role's 2, so ufw does not reset it at boot (D-31) |
| `pacman_integrity` | 3.5 | ✅ audit only | Emits findings: weak `SigLevel` (including `Include=` files), non-HTTPS mirrors, last full upgrade older than 7 days, setuid files no package owns, world-writable and unowned files, `pacman -Qkk` drift (known-benign and permission-tightening changes reported as INFO, D-22), NOPASSWD sudoers rules, members of docker/libvirt/disk/input; sockets listening beyond loopback that are not in `aegis_integrity_listeners_known` (roadmap #29); the DNS-over-TLS and DNSSEC modes in force, WARN on `opportunistic` (D-39) |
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

Next candidates, ranked by risk to Omarchy, are in [docs/roadmap.md](roadmap.md).
That list merges a 2026 re-check of Securix-Linux and reviews of secureblue,
Kicksecure security-misc and SnowflakeOS, plus an evaluation of eBPF
(Tetragon), sandboxing and network-isolation proposals.

The PRD's picture of Omarchy differs from the real thing in two places: SSH is
**not** opened by default (it is opt-in), and the kernel is `linux-omarchy`,
not mainline `linux`. The verified baseline is in
[docs/upstream-baseline.md](upstream-baseline.md).
