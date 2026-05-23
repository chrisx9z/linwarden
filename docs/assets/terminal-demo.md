# Terminal Demo

This transcript excerpt uses only the synthetic fixture root in `tests/fixtures/linux-root`.

```console
$ linwarden scan --root tests/fixtures/linux-root --format markdown --fail-on off
# Linwarden Report

- Host: `fixture-box`
- OS: `Debian GNU/Linux 12 (bookworm)`
- Kernel: `6.8.7-fixture`
- Score: `0/100`
- Findings: `17`

## Findings

| Severity | Rule | Title | Evidence |
| --- | --- | --- | --- |
| HIGH | LNX-SSH-001 | SSH root login is permitted | PermitRootLogin yes |
| MEDIUM | LNX-SSH-002 | SSH password authentication is enabled | PasswordAuthentication yes |
| HIGH | LNX-SSH-003 | SSH permits empty passwords | PermitEmptyPasswords yes |
| MEDIUM | LNX-SSH-004 | SSH allows too many authentication attempts | MaxAuthTries 6 |
| MEDIUM | LNX-SSH-005 | SSH TCP forwarding is broadly enabled | AllowTcpForwarding yes |
| HIGH | LNX-KRN-001 | Address space layout randomization is disabled | kernel.randomize_va_space=0 |
| MEDIUM | LNX-NET-001 | IPv4 forwarding is enabled | net.ipv4.ip_forward=1 |
| LOW | LNX-NET-002 | IPv4 ICMP redirects are accepted | net.ipv4.conf.all.accept_redirects=1 |
| MEDIUM | LNX-NET-003 | IPv6 forwarding is enabled | net.ipv6.conf.all.forwarding=1 |
| LOW | LNX-NET-004 | IPv6 ICMP redirects are accepted | net.ipv6.conf.all.accept_redirects=1 |
| HIGH | LNX-KRN-002 | Low memory mappings are not protected | vm.mmap_min_addr=0 |
| HIGH | LNX-FS-001 | Hardlink protection is disabled | fs.protected_hardlinks=0 |
| HIGH | LNX-FS-002 | Symlink protection is disabled | fs.protected_symlinks=0 |
| MEDIUM | LNX-KRN-003 | Kernel pointer exposure is unrestricted | kernel.kptr_restrict=0 |
| MEDIUM | LNX-PKG-001 | Package updates are available | 12 package updates available via apt |
| HIGH | LNX-PKG-002 | Security package updates are available | 5 security updates available via apt |
| MEDIUM | LNX-FW-001 | Host firewall is disabled | ufw firewall disabled |
```
