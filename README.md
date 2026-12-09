# WireGuard Sec Guard

Zero-dependency **WireGuard (`wg0.conf`) VPN Tunnel & Post-Quantum Security Auditor** — available as both a **100% client-side web studio** and a **Python 3 CLI** for CI/CD gates.

- **Live Web Auditor (100% client-side, zero upload):** https://ontechnologyco.github.io/wireguard-sec-guard/
- **GitHub Release (`v1.0.0`):** https://github.com/OnTechnologyCo/wireguard-sec-guard/releases/tag/v1.0.0

## 8 Built-In Security Rules (`WGR-001` – `WGR-008`)

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `WGR-001` | CRITICAL | Post-Quantum PresharedKey | Ensures every `[Peer]` includes a valid 256-bit `PresharedKey` |
| `WGR-002` | CRITICAL | Key Isolation & Validity | Flags inline plaintext `PrivateKey` and invalid/placeholder `PublicKey` |
| `WGR-003` | CRITICAL | Overbroad AllowedIPs Scope | Flags wildcard `AllowedIPs = 0.0.0.0/0` or `::/0` |
| `WGR-004` | HIGH | Unsafe Firewall / Hook Command | Flags `iptables -P FORWARD ACCEPT` or piped shell commands in `PostUp`/`PostDown` |
| `WGR-005` | HIGH | Uncleaned PostUp Rules | Flags `PostUp` hooks lacking matching `PostDown` teardown |
| `WGR-006` | MEDIUM | IaC State Drift (`SaveConfig`) | Flags `SaveConfig = true` overwriting static configs |
| `WGR-007` | MEDIUM | NAT Keepalive Hygiene | Ensures Endpoint peers configure `PersistentKeepalive >= 10` |
| `WGR-008` | MEDIUM | Public DNS Leak Risk | Flags unencrypted public DNS (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`) |

## Quick Start (CLI)

Requires Python 3.9+ (zero external dependencies):

```bash
python cli/wireguard_sec_guard.py samples/hardened_wg0.conf
python cli/wireguard_sec_guard.py samples/vulnerable_wg0.conf --json
python cli/wireguard_sec_guard.py /etc/wireguard/wg0.conf --min-score 85
```

## Run Unit Tests

```bash
python -m unittest discover -v
```

## License

MIT — see [LICENSE](LICENSE).
