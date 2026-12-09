#!/usr/bin/env python3
"""WireGuard Sec Guard — Zero-Dependency wg0.conf VPN Security & Hardening Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

BASE64_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,43}=$")
DANGEROUS_HOOK_RE = re.compile(r"(iptables\s+-P\s+FORWARD\s+ACCEPT|\b(curl|wget)\b.*\|\s*(ba)?sh)", re.IGNORECASE)
PUBLIC_DNS_RE = re.compile(r"\b(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)\b")


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def audit_wireguard_conf(text: str) -> Dict[str, Any]:
    lines = text.splitlines()
    findings: List[Finding] = []

    section = ""
    iface: Dict[str, List[str]] = {}
    peers: List[Dict[str, str]] = []
    current_peer: Dict[str, str] | None = None

    for raw in lines:
        hash_idx = raw.find("#")
        code = (raw if hash_idx == -1 else raw[:hash_idx]).strip()
        if not code:
            continue
        low = code.lower()
        if low == "[interface]":
            section = "interface"
            current_peer = None
            continue
        if low == "[peer]":
            section = "peer"
            current_peer = {}
            peers.append(current_peer)
            continue
        if "=" in code:
            k, v = code.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if section == "interface":
                iface.setdefault(key, []).append(val)
            elif section == "peer" and current_peer is not None:
                current_peer[key] = val

    # WGR-001: Missing Post-Quantum PresharedKey on Peer(s)
    peers_missing_psk = [i + 1 for i, p in enumerate(peers) if not BASE64_KEY_RE.match(p.get("presharedkey", ""))]
    if peers and peers_missing_psk:
        findings.append(
            Finding(
                rule_id="WGR-001",
                severity="CRITICAL",
                category="Post-Quantum PresharedKey",
                message=f"Peer block(s) #{', #'.join(map(str, peers_missing_psk[:4]))} lack a valid 256-bit 'PresharedKey'.",
                remediation="Generate a PSK ('wg genpsk') and add 'PresharedKey = <base64>' to each [Peer] for post-quantum defense-in-depth.",
            )
        )

    # WGR-002: Inline Plaintext / Placeholder PrivateKey
    priv_keys = iface.get("privatekey", [])
    bad_pub_peers = [i + 1 for i, p in enumerate(peers) if not BASE64_KEY_RE.match(p.get("publickey", ""))]
    if priv_keys or bad_pub_peers:
        reasons = []
        if priv_keys:
            reasons.append("inline plaintext 'PrivateKey' stored inside wg0.conf")
        if bad_pub_peers:
            reasons.append(f"invalid/placeholder 'PublicKey' in peer(s) #{', #'.join(map(str, bad_pub_peers[:3]))}")
        findings.append(
            Finding(
                rule_id="WGR-002",
                severity="CRITICAL",
                category="Key Isolation & Validity",
                message=f"Key hygiene issue: {'; '.join(reasons)}.",
                remediation="Remove inline 'PrivateKey' and load from chmod 600 file via 'PostUp = wg set %i private-key /etc/wireguard/private.key'.",
            )
        )

    # WGR-003: Overbroad Wildcard AllowedIPs (0.0.0.0/0 or ::/0)
    wildcard_peers = [
        i + 1
        for i, p in enumerate(peers)
        if re.search(r"\b(0\.0\.0\.0/0|::/0)\b", p.get("allowedips", ""))
    ]
    if wildcard_peers:
        findings.append(
            Finding(
                rule_id="WGR-003",
                severity="CRITICAL",
                category="Overbroad AllowedIPs Scope",
                message=f"Peer block(s) #{', #'.join(map(str, wildcard_peers[:4]))} allow wildcard '0.0.0.0/0' or '::/0' routing.",
                remediation="Restrict 'AllowedIPs' to explicit peer host masks (/32, /128) or specific private subnets.",
            )
        )

    # WGR-004: Dangerous PostUp / PostDown Hooks
    post_ups = iface.get("postup", [])
    post_downs = iface.get("postdown", [])
    dangerous_hooks = [h for h in (post_ups + post_downs) if DANGEROUS_HOOK_RE.search(h)]
    if dangerous_hooks:
        findings.append(
            Finding(
                rule_id="WGR-004",
                severity="HIGH",
                category="Unsafe Firewall / Hook Command",
                message="PostUp/PostDown contains overly permissive 'iptables -P FORWARD ACCEPT' or piped shell command.",
                remediation="Use explicit interface-scoped rules ('iptables -A FORWARD -i %i -j ACCEPT') without global ACCEPT policy.",
            )
        )

    # WGR-005: PostUp Without Matching PostDown Cleanup
    if post_ups and not post_downs:
        findings.append(
            Finding(
                rule_id="WGR-005",
                severity="HIGH",
                category="Uncleaned PostUp Rules",
                message="'PostUp' hook(s) configured without matching 'PostDown' teardown rules.",
                remediation="Add matching 'PostDown' rules to delete iptables/NAT entries cleanly when the tunnel shuts down.",
            )
        )

    # WGR-006: SaveConfig = true Drift Risk
    save_cfg_vals = [v.lower() for v in iface.get("saveconfig", [])]
    if "true" in save_cfg_vals:
        findings.append(
            Finding(
                rule_id="WGR-006",
                severity="MEDIUM",
                category="IaC State Drift (SaveConfig)",
                message="'SaveConfig = true' overwrites static wg0.conf with runtime state on interface shutdown.",
                remediation="Set 'SaveConfig = false' and manage peers deterministically via IaC/config files.",
            )
        )

    # WGR-007: Missing PersistentKeepalive on Endpoint Peer
    missing_keepalive = []
    for i, p in enumerate(peers):
        if p.get("endpoint"):
            ka = p.get("persistentkeepalive", "")
            if not ka.isdigit() or int(ka) < 10:
                missing_keepalive.append(i + 1)
    if missing_keepalive:
        findings.append(
            Finding(
                rule_id="WGR-007",
                severity="MEDIUM",
                category="NAT Keepalive Hygiene",
                message=f"Endpoint peer(s) #{', #'.join(map(str, missing_keepalive[:4]))} lack valid 'PersistentKeepalive' (>= 10s).",
                remediation="Set 'PersistentKeepalive = 25' on peers behind NAT/firewalls to prevent tunnel drops.",
            )
        )

    # WGR-008: Plaintext Public DNS Leak
    dns_vals = " ".join(iface.get("dns", []))
    if PUBLIC_DNS_RE.search(dns_vals):
        findings.append(
            Finding(
                rule_id="WGR-008",
                severity="MEDIUM",
                category="Public DNS Leak Risk",
                message=f"[Interface] DNS points to unencrypted public resolver ({dns_vals}).",
                remediation="Point 'DNS' to an internal VPN DNS resolver (e.g., 10.100.0.1) to prevent split-tunnel DNS leaks.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "WIREGUARD_HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "AT_RISK"

    return {
        "lineCount": len(lines),
        "peerCount": len(peers),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WireGuard Sec Guard — Zero-Dependency wg0.conf VPN Security Auditor"
    )
    parser.add_argument("conf_file", help="Path to WireGuard wg0.conf")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.conf_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    text = path.read_text(encoding="utf-8-sig")
    report = audit_wireguard_conf(text)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"WireGuard Sec Guard — {path.name}")
        print(
            f"Lines: {report['lineCount']} | Peers: {report['peerCount']} | "
            f"Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}"
        )
        if not report["findings"]:
            print("PASS: wg0.conf satisfies all 8 WireGuard VPN security & post-quantum checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
