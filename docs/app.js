(() => {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };

  const BASE64_KEY_RE = /^[A-Za-z0-9+/]{42,43}=$/;
  const DANGEROUS_HOOK_RE = /(iptables\s+-P\s+FORWARD\s+ACCEPT|\b(curl|wget)\b.*\|\s*(ba)?sh)/i;
  const PUBLIC_DNS_RE = /\b(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)\b/;

  const VULNERABLE_SAMPLE = `[Interface]
Address = 10.100.0.1/24
PrivateKey = <REPLACE_WITH_PRIVATE_KEY>
DNS = 8.8.8.8
SaveConfig = true
PostUp = iptables -P FORWARD ACCEPT

[Peer]
PublicKey = CHANGEME_PUBLIC_KEY
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
`;

  const HARDENED_SAMPLE = `[Interface]
Address = 10.100.0.1/24
ListenPort = 51820
DNS = 10.100.0.1
SaveConfig = false
PostUp = wg set %i private-key /etc/wireguard/private.key; iptables -A FORWARD -i %i -j ACCEPT
PostDown = iptables -D FORWARD -i %i -j ACCEPT

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = vpn-peer.acme.example:51820
AllowedIPs = 10.100.0.2/32
PersistentKeepalive = 25
`;

  function auditWireguardConf(text) {
    const lines = text.split(/\r?\n/);
    const findings = [];

    let section = "";
    const iface = {};
    const peers = [];
    let currentPeer = null;

    for (const raw of lines) {
      const hashIdx = raw.indexOf("#");
      const code = (hashIdx === -1 ? raw : raw.slice(0, hashIdx)).trim();
      if (!code) continue;
      const low = code.toLowerCase();
      if (low === "[interface]") {
        section = "interface";
        currentPeer = null;
        continue;
      }
      if (low === "[peer]") {
        section = "peer";
        currentPeer = {};
        peers.push(currentPeer);
        continue;
      }
      const eq = code.indexOf("=");
      if (eq !== -1) {
        const key = code.slice(0, eq).trim().toLowerCase();
        const val = code.slice(eq + 1).trim();
        if (section === "interface") {
          if (!iface[key]) iface[key] = [];
          iface[key].push(val);
        } else if (section === "peer" && currentPeer) {
          currentPeer[key] = val;
        }
      }
    }

    const peersMissingPsk = peers
      .map((p, i) => (!BASE64_KEY_RE.test(p.presharedkey || "") ? i + 1 : null))
      .filter(Boolean);
    if (peers.length > 0 && peersMissingPsk.length > 0) {
      findings.push({
        rule_id: "WGR-001",
        severity: "CRITICAL",
        category: "Post-Quantum PresharedKey",
        message: `Peer block(s) #${peersMissingPsk.slice(0, 4).join(", #")} lack a valid 256-bit 'PresharedKey'.`,
        remediation: "Generate a PSK ('wg genpsk') and add 'PresharedKey = <base64>' to each [Peer] for post-quantum defense-in-depth.",
      });
    }

    const privKeys = iface.privatekey || [];
    const badPubPeers = peers
      .map((p, i) => (!BASE64_KEY_RE.test(p.publickey || "") ? i + 1 : null))
      .filter(Boolean);
    if (privKeys.length > 0 || badPubPeers.length > 0) {
      const reasons = [];
      if (privKeys.length > 0) reasons.push("inline plaintext 'PrivateKey' stored inside wg0.conf");
      if (badPubPeers.length > 0) reasons.push(`invalid/placeholder 'PublicKey' in peer(s) #${badPubPeers.slice(0, 3).join(", #")}`);
      findings.push({
        rule_id: "WGR-002",
        severity: "CRITICAL",
        category: "Key Isolation & Validity",
        message: `Key hygiene issue: ${reasons.join("; ")}.`,
        remediation: "Remove inline 'PrivateKey' and load from chmod 600 file via 'PostUp = wg set %i private-key /etc/wireguard/private.key'.",
      });
    }

    const wildcardPeers = peers
      .map((p, i) => (/\b(0\.0\.0\.0\/0|::\/0)\b/.test(p.allowedips || "") ? i + 1 : null))
      .filter(Boolean);
    if (wildcardPeers.length > 0) {
      findings.push({
        rule_id: "WGR-003",
        severity: "CRITICAL",
        category: "Overbroad AllowedIPs Scope",
        message: `Peer block(s) #${wildcardPeers.slice(0, 4).join(", #")} allow wildcard '0.0.0.0/0' or '::/0' routing.`,
        remediation: "Restrict 'AllowedIPs' to explicit peer host masks (/32, /128) or specific private subnets.",
      });
    }

    const postUps = iface.postup || [];
    const postDowns = iface.postdown || [];
    if (postUps.concat(postDowns).some((h) => DANGEROUS_HOOK_RE.test(h))) {
      findings.push({
        rule_id: "WGR-004",
        severity: "HIGH",
        category: "Unsafe Firewall / Hook Command",
        message: "PostUp/PostDown contains overly permissive 'iptables -P FORWARD ACCEPT' or piped shell command.",
        remediation: "Use explicit interface-scoped rules ('iptables -A FORWARD -i %i -j ACCEPT') without global ACCEPT policy.",
      });
    }

    if (postUps.length > 0 && postDowns.length === 0) {
      findings.push({
        rule_id: "WGR-005",
        severity: "HIGH",
        category: "Uncleaned PostUp Rules",
        message: "'PostUp' hook(s) configured without matching 'PostDown' teardown rules.",
        remediation: "Add matching 'PostDown' rules to delete iptables/NAT entries cleanly when the tunnel shuts down.",
      });
    }

    if ((iface.saveconfig || []).some((v) => v.toLowerCase() === "true")) {
      findings.push({
        rule_id: "WGR-006",
        severity: "MEDIUM",
        category: "IaC State Drift (SaveConfig)",
        message: "'SaveConfig = true' overwrites static wg0.conf with runtime state on interface shutdown.",
        remediation: "Set 'SaveConfig = false' and manage peers deterministically via IaC/config files.",
      });
    }

    const missingKeepalive = peers
      .map((p, i) => {
        if (!p.endpoint) return null;
        const ka = p.persistentkeepalive || "";
        return !/^\d+$/.test(ka) || parseInt(ka, 10) < 10 ? i + 1 : null;
      })
      .filter(Boolean);
    if (missingKeepalive.length > 0) {
      findings.push({
        rule_id: "WGR-007",
        severity: "MEDIUM",
        category: "NAT Keepalive Hygiene",
        message: `Endpoint peer(s) #${missingKeepalive.slice(0, 4).join(", #")} lack valid 'PersistentKeepalive' (>= 10s).`,
        remediation: "Set 'PersistentKeepalive = 25' on peers behind NAT/firewalls to prevent tunnel drops.",
      });
    }

    const dnsVals = (iface.dns || []).join(" ");
    if (PUBLIC_DNS_RE.test(dnsVals)) {
      findings.push({
        rule_id: "WGR-008",
        severity: "MEDIUM",
        category: "Public DNS Leak Risk",
        message: `[Interface] DNS points to unencrypted public resolver (${dnsVals}).`,
        remediation: "Point 'DNS' to an internal VPN DNS resolver (e.g., 10.100.0.1) to prevent split-tunnel DNS leaks.",
      });
    }

    const penalty = findings.reduce((sum, f) => sum + (SEVERITY_PENALTY[f.severity] || 10), 0);
    const score = Math.max(0, 100 - penalty);
    const hasCrit = findings.some((f) => f.severity === "CRITICAL");
    const grade = score >= 85 && !hasCrit ? "WIREGUARD_HARDENED" : score >= 50 ? "NEEDS_HARDENING" : "AT_RISK";

    return { lineCount: lines.length, peerCount: peers.length, score, grade, findingCount: findings.length, findings };
  }

  const confInput = document.getElementById("confInput");
  const metaLine = document.getElementById("metaLine");
  const scoreSummary = document.getElementById("scoreSummary");
  const findingsList = document.getElementById("findingsList");

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function render() {
    const report = auditWireguardConf(confInput.value || "");
    metaLine.textContent = `${report.lineCount} line(s) · ${report.peerCount} peer(s)`;
    scoreSummary.textContent = `${report.score}/100 (${report.grade}) · ${report.findingCount} finding(s)`;
    scoreSummary.classList.remove("score-pass", "score-warn", "score-fail");
    scoreSummary.classList.add(report.grade === "WIREGUARD_HARDENED" ? "score-pass" : report.grade === "NEEDS_HARDENING" ? "score-warn" : "score-fail");

    clearEl(findingsList);
    if (report.findings.length === 0) {
      const ok = document.createElement("div");
      ok.className = "pass-card";
      ok.textContent = "PASS: wg0.conf satisfies all 8 WireGuard VPN security & post-quantum checks.";
      findingsList.appendChild(ok);
      return;
    }

    for (const f of report.findings) {
      const card = document.createElement("article");
      card.className = `finding-card sev-${f.severity}`;
      const top = document.createElement("div");
      top.className = "finding-top";
      const tag = document.createElement("span");
      tag.className = "sev-tag";
      tag.textContent = f.severity;
      const title = document.createElement("span");
      title.textContent = `${f.rule_id} · ${f.category}`;
      top.appendChild(tag);
      top.appendChild(title);
      const msg = document.createElement("div");
      msg.className = "finding-msg";
      msg.textContent = f.message;
      const fix = document.createElement("div");
      fix.className = "finding-fix";
      fix.textContent = `Remediation: ${f.remediation}`;
      card.appendChild(top);
      card.appendChild(msg);
      card.appendChild(fix);
      findingsList.appendChild(card);
    }
  }

  document.getElementById("loadVulnerableBtn").addEventListener("click", () => { confInput.value = VULNERABLE_SAMPLE; render(); });
  document.getElementById("loadHardenedBtn").addEventListener("click", () => { confInput.value = HARDENED_SAMPLE; render(); });
  document.getElementById("auditBtn").addEventListener("click", render);
  document.getElementById("fileInput").addEventListener("change", (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => { confInput.value = String(reader.result || ""); render(); };
    reader.readAsText(file);
  });

  confInput.value = VULNERABLE_SAMPLE;
  render();
})();
