# T1190 — Exploit Public-Facing Application (SQL Injection)

## Overview

| Item | Detail |
|------|--------|
| MITRE Technique | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| Attacker VM | Kali Linux |
| Target VM | Rocky Linux 9 (Apache) |
| Detection | Wazuh custom rule 100005 (child of built-in 31103) — **verified** |
| Escalation | Chained rule 100006 (5 in 60s, same IP) — **written, not verified** |
| Response | Active Response iptables block on 100006 — **configured, not verified** |

---

## Attack

```bash
# Kali Linux — SQLi payloads via curl (URL-encoded)
curl "http://<Rocky_IP>/index.php?id=1'%20union%20select%201%2C2%2C3--"
curl "http://<Rocky_IP>/index.php?id=1'%20or%20'1'%27%3D'1"
curl "http://<Rocky_IP>/?search=admin'%20drop%20table%20users--"
```

Apache `access_log` records them URL-encoded, e.g. `GET /?id=1%27%20union%20select%201%2C2%2C3--`.

---

## Detection Rules (as deployed)

### Base rule — single SQLi attempt (verified)

```xml
<group name="web,sqli,">
  <rule id="100005" level="10">
    <if_sid>31103</if_sid>
    <url>union|select|insert|drop|delete|update|cast|exec|declare|--|%27|%3B</url>
    <description>SQL Injection attempt detected</description>
    <mitre>
      <id>T1190</id>
    </mitre>
  </rule>
</group>
```

100005 only runs after the built-in rule **31103** (`SQL injection attempt.`) fires. A payload that 31103 does not match can never reach 100005, whatever 100005's own pattern says.

Verified: after a manager restart and **new** attack traffic, `alerts.log` shows `Rule: 100005 (level 10) -> 'SQL Injection attempt detected'`, visible in Kibana with T1190.

### Chained rule — 5+ attempts from same IP within 60s (not verified)

```xml
<rule id="100006" level="12" frequency="5" timeframe="60">
  <if_matched_sid>100005</if_matched_sid>
  <same_source_ip />
  <description>SQL Injection Brute Attack - 5 attempts in 60s - MITRE T1190</description>
  <mitre>
    <id>T1190</id>
  </mitre>
</rule>
```

---

## Active Response (configured, not verified)

Intended to block the attacker IP via iptables for 300 seconds when 100006 fires.

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100006</rules_id>
  <timeout>300</timeout>
</active-response>
```

---

## Validation

| Step | Status |
|------|--------|
| SQLi requests logged in Apache `access_log` | ✅ |
| Parent 31103 fires | ✅ |
| 100005 alert after restart + new traffic | ✅ |
| 100006 level 12 alert on 5+ attempts in 60s | ⏳ not verified |
| iptables rule added on Rocky, re-attack dropped, removed after 300s | ⏳ not verified |

To verify 100006 and the block:
1. Send 5+ SQLi payloads from Kali within 60s
2. Confirm level 12 alert (100006) in `alerts.json`
3. On Rocky: `iptables -L -n | grep <Kali_IP>`
4. Re-attempt from Kali — connection should drop; after 300s the rule should be gone

---

## Lessons Learned

- Wazuh loads rules into memory: edit → `wazuh-control restart` → **new** traffic → check alerts. Old log lines are not re-evaluated.
- When a child rule does not fire, check the parent (`if_sid`) first.
- In the Docker deployment `local_rules.xml` lives inside the manager container, not on the host.
- Details: [soc-detection-notes · sqli-custom-rule-not-firing](https://github.com/zeldaim/soc-detection-notes/blob/main/troubleshooting/wazuh-rules/sqli-custom-rule-not-firing.md)
