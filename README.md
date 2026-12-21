# Home SOC Lab

![Wazuh](https://img.shields.io/badge/Wazuh-4.9.0-blue) ![ELK](https://img.shields.io/badge/ELK-Stack-005571) ![Terraform](https://img.shields.io/badge/Terraform-IaC-7B42BC) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)

A home SOC environment built from scratch — threat detection rules, active response, and IaC automation targeting a cloud security career.

> **Status:** Archived lab — active detection rules moved to [soc-detection-notes](https://github.com/zeldaim/soc-detection-notes). This repo keeps the original 2026-04 – 05 first home SOC lab (Wazuh 4.9 + ELK) plus the later replay and Zabbix-vs-Wazuh experiments (2026-12); related work continues in [ml_detection](https://github.com/zeldaim/ml_detection) and [reservoir-rtu-lab](https://github.com/zeldaim/reservoir-rtu-lab).
> Replay (2026-12-20): [`docs/replay-2026-12-20.md`](docs/replay-2026-12-20.md) · Zabbix vs Wazuh homelab: [`homelab-zabbix-wazuh/`](homelab-zabbix-wazuh/)
> Troubleshooting log: [`docs/troubleshooting.md`](docs/troubleshooting.md) · Open gaps: [`docs/detection-gaps.md`](docs/detection-gaps.md) · Upstream reports: [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029)

---

## Repository layout
```
docs/                      시나리오별 기록 · 탐지 공백 · 트러블슈팅 · 재현 결과 (replay-2026-12-20.md)
homelab-zabbix-wazuh/      재현 환경 (docker compose: Zabbix 7.0 + FortiGate 모사 + Wazuh 4.9.0)
  wazuh/config/local_rules.xml   현재 룰 모음 (100001 · 100002 · 100004 · 100005 · 100006 · 100007 · 100008)
  tests/replay.py                공격/정상 로그 재생 시험 (logtest, 17건)
  tests/live_replay.py           실제 분석기(alerts.json) 시험 (18건, Active Response 포함)
  tests/sqli_corpus.py           공개 SQLi 페이로드 344개 + 정상 검색어 389개 측정
  docs/img/                      구성도 · Zabbix 화면 캡처
```

## Architecture

```mermaid
graph TB
  subgraph VMware["VMware Workstation Pro (Host)"]
    subgraph Rocky["Rocky Linux 9 — Management Server"]
      subgraph ELK["ELK Stack (Docker)"]
        ES["Elasticsearch :9201"]
        KB["Kibana :5601"]
        LS["Logstash :5044"]
        FB["Filebeat"]
      end
      subgraph Wazuh["Wazuh 4.9.0 (Docker single-node)"]
        WD["Dashboard :443"]
        WI["Indexer :9200"]
        WM["Manager :1514"]
      end
      TF["Terraform IaC\nmodules/elk · modules/aws · LocalStack 3.0.0"]
    end
    Kali["Kali Linux\nAttacker VM · Wazuh agent"]
    Win["Windows 10\nVictim VM · Sysmon + Wazuh agent"]
  end

  GH["GitHub Actions CI\nterraform validate"]
  PF["Portfolio\nhome-soc-lab · TIL · Notion"]

  Kali -->|"attacks"| Win
  Kali -->|"agent logs"| WM
  Win -->|"Sysmon events"| WM
  ELK <-->|"log forwarding"| Wazuh
  TF -.->|"CI trigger"| GH
  Rocky -.->|"portfolio"| PF
```

---

## Detection Scenarios

### T1046 — Network Service Scanning (Nmap)
- **Attack**: Nmap port scan from Kali → Rocky
- **Detection**: Wazuh custom rule on multiple connection attempts in short window
- **Validation**: Alert triggered and visible on Kibana SOC dashboard

### T1190 — Exploit Public-Facing Application (SQL Injection)
- **Attack**: SQLi payloads via curl from Kali → Apache on Rocky
- **Detection**: Custom rule 100005 (child of built-in 31103) — level 10 alert per attempt ✅ verified
- **Escalation**: Chained rule 100006 — 5+ attempts from same IP within 60s → level 12 — ✅ fires on the 5th attempt (logtest replay, 2026-12-20)
- **Response**: Active Response iptables block (timeout 300s) on 100006 — ⏳ configured, still not verified
- **Gap (closed in replay)**: OR-based / `DROP` / `'--` payloads missed by 100005 are caught by improved rule 100007 (0 false positives on 8 benign requests) — see [detection-gaps](docs/detection-gaps.md)

### T1110 — Brute Force (SSH)
- **Attack**: Hydra SSH brute-force from Kali → Rocky
- **Detection**: Rule chaining — 5+ failed logins within 60s → escalated alert
- **Gap (fixed)**: failures for non-existent users (rule 5710) bypassed 100001 → rule 100002 added (replay 2026-12-20)
- **Response**: Active Response iptables block
- **Validation**: Block confirmed, subsequent connections dropped

### T1547 — Boot or Logon Autostart Execution (Persistence)
- **Attack**: Registry Run key modification on Windows 10
- **Detection (FIM)**: Wazuh registry monitoring on `...\CurrentVersion\Run` → rule 752 `Registry Value Entry Added` ✅ verified (periodic scan, not real-time)
- **Detection (Sysmon EventID 13)**: ❌ events reach `archives.json` but the Sysmon rule chain never alerts. Traced down to the level-0 parent chain and reported upstream: [#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029) (`if_sid` under Sysmon parents fails in live analysis on 4.9.0, `if_group` worked for EventID 10, `wazuh-logtest` disagrees with live results). Others have since reproduced it ([#38098](https://github.com/wazuh/wazuh/issues/38098)).
- **Status**: Partial — FIM working, Sysmon path open

---

## Stack

| Layer | Technology | Detail |
|-------|-----------|--------|
| Virtualization | VMware Workstation Pro | 3-VM setup |
| Management OS | Rocky Linux 9 | RHEL-aligned, Docker host |
| Attacker VM | Kali Linux | Nmap, Hydra, SQLi |
| Victim VM | Windows 10 | Sysmon + Wazuh agent |
| SIEM | Wazuh 4.9.0 | Single-node Docker |
| Log platform | ELK Stack | ES 9201 / Kibana 5601 / Logstash 5044 |
| Log shipper | Filebeat | Rocky → Logstash |
| IaC | Terraform | ELK containers (Docker provider) + AWS module (LocalStack). Wazuh itself was deployed manually from `wazuh-docker` v4.9.0, not by Terraform |
| CI | GitHub Actions | `terraform validate` on push |

---

## IaC Structure

```
terraform-soc/
├── .github/workflows/terraform.yml   # CI: terraform validate
├── main.tf                           # provider + module calls
└── modules/
    ├── elk/                          # Elasticsearch + Kibana containers
    └── aws/                          # VPC + SG + EC2 (LocalStack)
```

→ [terraform-soc repo](https://github.com/zeldaim/terraform-soc)

---

## Key Troubleshooting

Summary of 12 cases (Korean): [`docs/troubleshooting.md`](docs/troubleshooting.md) · full write-ups live in [soc-detection-notes](https://github.com/zeldaim/soc-detection-notes)

| Problem | Root Cause | Fix |
|---------|-----------|-----|
| SQLi custom rule 100005 never alerts | Rule edited but manager not restarted / checked pre-restart logs | Restart, then generate **new** traffic; check parent 31103 first |
| Nmap `-sS` leaves no log at all | SYN scan creates no application log; `log_format` missing in `localfile` | iptables `PORTSCAN:` logging → `/var/log/secure` (syslog) → rule 100004 under 4100 |
| Sysmon EventID 13 in archives, no alert | Sysmon rule chain with level-0 parents never fires in live analysis (4.9.0) | Unresolved — FIM used instead; reported upstream ([#35707](https://github.com/wazuh/wazuh/issues/35707), [#36029](https://github.com/wazuh/wazuh/issues/36029)) |
| `wazuh-logtest` says "Alert to be generated", live has none | logtest and live `analysisd` disagree for `if_sid` under Sysmon parents | Verify against live `alerts.json`, not logtest alone |
| Disk 100%, Docker reset | Long Nmap runs → iptables log flood → Wazuh queue grew to 30GB | Rebuild; iptables rate limit; monitor `/var/ossec/queue` |
| `docker cp` → Permission denied | Copied as root | `chown wazuh:wazuh` + `chmod 660` |
| Docker volume config reset on restart | Modified inside container | Edit host-side volume source directly |
| `.terraform/` exceeded GitHub size limit | Provider binary >100MB | `.gitignore` + `git filter-branch` |
| LocalStack latest version paywalled | Business model change | Pin to 3.0.0 |
| GitHub Actions PAT missing scope | Token lacked `workflow` permission | Re-issue token with `workflow` checked |

---

## Demo

[![Home SOC Lab Demo](https://img.youtube.com/vi/oV8DtGnOx90/0.jpg)](https://youtu.be/oV8DtGnOx90)

> Wazuh detection demo — T1046 real-time alert / T1110 results

---

## Resume Summary

> Built a home SOC lab from scratch using Wazuh 4.9.0 + ELK on Rocky Linux 9 (Docker); authored MITRE ATT&CK-mapped detection rules (T1046/T1110/T1190) and FIM-based T1547 detection; traced a Sysmon rule-chain failure to the level-0 parent chain and reported it to Wazuh (#35707, #36029, since reproduced by others); provisioned the ELK containers with Terraform (`terraform validate` in GitHub Actions).

---

## Roadmap (original plan, 2026-05 — kept for reference)

This lab stopped here; the later topics were done in other repositories (see Status at the top).

- [ ] Week 5 — portfolio documentation + Kibana dashboard recording
- [ ] Week 6 — red team scenario chaining (Metasploit, ATT&CK Navigator)
- [ ] Week 7 — data engineering pipeline (MySQL, statistical reporting)
- [ ] Week 8 — ML-based anomaly detection (Isolation Forest)
- [ ] Week 9 — AWS cloud expansion (GuardDuty, Lambda auto-response)

---

## Related Repos

| Repo | Purpose |
|------|---------|
| [TIL](https://github.com/zeldaim/TIL) | Daily learning notes |
| [terraform-soc](https://github.com/zeldaim/terraform-soc) | Terraform IaC code |
