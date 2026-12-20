# Detection Gaps

Known detection gaps and pending improvements in this SOC lab.

---

## T1547.001 — Registry Run Key Persistence (Sysmon EventID 13)

| Item | Detail |
|------|--------|
| Status | ⚠️ Sysmon path unresolved · FIM path working |
| Working alternative | Wazuh FIM registry monitoring → rule 752 `Registry Value Entry Added to the System` |
| Reported upstream | [wazuh/wazuh#35707](https://github.com/wazuh/wazuh/issues/35707), [wazuh/wazuh#36029](https://github.com/wazuh/wazuh/issues/36029) |
| Priority | High |

### Problem
Sysmon EventID 13 events reach the manager (`archives.json`, decoder `windows_eventchannel`), but no rule in the chain `60000 → 60004 → 61600 → 92300` ever produces an alert, and custom rules chained under it never fire. Security-channel events (e.g. 60106 Windows logon) fire normally, so the gap is specific to the Sysmon chain.

### How it was narrowed down
1. Windows: `Get-WinEvent` shows Sysmon EventID 13 for the test Run-key value
2. Manager: the same value is in `archives.json` → collection and transport work
3. `wazuh-logtest` Phase 2: field names are correct (`win.system.eventID`, `win.eventdata.targetObject`, `win.eventdata.image`)
4. Pasting the JSON into logtest decodes it as `json`, not `windows_eventchannel`, so logtest cannot exercise this chain → verify with live alerts only
5. `alerts.json`: 92300 fired 0 times → walked the parent chain backwards
6. In the container's ruleset, 61600 compared `severityValue` to `^INFORMATIONS$` while events carry `INFORMATION`. Correcting it (`docker cp` + `chown wazuh:wazuh` + `chmod 660` + restart) did **not** restore alerts

### Attempted (all failed for EventID 13)
- `if_sid 61600` / `if_sid 61615` + `targetObject` / `ruleName: T1547_Run_Key_Create`
- Overwriting 60004 / 61600 / 92300 with a higher level
- Independent rule with `<decoded_as>windows_eventchannel</decoded_as>`
- Independent rule with `<if_sid>60004</if_sid>`
- Removing `<category>ossec</category>` from 60000

### What the upstream reports show
- **#36029 (filed here, Sysmon EventID 10):** in Wazuh 4.9.0, custom rules chained with `if_sid` under built-in Sysmon rules produce 0 alerts in live `analysisd`, while the same rules worked in 4.7.5 (1,032 alerts). Switching to `if_group` (`sysmon_event_10`) restored alerts (11). `wazuh-logtest` reports "Alert to be generated" for the failing `if_sid` rule — logtest and live analysis disagree.
- A follow-up comment on #36029 found that raising the level-0 parent (61612) to level 1 restores `if_sid` chaining → points at level-0 parents not being carried through live correlation.
- [wazuh/wazuh#38098](https://github.com/wazuh/wazuh/issues/38098) (another user, cites #35707) reproduces the EventID 13 symptom and the same for EventID 11, including with `if_group=sysmon_event_13` — so the `if_group` workaround may **not** cover EventID 13.

### Next steps
- Re-test EventID 13 with `<if_group>sysmon_event_13</if_group>`
- Re-test with the level-0 parent (61615 / 61600) overwritten to level 1 via `overwrite="yes"` in `etc/rules/` (not by editing `ruleset/rules/`)
- Re-test on a current Wazuh release
- Keep FIM as the primary T1547 detection until one of the above is confirmed live

---

## T1190 — SQL Injection (OR-based payload)

| Item | Detail |
|------|--------|
| Status | ✅ Gap closed in a logtest replay (2026-12-20) and confirmed on live `alerts.json` (2026-12-21) · ⚠️ iptables block still unverified |
| Working | UNION / SELECT (100005) · all tested payload forms via the improved rule 100007 · chain 100006 / 100008 fires on the 5th attempt (logtest) |
| Not detected by original 100005 | `' OR '1'='1` (only built-in 31164, level 6), `OR 1=1`, `;DROP TABLE`, `admin'--` |
| Known false positive (original 100005) | `?q=select+a+hotel+in+seoul` |
| Not verified | The iptables block itself. Active Response *trigger* verified (test command ran when 100008 fired). Corpus numbers: [replay-2026-12-20.md](replay-2026-12-20.md#sqli-룰-측정-공개-페이로드-모음) |

### Problem
The deployed 100005 already matches `%27`, so URL encoding alone does not explain the miss. 100005 is a child of the built-in rule **31103** (`if_sid 31103`): if 31103 does not fire for an OR-based payload, 100005 is never evaluated.

### Confirmed 2026-12-20 (details: [replay-2026-12-20.md](replay-2026-12-20.md))
- 31103 does **not** fire for these inputs. Built-in 31164 (level 6) fires only for the quoted OR; the rest reach only 31100 (level 0), so 100005 is never evaluated.
- Fix: rule **100007** under parent 31100 with a PCRE2 pattern for SQL *syntax forms* (not bare keywords). 6/6 attack forms detected, 0/8 benign requests flagged. Test: `homelab-zabbix-wazuh/tests/replay.py`.

### Next steps
- ~~Feed the exact `access_log` line to `wazuh-logtest`~~ done
- ~~Add a separate rule under the Apache access parent instead of 31103~~ done (100007 / 100008)
- ~~Re-check 100007 / 100008 against live `alerts.json`~~ done (2026-12-21)
- Verify the iptables Active Response block (see [T1190-sqli.md](T1190-sqli.md#validation))
- Re-measure 100007 on a real access log (current numbers use a public payload list + documentation sentences)
