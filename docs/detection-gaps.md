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
| Status | ⚠️ Partial |
| Working | UNION / SELECT based payloads (100005 verified) |
| Not detected | OR-based payloads (`' OR '1'='1`) |
| Not verified | 100006 chaining and the Active Response block |

### Problem
The deployed 100005 already matches `%27`, so URL encoding alone does not explain the miss. 100005 is a child of the built-in rule **31103** (`if_sid 31103`): if 31103 does not fire for an OR-based payload, 100005 is never evaluated.

### Next steps
- Feed the exact `access_log` line of the OR-based request to `wazuh-logtest` and check whether 31103 fires
- If it does not, add a separate rule under the Apache access parent instead of under 31103
- Verify 100006 and the iptables block (see [T1190-sqli.md](T1190-sqli.md#validation))
