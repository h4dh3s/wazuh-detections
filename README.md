# wazuh-detections

Wazuh rules for common ATT&CK techniques, each with a Sigma equivalent, known false positives, evasion notes and a lab test. Built to be read critically: every rule documents what it misses.

## Status
- Rule logic is unit-tested locally (`python tools/check.py`): XML well-formedness, unique IDs, field regexes against positive and negative events.
- **Validation in a real Wazuh manager is tracked per rule** in `evidence/<id>/`. Until a rule has `logtest.txt` and `alert.json` there, treat it as unvalidated.

## Coverage
| Rule ID | ATT&CK | Technique | Tactic | Platform | Level | Notes |
|---|---|---|---|---|---|---|
| 100100 | T1059.001 | PowerShell: encoded command | Execution | windows | 10 | [doc](docs/100100-powershell-encoded-command.md) |
| 100101 | T1218.005 | System Binary Proxy Execution: Mshta | Defense Evasion | windows | 10 | [doc](docs/100101-mshta-script-or-remote-content.md) |
| 100102 | T1218.010 | System Binary Proxy Execution: Regsvr32 | Defense Evasion | windows | 10 | [doc](docs/100102-regsvr32-scrobj-or-remote-sct.md) |
| 100103 | T1105 | Ingress Tool Transfer: certutil download | Command and Control | windows | 10 | [doc](docs/100103-certutil-url-download.md) |
| 100104 | T1003.001 | OS Credential Dumping: LSASS Memory | Credential Access | windows | 12 | [doc](docs/100104-lsass-memory-access.md) |
| 100105 | T1547.001 | Boot or Logon Autostart: Registry Run keys | Persistence | windows | 8 | [doc](docs/100105-run-key-suspicious-value.md) |
| 100106 | T1053.005 | Scheduled Task/Job: Scheduled Task | Persistence | windows | 10 | [doc](docs/100106-schtasks-create-suspicious-action.md) |
| 100107 | T1070.001 | Indicator Removal: Clear Windows Event Logs | Defense Evasion | windows | 12 | [doc](docs/100107-wevtutil-clear-log.md) |
| 100108 | T1098.004 | Account Manipulation: SSH Authorized Keys | Persistence | linux | 10 | [doc](docs/100108-ssh-authorized-keys-modified.md) |
| 100109 | T1053.003 | Scheduled Task/Job: Cron | Persistence | linux | 8 | [doc](docs/100109-cron-entry-added-or-modified.md) |

## Use
1. Copy `rules/*.xml` to `/var/ossec/etc/rules/` on the manager, then restart it.
2. Linux FIM rules need the syscheck directories in `config/agent-syscheck-linux.xml`.
3. Windows rules need Sysmon with ProcessCreate, ProcessAccess (lsass) and RegistryEvent logging enabled.
4. Test with `/var/ossec/bin/wazuh-logtest` using the lab commands in each doc.

## Assumptions to verify on your Wazuh version
- The decoder name `windows_eventchannel` and the field names under `win.eventdata.*` and `win.system.*`.
- `negate="yes"` on `<field>` and `type="pcre2"` behavior.
- Parent rules 550 and 554 (syscheck modified/added) and the `<mitre>` tag.

Findings from these checks should go into the rule docs.

## Rules of the repo
Lab telemetry only. No logs, hostnames, IPs or rule content from an employer or client environment.

## Roadmap
- Linux auditd rules (execve arguments with spaces are hex-encoded in audit logs, so they need a decoding step).
- Network-based rules from Zeek and Suricata logs.
- Replay datasets with expected alerts.
