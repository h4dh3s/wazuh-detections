# 100107: Indicator Removal: Clear Windows Event Logs

| | |
|---|---|
| ATT&CK | T1070.001 (Defense Evasion) |
| Platform | windows |
| Wazuh rule | `100107` level 12 |
| Sigma | `sigma/windows/100107-wevtutil-clear-log.yml` |

## Telemetry required
Sysmon Event ID 1 (ProcessCreate). Pair with Windows Security 1102 / System 104 for logs cleared by other tools.

## Detection logic
wevtutil.exe invoked with the cl or clear-log verb against any channel.

## Known false positives
Rare. Some imaging, lab-reset and maintenance scripts clear logs; confirm with the change record.

## Evasion and blind spots
PowerShell Clear-EventLog, direct API calls or stopping the logging service do not use wevtutil. Sysmon itself must be running when the command executes.

## Lab test (isolated VM only)
```
wevtutil cl Application   (lab VM only)
```
Atomic Red Team reference: `Invoke-AtomicTest T1070.001 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100107/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100107 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
