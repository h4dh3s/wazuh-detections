# 100106: Scheduled Task/Job: Scheduled Task

| | |
|---|---|
| ATT&CK | T1053.005 (Persistence) |
| Platform | windows |
| Wazuh rule | `100106` level 10 |
| Sigma | `sigma/windows/100106-schtasks-create-suspicious-action.yml` |

## Telemetry required
Sysmon Event ID 1 (ProcessCreate). For task creation through the API rather than schtasks.exe, add Windows Security 4698 as a follow-up rule.

## Detection logic
schtasks.exe creating a task whose action is a script engine, LOLBin, URL or a user-writable path.

## Known false positives
Software installers and IT automation that register tasks pointing at ProgramData or cmd /c wrappers. Allowlist by parent image and task name.

## Evasion and blind spots
Tasks created through COM/Task Scheduler APIs, PowerShell Register-ScheduledTask or XML import do not pass through this command-line pattern.

## Lab test (isolated VM only)
```
schtasks /create /tn LabTest /tr "powershell.exe -c whoami" /sc once /st 23:59   (delete with schtasks /delete /tn LabTest /f)
```
Atomic Red Team reference: `Invoke-AtomicTest T1053.005 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100106/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100106 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
