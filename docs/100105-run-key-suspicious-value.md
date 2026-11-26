# 100105: Boot or Logon Autostart: Registry Run keys

| | |
|---|---|
| ATT&CK | T1547.001 (Persistence) |
| Platform | windows |
| Wazuh rule | `100105` level 8 |
| Sigma | `sigma/windows/100105-run-key-suspicious-value.yml` |

## Telemetry required
Sysmon Event ID 13 (RegistryEvent: value set) covering the Run/RunOnce keys.

## Detection logic
A value written under a Run or RunOnce key that points to a script engine, a LOLBin or a user-writable location. Restricting on the value keeps noise lower than alerting on every Run key write.

## Known false positives
Per-user applications that install under AppData (collaboration clients, updaters). Level is 8 for that reason: tune by writing process (win.eventdata.image) before raising it.

## Evasion and blind spots
Other autostart locations (services, scheduled tasks, WMI subscriptions, Startup folder) are not covered. Payloads placed in Program Files-style paths avoid the value filter.

## Lab test (isolated VM only)
```
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /t REG_SZ /d "C:\Windows\System32\cmd.exe /c echo lab"   (remove afterwards)
```
Atomic Red Team reference: `Invoke-AtomicTest T1547.001 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100105/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100105 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
