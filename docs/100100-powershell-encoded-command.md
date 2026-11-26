# 100100: PowerShell: encoded command

| | |
|---|---|
| ATT&CK | T1059.001 (Execution) |
| Platform | windows |
| Wazuh rule | `100100` level 10 |
| Sigma | `sigma/windows/100100-powershell-encoded-command.yml` |

## Telemetry required
Sysmon Event ID 1 (ProcessCreate) with OriginalFileName populated (Sysmon 10+).

## Detection logic
Matches powershell.exe by OriginalFileName (so renamed binaries are still caught) and an -EncodedCommand switch or any of its accepted abbreviations followed by a base64-looking blob of 16+ characters.

## Known false positives
Software deployment and management tools (SCCM/Intune agents, some RMM and backup agents) legitimately use encoded commands. Baseline by parent image and add exclusions on win.eventdata.parentImage.

## Evasion and blind spots
pwsh.exe (PowerShell 7) has a different OriginalFileName and is not covered. Commands delivered via stdin, -Command with obfuscation, or PowerShell hosted in other binaries (unmanaged PowerShell) do not match. Very short blobs under 16 characters are ignored by design.

## Lab test (isolated VM only)
```
powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```
Atomic Red Team reference: `Invoke-AtomicTest T1059.001 -ShowDetailsBrief   # pick an encoded-command test`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100100/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100100 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
