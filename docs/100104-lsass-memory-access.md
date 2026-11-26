# 100104: OS Credential Dumping: LSASS Memory

| | |
|---|---|
| ATT&CK | T1003.001 (Credential Access) |
| Platform | windows |
| Wazuh rule | `100104` level 12 |
| Sigma | `sigma/windows/100104-lsass-memory-access.yml` |

## Telemetry required
Sysmon Event ID 10 (ProcessAccess). Your Sysmon config must log access to lsass.exe, otherwise this never fires.

## Detection logic
Access to lsass.exe with access masks commonly used to read memory (PROCESS_VM_READ combinations and PROCESS_ALL_ACCESS), excluding a small list of known system and AV processes.

## Known false positives
EDR/AV agents, backup agents and some monitoring tools. The exclusion list is a starting point and must be tuned per environment from real telemetry.

## Evasion and blind spots
Direct syscalls or kernel-level access skip user-mode access events. Dumping through a duplicated handle, comsvcs.dll MiniDump from an allowed parent, or an access mask outside the list is not matched. svchost and services are excluded and could be abused through masquerading.

## Lab test (isolated VM only)
```
Run only in an isolated lab: Invoke-AtomicTest T1003.001 -TestNumbers 1  (confirm numbering with -ShowDetailsBrief)
```
Atomic Red Team reference: `Invoke-AtomicTest T1003.001 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100104/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100104 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
