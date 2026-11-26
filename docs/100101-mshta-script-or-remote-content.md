# 100101: System Binary Proxy Execution: Mshta

| | |
|---|---|
| ATT&CK | T1218.005 (Defense Evasion) |
| Platform | windows |
| Wazuh rule | `100101` level 10 |
| Sigma | `sigma/windows/100101-mshta-script-or-remote-content.yml` |

## Telemetry required
Sysmon Event ID 1 (ProcessCreate).

## Detection logic
mshta.exe whose command line carries a URL or an inline vbscript:/javascript: scheme, which is how it is abused to run attacker script without a local file.

## Known false positives
Legacy internal HTA applications that load from an intranet URL. Allowlist by exact URL or parent process.

## Evasion and blind spots
Local .hta files dropped to disk, or scripts launched through other proxies (wscript, rundll32 javascript), are not covered here.

## Lab test (isolated VM only)
```
mshta.exe vbscript:Close(MsgBox("lab test"))
```
Atomic Red Team reference: `Invoke-AtomicTest T1218.005 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100101/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100101 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
