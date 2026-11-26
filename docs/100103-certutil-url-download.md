# 100103: Ingress Tool Transfer: certutil download

| | |
|---|---|
| ATT&CK | T1105 (Command and Control) |
| Platform | windows |
| Wazuh rule | `100103` level 10 |
| Sigma | `sigma/windows/100103-certutil-url-download.yml` |

## Telemetry required
Sysmon Event ID 1 (ProcessCreate).

## Detection logic
certutil.exe with -urlcache or -verifyctl and an HTTP(S) URL, a common living-off-the-land download primitive.

## Known false positives
Administrators fetching CRLs or certificates with certutil -urlcache against internal PKI URLs. Allowlist the internal PKI hosts.

## Evasion and blind spots
Other LOLBins (bitsadmin, curl.exe, PowerShell Invoke-WebRequest) are separate rules. Obfuscated switch spellings such as /urlcache are not matched.

## Lab test (isolated VM only)
```
certutil.exe -urlcache -split -f https://example.invalid/test.txt %TEMP%\test.txt
```
Atomic Red Team reference: `Invoke-AtomicTest T1105 -ShowDetailsBrief   # pick the certutil test`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100103/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100103 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
