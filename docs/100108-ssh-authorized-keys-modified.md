# 100108: Account Manipulation: SSH Authorized Keys

| | |
|---|---|
| ATT&CK | T1098.004 (Persistence) |
| Platform | linux |
| Wazuh rule | `100108` level 10 |
| Sigma | `sigma/linux/100108-ssh-authorized-keys-modified.yml` |

## Telemetry required
Wazuh syscheck monitoring of SSH key paths (see config/agent-syscheck-linux.xml). Rules 550 (modified) and 554 (added) are the parents.

## Detection logic
Any addition or modification of an authorized_keys or authorized_keys2 file under a .ssh directory.

## Known false positives
Provisioning tools (Ansible, cloud-init) and administrators rotating keys. Correlate with change windows or the acting process if whodata is enabled.

## Evasion and blind spots
Keys placed through sshd_config AuthorizedKeysFile redirection, or writes before the agent starts, are missed. Interval-based scans delay detection; use realtime or whodata.

## Lab test (isolated VM only)
```
echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabTestKeyOnly lab" >> ~/.ssh/authorized_keys   (remove the line afterwards)
```
Atomic Red Team reference: `Invoke-AtomicTest T1098.004 -ShowDetailsBrief   # (Atomic Red Team's Linux tests run via the same framework)`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100108/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100108 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
