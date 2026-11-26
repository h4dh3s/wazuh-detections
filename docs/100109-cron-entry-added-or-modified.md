# 100109: Scheduled Task/Job: Cron

| | |
|---|---|
| ATT&CK | T1053.003 (Persistence) |
| Platform | linux |
| Wazuh rule | `100109` level 8 |
| Sigma | `sigma/linux/100109-cron-entry-added-or-modified.yml` |

## Telemetry required
Wazuh syscheck monitoring of cron paths (see config/agent-syscheck-linux.xml). Rules 550 and 554 are the parents.

## Detection logic
Any addition or modification of /etc/crontab, the /etc/cron.* drop-in directories or per-user spool crontabs.

## Known false positives
Package installs and configuration management create and update cron files regularly. Level 8; raise it only after excluding managed hosts or correlating with a non-root writer.

## Evasion and blind spots
systemd timers, at jobs and anacron entries are separate persistence paths. Modifying a script that an existing cron entry already runs does not touch the cron file.

## Lab test (isolated VM only)
```
echo '* * * * * root /bin/true' | sudo tee /etc/cron.d/labtest   (remove afterwards)
```
Atomic Red Team reference: `Invoke-AtomicTest T1053.003 -ShowDetailsBrief`

## Evidence checklist
Copy `evidence/_template/` to `evidence/100109/` and fill it in. A rule counts as validated only when both files exist.

- [ ] `logtest.txt`: wazuh-logtest output showing rule 100109 firing on the captured event
- [ ] `alert.json`: the real alert from the manager after running the lab test
- [ ] Evasion attempt documented (what you tried, what happened)
- [ ] False-positive review against at least one baseline log set
