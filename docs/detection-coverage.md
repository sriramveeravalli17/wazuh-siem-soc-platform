# Detection coverage

| Rule | Level | Detects | MITRE ATT&CK |
|---|---|---|---|
| 100100 | 10 | 8+ SSH failures from one IP in 2 min | T1110.001 |
| 100101 | 12 | 20+ SSH failures from one IP in 5 min | T1110.001 |
| 100102 | 13 | SSH success from an IP that was brute-forcing | T1110, T1078 |
| 100103 | 10 | SSH user enumeration | T1087 |
| 100200 | 14 | vssadmin / wmic / wbadmin / bcdedit backup destruction | T1490 |
| 100201 | 13 | Process opening LSASS with dump-capable access mask | T1003.001 |
| 100202 | 10 | Executable dropped in Public / ProgramData / Temp | T1105 |
| 100203 | 7 | File with a ransomware extension created | T1486 |
| 100204 | 15 | 20+ encrypted files in 60 s on one host | T1486 |
| 100205 | 10 | Service installed from a temp path or via cmd/powershell | T1543.003 |
| 100750 | 2 | MariaDB audit event (base) | - |
| 100751 | 10 | DROP TABLE / DATABASE / SCHEMA | T1485 |
| 100752 | 8 | GRANT ALL / WITH GRANT OPTION / CREATE USER | T1098 |
| 100753 | 10 | INTO OUTFILE / DUMPFILE / LOAD_FILE() | T1005 |
| 100759 | 12 | server_audit logging disabled | T1562.008 |
| 100760 | 5 | DB failed login | - |
| 100761 | 10 | DB brute force | T1110 |
| 100821 | 3 | Docker CLI executed (auditd base) | - |
| 100822 | 12 | `--privileged` container | T1611, T1610 |
| 100823 | 12 | docker.sock mounted into a container | T1611 |
| 100824 | 10 | Host pid/net/ipc/uts namespace shared | T1611 |
| 100825 | 10 | Dangerous capability added | T1611 |
| 100826 | 10 | Sensitive host path bind-mounted | T1611 |
| 100827 | 10 | seccomp / AppArmor unconfined | T1562.001 |
| 100828 | 8 | Shell exec'd into a running container | T1609 |
| 100829 | 10 | 10+ `docker run` in 60 s | T1496, T1610 |
| 100833 | 13 | Running image not in digest allow-list | T1525, T1610 |
| 100834 | 5 | Running image has no registry digest | T1525 |
| 100835 | 3 | Falco event (base) | - |
| 100836 | 8 | Falco Notice / Warning | T1610 |
| 100837 | 12 | Falco Error and above | T1610, T1611 |
| 100841 | 12 | docker-listener wodle stopped | T1562.001 |
| 100842 | 10 | Agent disconnected | T1562.001 |

## Known gaps

| Gap | Why it matters | Planned fix |
|---|---|---|
| Alerts stored only on the manager | An attacker on the manager can erase evidence | Off-host forwarding |
| Image check runs hourly | A malicious image can run for up to 1 h | Signed images (cosign) + admission control |
| No automatic response | Analyst must isolate by hand | Active Response on 100204 / 100837 |
| Falco default ruleset untuned | Noisy on the SIEM's own FIM reads | Baseline week, then tune |
