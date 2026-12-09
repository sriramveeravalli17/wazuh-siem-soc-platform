# Detection coverage

Generated from the rule files in [`rules/`](../rules). **327 custom rules** in 22 files, mapped to **80 MITRE ATT&CK techniques**.

| File | Rules | ID range | MITRE techniques |
|---|---|---|---|
| [`abuseipdb_rules.xml`](../rules/abuseipdb_rules.xml) | 7 | 100960–100966 | T1071, T1078 |
| [`anomaly_rules.xml`](../rules/anomaly_rules.xml) | 9 | 100940–100948 | T1499, T1110, T1078, T1562 |
| [`apparmor_rules.xml`](../rules/apparmor_rules.xml) | 18 | 101010–101027 | T1562.001, T1003, T1552.004, T1611, T1068, T1059, T1542 |
| [`claude_mcp_rules.xml`](../rules/claude_mcp_rules.xml) | 7 | 101030–101036 | - |
| [`cloud_multi_rules.xml`](../rules/cloud_multi_rules.xml) | 78 | 101110–101200 | T1556, T1484.002, T1098.003, T1098.001, T1556.006, T1136.003, T1078.004, T1110, T1562.008, T1651, T1485, T1562.001, T1562.007, T1552, T1530, T1098, T1098.004, T1578, T1531, T1550.001, T1599, T1490, T1648, T1580, T1619, T1555.006, T1110.001, T1114.003, T1564.008, T1528, T1567, T1114, T1567.001 |
| [`cloud_security_rules.xml`](../rules/cloud_security_rules.xml) | 12 | 101070–101081 | T1078.004, T1562.008, T1562.001, T1098.003, T1136.003, T1098.001, T1556.006, T1530, T1562.007, T1485, T1537 |
| [`dns_tunneling_rules.xml`](../rules/dns_tunneling_rules.xml) | 5 | 100970–100974 | T1071.004, T1048.003, T1132 |
| [`docker_cloud_rules.xml`](../rules/docker_cloud_rules.xml) | 13 | 101090–101103 | T1499, T1560, T1005, T1485, T1133, T1610, T1489, T1562.001, T1543.002, T1552.001 |
| [`fim_rules.xml`](../rules/fim_rules.xml) | 19 | 100920–100939 | T1486, T1485, T1098, T1556, T1547.001, T1053.005, T1105, T1059, T1222.002, T1053.003, T1543.002, T1546.004, T1562.001 |
| [`ioc_rules.xml`](../rules/ioc_rules.xml) | 9 | 100901–100909 | T1071, T1071.004, T1204, T1110, T1078 |
| [`isolation_rules.xml`](../rules/isolation_rules.xml) | 6 | 101060–101065 | T1486 |
| [`local_rules.xml`](../rules/local_rules.xml) | 84 | 100001–100882 | T1110.001, T1486, T1485, T1098, T1565.001, T1005, T1078, T1562.001, T1110, T1552, T1059, T1490, T1190, T1489, T1119, T1595, T1499, T1609, T1059.004, T1496, T1611, T1525, T1610 |
| [`local_rules_falco_exceptions.xml`](../rules/local_rules_falco_exceptions.xml) | 1 | 100950–100950 | - |
| [`log_integrity_rules.xml`](../rules/log_integrity_rules.xml) | 3 | 100790–100792 | T1070 |
| [`mariadb_fim_exceptions.xml`](../rules/mariadb_fim_exceptions.xml) | 1 | 100931–100931 | - |
| [`opa_rules.xml`](../rules/opa_rules.xml) | 9 | 101000–101008 | T1078, T1110, T1484, T1562.001 |
| [`ssh_bruteforce_rules.xml`](../rules/ssh_bruteforce_rules.xml) | 1 | 101050–101050 | T1110 |
| [`sysmon_exceptions.xml`](../rules/sysmon_exceptions.xml) | 10 | 100951–100989 | - |
| [`tetragon_command_rules.xml`](../rules/tetragon_command_rules.xml) | 10 | 100900–100918 | T1552.001, T1033, T1592 |
| [`usb_device_rules.xml`](../rules/usb_device_rules.xml) | 9 | 101040–101049 | T1091, T1052.001, T1200 |
| [`windows_ransomware_rules.xml`](../rules/windows_ransomware_rules.xml) | 7 | 100500–100506 | T1490, T1562.009, T1486, T1562.001, T1059.001, T1027, T1105, T1547.001 |
| [`yara_quarantine_rules.xml`](../rules/yara_quarantine_rules.xml) | 9 | 100980–100988 | T1204, T1027 |

---

## abuseipdb_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100966 | 3 | Sysmon: $(win.eventdata.image) connected to public IP $(win.eventdata.destinationIp):$(win.eventdata.destinationPort) | - |
| 100960 | 0 | AbuseIPDB: lookup result | - |
| 100961 | 3 | AbuseIPDB: $(abuseipdb.ipAddress) has no abuse reports (seen in rule $(abuseipdb.source.rule_id) on $(abuseipdb.source.agent_name)) | - |
| 100962 | 6 | AbuseIPDB: $(abuseipdb.ipAddress) reported for abuse, confidence $(abuseipdb.abuseConfidenceScore)% (rule $(abuseipdb.source.rule_id) on $(abuseipdb.source.agent_name)) | T1071 |
| 100963 | 10 | AbuseIPDB: $(abuseipdb.ipAddress) likely malicious, confidence $(abuseipdb.abuseConfidenceScore)%, $(abuseipdb.totalReports) reports (rule $(abuseipdb.source.rule_id) on $(abuseipdb.source.agent_name)) | T1071 |
| 100964 | 12 | AbuseIPDB: $(abuseipdb.ipAddress) known malicious, confidence $(abuseipdb.abuseConfidenceScore)%, $(abuseipdb.totalReports) reports (rule $(abuseipdb.source.rule_id) on $(abuseipdb.source.agent_name)) | T1071 |
| 100965 | 13 | AbuseIPDB: SUCCESSFUL LOGIN from abusive IP $(abuseipdb.ipAddress) (confidence $(abuseipdb.abuseConfidenceScore)%) on $(abuseipdb.source.agent_name) | T1078 |

## anomaly_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100940 | 0 | Anomaly detector: event | - |
| 100941 | 8 | Anomaly: alert volume spike on $(target_agent) - $(value) alerts in the last hour vs usual $(baseline_median) (threshold $(threshold)) | T1499 |
| 100942 | 10 | Anomaly: failed-login burst on $(target_agent) - $(value) in the last hour vs usual $(baseline_median) (threshold $(threshold)) | T1110 |
| 100943 | 7 | Anomaly: unusual number of successful logins on $(target_agent) - $(value) in the last hour vs usual $(baseline_median) | T1078 |
| 100944 | 10 | Anomaly: cluster of high-severity alerts on $(target_agent) - $(value) level-10+ alerts in the last hour vs usual $(baseline_median) | - |
| 100945 | 10 | Anomaly: $(target_agent) went silent - 0 alerts in the last hour, usually $(baseline_median) (agent stopped, network cut, or logging tampered with) | T1562 |
| 100946 | 6 | Anomaly: rule $(rule_id) (level $(rule_level)) fired on $(target_agent) for the first time in 7 days - $(rule_description) | - |
| 100947 | 3 | Anomaly detector: pipeline test event | - |
| 100948 | 5 | Anomaly detector: run failed - $(error) | - |

## apparmor_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101010 | 3 | AppArmor: event reported through auditd (comm $(audit.command), object $(audit.directory.name)) | - |
| 101011 | 3 | AppArmor: profile loaded or reloaded | - |
| 101012 | 10 | AppArmor: profile removed - that program is no longer confined (aa-disable / aa-teardown / apparmor_parser -R) | T1562.001 |
| 101013 | 3 | AppArmor: complain-mode profile logged an action it would deny in enforce mode | - |
| 101014 | 5 | AppArmor: action DENIED by profile (comm $(audit.command), object $(audit.directory.name)) | - |
| 101015 | 5 | AppArmor: action DENIED by profile | - |
| 101017 | 10 | AppArmor: confined process was DENIED access to a sensitive file (credentials, SSH keys, docker socket, kernel memory, Wazuh agent) | T1003, T1552.004 |
| 101018 | 10 | AppArmor: DENIED mount / ptrace / profile switch / privileged capability - possible container escape or privilege escalation attempt | T1611, T1068 |
| 101016 | 7 | AppArmor: confined process was DENIED executing a program | T1059 |
| 101019 | 10 | AppArmor: burst of denials on one host (15 in 2 minutes) - a confined process is probing its limits or a profile is broken | T1068 |
| 101020 | 12 | AppArmor: sudo command that disables or weakens AppArmor protection | T1562.001 |
| 101021 | 8 | AppArmor: apparmor.service stopped (expected only at shutdown) | T1562.001 |
| 101022 | 12 | AppArmor: profile DISABLED (entry added under /etc/apparmor.d/disable): $(file) | T1562.001 |
| 101023 | 10 | AppArmor: profile forced into complain mode (no longer blocks): $(file) | T1562.001 |
| 101026 | 3 | AppArmor: disable / complain override removed - profile enforcement restored: $(file) | - |
| 101024 | 10 | AppArmor: profile or configuration file DELETED: $(file) | T1562.001 |
| 101025 | 8 | AppArmor: profile or configuration file added or changed: $(file) | T1562.001 |
| 101027 | 8 | Bootloader defaults changed (kernel options such as apparmor=0 take effect at next boot): $(file) | T1562.001, T1542 |

## claude_mcp_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101030 | 3 | Claude: read-only Wazuh query - $(tool) | - |
| 101031 | 5 | Claude: shell command run as root on the manager | - |
| 101032 | 8 | Claude: repair requested on the manager - $(args) | - |
| 101033 | 3 | Claude: repair dry run, nothing changed - $(args) | - |
| 101034 | 3 | Claude: repair finished - $(args) | - |
| 101035 | 10 | Claude: repair FAILED - $(args) | - |
| 101036 | 5 | Claude: status report emailed to the alert recipient | - |

## cloud_multi_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101110 | 12 | Azure AD: sign-in protection or federation changed - $(activityDisplayName) by $(initiatedBy.user.userPrincipalName) | T1556, T1484.002 |
| 101111 | 10 | Azure AD: privilege or application permission granted - $(activityDisplayName) by $(initiatedBy.user.userPrincipalName) | T1098.003 |
| 101112 | 10 | Azure AD: application credential or owner added (backdoor risk) - $(activityDisplayName) by $(initiatedBy.user.userPrincipalName) | T1098.001 |
| 101113 | 10 | Azure AD: MFA removed - $(activityDisplayName) by $(initiatedBy.user.userPrincipalName) | T1556.006 |
| 101114 | 8 | Azure AD: account change - $(activityDisplayName) by $(initiatedBy.user.userPrincipalName) | T1136.003 |
| 101115 | 10 | Azure AD: risky sign-in ($(riskLevelDuringSignIn)) for $(userPrincipalName) from $(ipAddress) | T1078.004 |
| 101116 | 5 | Azure AD: failed sign-in for $(userPrincipalName) from $(ipAddress) (error $(status.errorCode)) | - |
| 101117 | 10 | Azure AD: 8+ failed sign-ins for $(userPrincipalName) in 2 minutes - password guessing | T1110 |
| 101120 | 12 | Azure: audit logging removed - $(OperationName) by $(Caller) | T1562.008 |
| 101121 | 10 | Azure: role assigned or role definition changed by $(Caller) | T1098.003 |
| 101122 | 10 | Azure: command or extension pushed into a virtual machine by $(Caller) - $(OperationName) | T1651 |
| 101125 | 10 | Azure: resource deleted - $(OperationName) by $(Caller) | T1485 |
| 101126 | 10 | Azure: security service or policy changed - $(OperationName) by $(Caller) | T1562.001 |
| 101123 | 8 | Azure: network security group changed - $(OperationName) by $(Caller) | T1562.007 |
| 101124 | 8 | Azure: storage keys read or key vault access changed - $(OperationName) by $(Caller) | T1552 |
| 101130 | 10 | GCP: service account key created by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1098.001 |
| 101141 | 5 | GCP: service account key creation was BLOCKED - attempt by $(gcp.protoPayload.authenticationInfo.principalEmail): $(gcp.protoPayload.status.message) | T1098.001 |
| 101131 | 8 | GCP: service account or role created/changed - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1136.003 |
| 101132 | 12 | GCP: resource opened to the public (allUsers) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1530 |
| 101133 | 10 | GCP: powerful role granted by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1098.003 |
| 101134 | 7 | GCP: access policy changed by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1098 |
| 101135 | 10 | GCP: instance metadata changed (SSH key or startup script injection) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1098.004 |
| 101136 | 12 | GCP: log exclusion created or changed (audit evasion) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.008 |
| 101137 | 10 | GCP: encryption key version destroyed by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1485 |
| 101138 | 8 | GCP: API or service disabled by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.001 |
| 101139 | 6 | GCP: virtual machine created or deleted - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1578 |
| 101140 | 12 | GCP: organisation security policy changed by $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.resourceName) | T1562.001 |
| 101142 | 8 | GCP: access policy change was REJECTED - attempt by $(gcp.protoPayload.authenticationInfo.principalEmail): $(gcp.protoPayload.status.message) | T1098 |
| 101167 | 8 | GCP: firewall rule created, changed or deleted - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.007 |
| 101165 | 12 | GCP: firewall rule opens the network to the whole internet (0.0.0.0/0) - by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.007 |
| 101166 | 6 | GCP: firewall DENY rule for the whole internet created or changed by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.007 |
| 101168 | 12 | GCP: audit log export or log storage removed/changed (audit evasion) - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.008 |
| 101169 | 10 | GCP: Pub/Sub topic or subscription deleted (this is how the logs reach Wazuh) - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1562.008 |
| 101171 | 8 | GCP: storage bucket permissions or settings changed - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1530 |
| 101170 | 12 | GCP: storage bucket opened to the public (allUsers) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1530 |
| 101172 | 10 | GCP: storage bucket deleted by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1485 |
| 101173 | 8 | GCP: service account, key or role removed/disabled - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1531 |
| 101174 | 10 | GCP: service account impersonated (token or signature issued) - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1550.001 |
| 101200 | 8 | GCP: service account impersonation attempt DENIED - $(gcp.protoPayload.methodName) on $(gcp.resource.labels.email_id) from $(gcp.protoPayload.requestMetadata.callerIp) | T1550.001 |
| 101175 | 10 | GCP: Cloud SQL database changed or deleted - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1485 |
| 101176 | 8 | GCP: network, route or peering changed - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1599 |
| 101177 | 8 | GCP: disk, snapshot or image deleted - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1490 |
| 101178 | 12 | GCP: project deleted or billing changed - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1485 |
| 101179 | 8 | GCP: code deployed to Cloud Functions / Cloud Run - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1648 |
| 101180 | 10 | GCP: secret deleted, destroyed or disabled - $(gcp.protoPayload.methodName) by $(gcp.protoPayload.authenticationInfo.principalEmail) | T1485 |
| 101183 | 7 | GCP: permission denied for $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.methodName) | T1580 |
| 101184 | 10 | GCP: 10+ permission-denied calls by $(gcp.protoPayload.authenticationInfo.principalEmail) in 5 minutes - someone is probing what they can do | T1580 |
| 101185 | 4 | GCP: file read from a storage bucket by $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.resourceName) | T1530 |
| 101186 | 10 | GCP: 60+ storage read events (about 30 files) by $(gcp.protoPayload.authenticationInfo.principalEmail) in 5 minutes - possible bulk download of data | T1530 |
| 101187 | 4 | GCP: storage contents listed by $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.resourceName) | T1619 |
| 101188 | 7 | GCP: secret value read by $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.resourceName) | T1555.006 |
| 101189 | 10 | GCP: 5+ secret values read by $(gcp.protoPayload.authenticationInfo.principalEmail) in 5 minutes - possible harvesting of secrets | T1555.006 |
| 101194 | 4 | Google sign-in event - $(gcp.protoPayload.methodName) for $(gcp.protoPayload.authenticationInfo.principalEmail) | T1078.004 |
| 101195 | 5 | Google sign-in FAILED for $(gcp.protoPayload.authenticationInfo.principalEmail) | T1110 |
| 101196 | 10 | Google: 8+ failed sign-ins for $(gcp.protoPayload.authenticationInfo.principalEmail) in 5 minutes - password guessing | T1110.001 |
| 101197 | 12 | Google flagged a sign-in as suspicious or disabled the account - $(gcp.protoPayload.methodName) for $(gcp.protoPayload.authenticationInfo.principalEmail) | T1078.004 |
| 101198 | 10 | Google: 2-step verification switched off for $(gcp.protoPayload.authenticationInfo.principalEmail) | T1556.006 |
| 101199 | 8 | Google: password or recovery details changed for $(gcp.protoPayload.authenticationInfo.principalEmail) - $(gcp.protoPayload.methodName) | T1098 |
| 101190 | 0 | GCP collection health: event | - |
| 101191 | 12 | GCP: Wazuh is NOT receiving Google Cloud logs for $(down_minutes)+ minutes - $(reason) | T1562.008 |
| 101192 | 5 | GCP: Wazuh is receiving Google Cloud logs again (was down about $(down_minutes) minutes) | - |
| 101193 | 3 | GCP collection health: pipeline test event | - |
| 101145 | 12 | Microsoft 365: inbox rule forwards or deletes mail for $(office365.UserId) - business email compromise pattern | T1114.003, T1564.008 |
| 101146 | 12 | Microsoft 365: mailbox forwarding set by $(office365.UserId) | T1114.003 |
| 101147 | 12 | Microsoft 365: audit logging or mail protection changed - $(office365.Operation) by $(office365.UserId) | T1562.008, T1562.001 |
| 101148 | 10 | Microsoft 365: mail flow rule created or changed by $(office365.UserId) | T1114.003 |
| 101149 | 10 | Microsoft 365: admin role granted by $(office365.UserId) | T1098.003 |
| 101150 | 10 | Microsoft 365: application consent or permission grant by $(office365.UserId) | T1528 |
| 101151 | 8 | Microsoft 365: anonymous sharing link created by $(office365.UserId) | T1567 |
| 101152 | 10 | Microsoft 365: 30+ files downloaded by $(office365.UserId) in 5 minutes - possible data theft | T1530 |
| 101154 | 5 | Microsoft 365: failed login for $(office365.UserId) from $(office365.ClientIP) | - |
| 101153 | 10 | Microsoft 365: 10+ failed logins for $(office365.UserId) in 2 minutes - password guessing | T1110 |
| 101155 | 10 | Microsoft 365: eDiscovery search results exported by $(office365.UserId) | T1114 |
| 101160 | 12 | GitHub: repository $(github.repo) made PUBLIC by $(github.actor) | T1567.001 |
| 101161 | 10 | GitHub: branch protection removed or overridden on $(github.repo) by $(github.actor) | T1562.001 |
| 101162 | 12 | GitHub: secret scanning or audit streaming switched off - $(github.action) by $(github.actor) | T1562.001 |
| 101163 | 10 | GitHub: repository $(github.repo) deleted or transferred by $(github.actor) | T1485 |
| 101164 | 8 | GitHub: new key, token or app access - $(github.action) by $(github.actor) | T1098.001 |

## cloud_security_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101070 | 12 | AWS: ROOT account console login from $(aws.sourceIPAddress) | T1078.004 |
| 101071 | 10 | AWS: console login WITHOUT MFA by $(aws.userIdentity.userName) from $(aws.sourceIPAddress) | T1078.004 |
| 101072 | 12 | AWS: audit logging tampered with - $(aws.eventName) by $(aws.userIdentity.arn) | T1562.008 |
| 101073 | 12 | AWS: security service switched off - $(aws.eventName) by $(aws.userIdentity.arn) | T1562.001 |
| 101074 | 12 | AWS: administrator rights granted - $(aws.eventName) by $(aws.userIdentity.arn) | T1098.003 |
| 101075 | 10 | AWS: new identity or credential - $(aws.eventName) by $(aws.userIdentity.arn) | T1136.003, T1098.001 |
| 101076 | 10 | AWS: MFA removed - $(aws.eventName) by $(aws.userIdentity.arn) | T1556.006 |
| 101077 | 12 | AWS: S3 public-access protection removed by $(aws.userIdentity.arn) | T1530 |
| 101078 | 8 | AWS: S3 bucket permissions changed - $(aws.eventName) on $(aws.requestParameters.bucketName) by $(aws.userIdentity.arn) | T1530 |
| 101079 | 10 | AWS: firewall (security group) opened to the whole internet by $(aws.userIdentity.arn) | T1562.007 |
| 101080 | 7 | AWS: security group changed - $(aws.eventName) by $(aws.userIdentity.arn) | T1562.007 |
| 101081 | 10 | AWS: data-protection change - $(aws.eventName) by $(aws.userIdentity.arn) | T1485, T1537 |

## dns_tunneling_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100970 | 5 | DNS: long subdomain label in $(win.eventdata.queryName) by $(win.eventdata.image) - possible DNS tunneling | T1071.004, T1048.003 |
| 100971 | 5 | DNS: very long query name ($(win.eventdata.queryName)) by $(win.eventdata.image) - possible DNS tunneling | T1071.004, T1048.003 |
| 100972 | 5 | DNS: encoded-looking subdomain in $(win.eventdata.queryName) by $(win.eventdata.image) - possible DNS tunneling | T1071.004, T1132 |
| 100973 | 0 | DNS: long but legitimate name (reverse lookup / service record) - expected | - |
| 100974 | 12 | DNS tunneling: 15+ suspicious DNS queries in 2 minutes from $(win.system.computer) (last: $(win.eventdata.queryName) by $(win.eventdata.image)) | T1071.004, T1048.003 |

## docker_cloud_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101090 | 10 | Docker: container $(docker.Actor.Attributes.name) ran out of memory and was killed | T1499 |
| 101092 | 7 | Docker: container $(docker.Actor.Attributes.name) exited with error code $(docker.Actor.Attributes.exitCode) | - |
| 101091 | 10 | Docker: container $(docker.Actor.Attributes.name) is in a crash loop (3+ failed exits in 1 hour) | T1499 |
| 101093 | 8 | Docker: container or image content taken out ($(docker.Action)) - $(docker.Actor.Attributes.name) | T1560, T1005 |
| 101094 | 6 | Docker: file copied out of container $(docker.Actor.Attributes.name) to the host | T1005 |
| 101095 | 10 | Docker: 10+ containers destroyed in 2 minutes - possible sabotage or clean-up of traces | T1485 |
| 101096 | 12 | Docker: 3+ volumes destroyed in 5 minutes - possible data destruction | T1485 |
| 101097 | 5 | Docker: image $(docker.Actor.Attributes.name) deleted | - |
| 101098 | 13 | Docker: daemon API is exposed on the network without TLS - anyone who can reach it controls the host | T1133, T1610 |
| 101099 | 8 | Docker: the Docker service stopped or failed on this host | T1489 |
| 101101 | 10 | Docker: daemon configuration file changed - $(file) | T1562.001 |
| 101102 | 10 | Docker: service unit changed - $(file) | T1543.002 |
| 101103 | 8 | Docker: registry credentials file changed - $(file) | T1552.001 |

## fim_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100920 | 12 | FIM: mass file modification - possible ransomware encryption | T1486 |
| 100921 | 12 | FIM: mass file deletion - possible ransomware or wiper | T1485, T1486 |
| 100922 | 10 | FIM: mass file creation | T1486 |
| 100923 | 12 | FIM: ransomware file extension or ransom note detected: $(file) | T1486 |
| 100930 | 7 | FIM: file with possible ransomware extension (.lck/.enc - also used by legitimate apps): $(file) | T1486 |
| 100924 | 12 | FIM: critical authentication file changed: $(file) | T1098, T1556 |
| 100925 | 12 | FIM: Windows persistence location changed (Startup/Task/GPO): $(file) | T1547.001, T1053.005 |
| 100929 | 3 | FIM: Windows Update scheduled task refreshed - expected | - |
| 100932 | 3 | FIM: built-in Windows scheduled task refreshed by the OS - expected: $(file) | - |
| 100933 | 3 | FIM: Windows SoftLanding task created/refreshed - expected: $(file) | - |
| 100934 | 3 | FIM: known vendor updater/autorun task re-registered - expected: $(file) | - |
| 100936 | 0 | FIM: routine temp-directory file churn (suppressed): $(file) | - |
| 100937 | 10 | FIM: script or binary dropped in Linux temp directory: $(file) | T1105, T1059 |
| 100938 | 10 | FIM: permissions changed on a file in Linux temp directory (chmod, e.g. download then +x): $(file) | T1105, T1222.002 |
| 100926 | 10 | FIM: Linux persistence location changed (cron/systemd/profile): $(file) | T1053.003, T1543.002, T1546.004 |
| 100927 | 10 | FIM: executable/script dropped in temp or shared-memory location: $(file) | T1105 |
| 100928 | 12 | FIM: Wazuh configuration or detection logic changed: $(file) | T1562.001 |
| 100939 | 3 | FIM: ar.conf timestamp refreshed by manager restart (content unchanged) - expected | - |
| 100935 | 3 | FIM: IOC list refreshed by the scheduled threat-intel export - expected: $(file) | - |

## ioc_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100901 | 12 | IOC: $(win.eventdata.image) connected to known-malicious IP $(win.eventdata.destinationIp):$(win.eventdata.destinationPort) | T1071 |
| 100902 | 12 | IOC: $(win.eventdata.image) looked up known-malicious domain $(win.eventdata.queryName) | T1071.004 |
| 100903 | 13 | IOC: known malware file $(syscheck.path) (sha256 $(syscheck.sha256_after)) | T1204 |
| 100904 | 10 | IOC: failed login from known-malicious IP $(srcip) | T1110 |
| 100905 | 13 | IOC: SUCCESSFUL login from known-malicious IP $(srcip) | T1078 |
| 100906 | 0 | IOC export: status | - |
| 100907 | 3 | IOC export: lists refreshed from $(sources) - $(ip) IPs, $(domain) domains, $(hash) hashes (changed: $(changed), reloaded: $(reloaded)) | - |
| 100908 | 7 | IOC export: source $(source) failed - $(error) | - |
| 100909 | 10 | IOC export problem ($(event)): $(why) | - |

## isolation_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101060 | 0 | Host isolation: response result | - |
| 101061 | 13 | Host isolation: $(host) was cut off from the network after rule $(trigger_rule) - only the Wazuh manager is reachable | T1486 |
| 101062 | 5 | Host isolation: $(host) is already isolated (rule $(trigger_rule) fired again) | - |
| 101063 | 8 | Host isolation: $(host) was released by $(user) | - |
| 101064 | 12 | Host isolation: FAILED on $(host) - $(why) | - |
| 101065 | 3 | Host isolation: $(event) on $(host), nothing was blocked | - |

## local_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100001 | 5 | sshd: authentication failed from IP 1.1.1.1. | - |
| 100620 | 12 | MISP: IOC match - $(misp.value) ($(misp.category)) | - |
| 100621 | 5 | MISP: lookup error - $(misp.error) | - |
| 100199 | 10 | RDP brute force: 6+ failed logons from $(win.eventdata.ipAddress) in 120s | T1110.001 |
| 100100 | 12 | Malware Detected - Isolate Endpoint | - |
| 100507 | 12 | Possible Ransomware Encrypted File Detected (.locked) | T1486 |
| 100508 | 12 | Possible Ransomware Encrypted File Detected (.crypt) | T1486 |
| 100509 | 12 | Possible Ransomware Encrypted File Detected (.encrypted) | T1486 |
| 100711 | 12 | USB Storage Device Connected | - |
| 100710 | 10 | SSH Authentication Failure - Email Alert | - |
| 100700 | 3 | CPU usage collected. | - |
| 100701 | 10 | High CPU usage detected (>90%). | - |
| 100850 | 3 | Windows RAM usage collected. | - |
| 100851 | 10 | High RAM usage detected (>90%). | - |
| 100852 | 3 | Windows disk usage collected. | - |
| 100853 | 12 | Low disk space detected (less than 20 percent free). | - |
| 100854 | 3 | Network received traffic collected. | - |
| 100855 | 3 | Network sent traffic collected. | - |
| 100857 | 3 | Windows service status collected. | - |
| 100860 | 3 | Windows SMART Disk Health collected. | - |
| 100861 | 10 | SMART Disk Warning detected. | - |
| 100862 | 12 | SMART Disk Failure detected. | - |
| 100868 | 3 | Windows WHEA event collected. | - |
| 100869 | 7 | Windows WHEA event log entry detected. | - |
| 100870 | 3 | Windows WHEA initialized successfully. | - |
| 100878 | 10 | Windows Disk Hardware Event detected. | - |
| 100879 | 10 | Windows NTFS File System Event detected. | - |
| 100880 | 12 | Windows Storage Controller Event detected. | - |
| 100881 | 12 | Microsoft AHCI Controller Event detected. | - |
| 100882 | 12 | Intel Rapid Storage Event detected. | - |
| 100750 | 0 | MariaDB audit log event | - |
| 100751 | 10 | MariaDB: destructive DDL statement executed | T1485 |
| 100752 | 8 | MariaDB: privilege or account modification | T1098 |
| 100753 | 6 | MariaDB: schema modification (ALTER TABLE) | T1565.001 |
| 100754 | 12 | MariaDB: file read/write from query (possible exfiltration) | T1005 |
| 100755 | 8 | MariaDB: bulk DELETE/UPDATE with no WHERE clause | T1485 |
| 100756 | 5 | MariaDB: connection outside working hours | T1078 |
| 100759 | 12 | MariaDB: attempt to disable audit logging (defense evasion) | T1562.001 |
| 100757 | 7 | MariaDB: connection from host not in allowlist | T1078 |
| 100760 | 5 | MariaDB: failed login attempt | T1110 |
| 100761 | 10 | MariaDB: brute-force - repeated failed logins for same account | T1110.001 |
| 100762 | 8 | MariaDB: explicit query against credential or privilege table | T1552 |
| 100763 | 13 | MariaDB: TLS enforcement disabled (require_secure_transport turned OFF) - defense evasion | T1562.001 |
| 100601 | 12 | MariaDB process spawned a shell - possible SQLi to RCE | T1059 |
| 100764 | 10 | MariaDB: DELETE/UPDATE with always-true WHERE clause | T1485 |
| 100765 | 14 | Linux: command executed as MariaDB service account - possible SQLi to RCE (D-05) | T1059 |
| 100779 | 3 | MariaDB service start/stop helper ran as mysql account (systemd context, not mariadbd) - expected | - |
| 100780 | 3 | MariaDB server process started (mariadbd exec as mysql) - expected | - |
| 100766 | 15 | MariaDB backup file deleted - possible ransomware precursor (R-05) | T1490 |
| 100770 | 14 | MariaDB: SQL injection pattern detected in executed statement (D-03) | T1190 |
| 100781 | 3 | MariaDB: nightly backup job query matched 100770 inside backup window - expected | - |
| 100773 | 13 | MariaDB: audit logging exclusion/inclusion list modified at runtime - possible blind-spot creation (D-09) | T1562.001 |
| 100774 | 13 | MariaDB: replication configured or replication privilege granted - possible covert exfiltration channel (D-13) | T1005 |
| 100775 | 13 | MariaDB: grant includes full-control/dangerous privilege (SUPER/FILE/PROCESS/ALL) - not a routine grant (D-14) | T1098 |
| 100776 | 12 | MariaDB: destructive DDL executed without a change-ticket reference in the statement (R-07) | T1489 |
| 100768 | 1 | MariaDB: SELECT query executed | - |
| 100769 | 12 | MariaDB: abnormally high SELECT volume from single account in 3 minutes - possible bulk exfiltration (D-02) | T1119 |
| 100777 | 13 | MariaDB: SELECT touched a table name matching the sensitive-data classification pattern (C-01) | T1005 |
| 100782 | 3 | MariaDB: nightly backup job query matched 100777 inside backup window - expected | - |
| 100778 | 13 | MariaDB: non-SELECT operation touched a table name matching the sensitive-data classification pattern (C-01) | T1005 |
| 100783 | 3 | MariaDB: nightly backup job query matched 100778 inside backup window - expected | - |
| 100771 | 1 | MariaDB: query returned an error | - |
| 100772 | 10 | MariaDB: burst of failing/malformed queries from single account - possible automated probing (D-04) | T1595 |
| 100801 | 10 | Wazuh log or indexer volume above 85% capacity | T1499 |
| 100821 | 10 | Docker: shell variant executed in container $(docker.Actor.Attributes.name) - $(docker.Action) | T1609, T1059.004 |
| 100822 | 12 | Docker: 8+ containers started from same image in 120s - possible resource hijacking | T1496 |
| 100823 | 0 | Docker: docker run executed (auditd base) | - |
| 100824 | 12 | Docker: container launched with --privileged - escape risk | T1611 |
| 100825 | 13 | Docker: docker socket mounted into container - host takeover risk | T1611 |
| 100826 | 12 | Docker: container launched with host namespace - isolation bypass | T1611 |
| 100827 | 12 | Docker: container launched with added capabilities - escape risk | T1611 |
| 100828 | 13 | Docker: host sensitive path mounted into container - host takeover risk | T1611 |
| 100829 | 12 | Docker: container launched with security profile disabled | T1611, T1562.001 |
| 100830 | 12 | Docker: container granted raw device access - host disk exposure | T1611 |
| 100841 | 12 | Docker listener wodle not running on manager - Docker event collection is blind | T1562.001 |
| 100842 | 10 | Wazuh agent disconnected - host is unmonitored | T1562.001 |
| 100843 | 13 | Multiple Wazuh agents disconnected within 15 minutes - monitoring outage (manager address, network or firewall) | T1562.001 |
| 100831 | 0 | Docker image pull (base) | - |
| 100832 | 8 | Docker image pulled - verify source and digest | T1525 |
| 100833 | 13 | Docker running image does not match known-good digest allow-list - possible image tampering | T1525, T1610 |
| 100834 | 5 | Locally-built Docker image running with no registry digest - cannot verify provenance | T1525 |
| 100835 | 3 | Falco: $(rule) | - |
| 100836 | 8 | Falco [$(priority)]: $(rule) — container: $(output_fields.container.name) | T1610 |
| 100837 | 12 | Falco HIGH [$(priority)]: $(rule) — container: $(output_fields.container.name) | T1610 |

## local_rules_falco_exceptions.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100950 | 3 | Falco: Wazuh $(output_fields.proc.name) read $(output_fields.fd.name) during its scan - expected | - |

## log_integrity_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100790 | 12 | Archived Wazuh log integrity check failed - possible evidence tampering: $(full_log) | T1070 |
| 100791 | 3 | Archived Wazuh log integrity check passed | - |
| 100792 | 10 | Wazuh log archiver refused to overwrite an existing archived file | - |

## mariadb_fim_exceptions.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100931 | 3 | MariaDB backup older than 30 days removed by the nightly retention job - expected | - |

## opa_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101000 | 3 | OPA: policy decision on $(path) | - |
| 101001 | 7 | OPA: request denied by policy $(path) - user $(input.user.name) $(input.method) $(input.path) | T1078 |
| 101002 | 8 | OPA: workload rejected by policy $(path): $(result.deny) | - |
| 101003 | 10 | OPA: repeated denials for user $(input.user.name) - possible probing or misused credentials | T1110 |
| 101004 | 3 | OPA: policy API called ($(req_method) $(req_path)) | - |
| 101005 | 10 | OPA: policy created or replaced via API: $(req_path) | T1484 |
| 101006 | 12 | OPA: policy deleted via API: $(req_path) | T1562.001 |
| 101007 | 5 | OPA: server error: $(msg) | - |
| 101008 | 4 | OPA: server started | - |

## ssh_bruteforce_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101050 | 12 | SSH brute force: 6 or more failed logins from $(srcip) in 120 seconds | T1110 |

## sysmon_exceptions.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100951 | 3 | Sysmon: PowerShell AppLocker policy-test file created at PowerShell startup - expected | - |
| 100952 | 0 | Sysmon: Wazuh agent scheduled PowerShell inventory command - expected | - |
| 100953 | 0 | Sysmon: Wazuh FIM report_changes diff (fc.exe) - expected | - |
| 100954 | 0 | Sysmon: cmd.exe launched by Wazuh agent for an allow-listed command - expected | - |
| 100955 | 3 | Sysmon: PowerShell AppLocker policy-test file in user Temp - expected | - |
| 100956 | 3 | Sysmon: PowerToys Command Palette started explorer.exe (x-cmdpal) - expected | - |
| 100957 | 3 | Sysmon: explorer.exe COM factory launched by DcomLaunch - expected | - |
| 100958 | 3 | Sysmon: Windows application-compatibility database refresh (sdbinst -m -bg) - expected | - |
| 100959 | 3 | Sysmon: PowerShell AppLocker policy-test file with archive-like random extension - expected | - |
| 100989 | 3 | Sysmon: PowerShell AppLocker policy-test file in Windows SystemTemp - expected | - |

## tetragon_command_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100900 | 0 | Tetragon: base event received | - |
| 100910 | 3 | Tetragon: monitored command executed - $(process_exec.process.binary) | - |
| 100911 | 12 | Tetragon: sensitive file read via $(process_exec.process.binary) $(process_exec.process.arguments) | T1552.001 |
| 100912 | 5 | Tetragon: reconnaissance command executed - $(process_exec.process.binary) | T1033 |
| 100913 | 14 | Tetragon: credential file read spawned by non-interactive parent - $(process_exec.parent.binary) | T1552.001 |
| 100914 | 10 | Tetragon: repeated command execution from same host - possible recon sequence | T1592 |
| 100915 | 12 | Tetragon: sensitive path referenced via non-listed binary - $(process_exec.process.binary) $(process_exec.process.arguments) | T1552.001 |
| 100916 | 0 | Tetragon: command run by Wazuh/auditd automation - expected | - |
| 100917 | 0 | Tetragon: /etc/profile.d/debuginfod.sh login snippet - expected | - |
| 100918 | 3 | Tetragon: Wazuh SCA stat of account file - expected | - |

## usb_device_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 101040 | 0 | Windows disk partition diagnostic events. | - |
| 101041 | 3 | USB storage device event: $(win.eventdata.manufacturer) $(win.eventdata.model), serial $(win.eventdata.serialNumber) | - |
| 101042 | 3 | USB storage device removed: $(win.eventdata.manufacturer) $(win.eventdata.model), serial $(win.eventdata.serialNumber) | - |
| 101043 | 12 | Unapproved USB storage device connected: $(win.eventdata.manufacturer) $(win.eventdata.model), serial $(win.eventdata.serialNumber) | T1091, T1052.001 |
| 101044 | 3 | Approved USB storage device connected: $(win.eventdata.manufacturer) $(win.eventdata.model), serial $(win.eventdata.serialNumber) | - |
| 101045 | 0 | Windows Plug and Play device configuration events. | - |
| 101046 | 8 | New USB keyboard installed for the first time: $(win.eventdata.deviceInstanceId) - confirm it is a real keyboard | T1200 |
| 101048 | 12 | USB storage device attached to a Linux host | T1091 |
| 101049 | 12 | USB storage device attached to a Linux host | T1091 |

## windows_ransomware_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100500 | 13 | Ransomware precursor: shadow copies deleted by $(win.eventdata.image): $(win.eventdata.commandLine) | T1490 |
| 100503 | 13 | Ransomware precursor: backups deleted or recovery disabled by $(win.eventdata.image): $(win.eventdata.commandLine) | T1490, T1562.009 |
| 100504 | 15 | Known ransomware executable started: $(win.eventdata.image) | T1486 |
| 100501 | 12 | Defender protection disabled or exclusion added by $(win.eventdata.image): $(win.eventdata.commandLine) | T1562.001 |
| 100502 | 10 | Encoded PowerShell command started by $(win.eventdata.parentImage) | T1059.001, T1027 |
| 100506 | 10 | Download command run by $(win.eventdata.image): $(win.eventdata.commandLine) | T1105 |
| 100505 | 8 | Startup Run key set by $(win.eventdata.image): $(win.eventdata.targetObject) | T1547.001 |

## yara_quarantine_rules.xml

| ID | Level | Description | MITRE |
|---|---|---|---|
| 100980 | 12 | VirusTotal: $(virustotal.source.file) flagged by $(virustotal.positives)/$(virustotal.total) engines - quarantine requested | T1204 |
| 100988 | 7 | VirusTotal: low-confidence detection $(virustotal.positives)/$(virustotal.total) on $(virustotal.source.file) - review, no action taken | - |
| 100981 | 0 | YARA: scan result | - |
| 100982 | 12 | YARA: $(rules) matched $(file) on $(host) | T1204, T1027 |
| 100983 | 4 | YARA: scan error on $(host) for $(file): $(why) | - |
| 100984 | 0 | Quarantine: result | - |
| 100985 | 12 | File QUARANTINED on $(host): $(file) ($(reason)) -> $(dest) | T1204 |
| 100986 | 10 | Quarantine NOT done on $(host) for $(file) ($(reason)): $(why) | - |
| 100987 | 10 | Quarantine FAILED on $(host) for $(file): $(why) | - |
