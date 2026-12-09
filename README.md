# Wazuh SIEM / XDR SOC Platform

A self-hosted Security Operations Center built on **Wazuh** (manager, indexer, dashboard), extended with my own detection engineering: custom rules and decoders mapped to **MITRE ATT&CK**, container and runtime security, database activity monitoring, ransomware detection, compliance scanning and SIEM self-monitoring.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14%20%7C%205.x-0095D5) ![OpenSearch](https://img.shields.io/badge/Indexer-OpenSearch-005EB8) ![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-C0392B) ![Falco](https://img.shields.io/badge/Runtime-Falco%20eBPF-00AEC7) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Highlights

| Area | What I built |
|---|---|
| **Detection engineering** | 33 custom rules across 6 rule packs, PCRE2 decoders, MITRE ATT&CK mapping on every high-severity rule |
| **Identity attacks** | SSH brute force, user enumeration, and *success-after-brute-force* correlation |
| **Containers** | Docker escape detection (privileged, docker.sock, host namespaces, cap-add, host mounts, unconfined seccomp), image-digest integrity checks |
| **Runtime security** | Falco (modern eBPF) → journald → Wazuh, covering Docker API abuse and in-container activity that auditd cannot see |
| **Ransomware** | Shadow-copy deletion, LSASS dumping, staged executables, malicious services, mass-encryption burst detection |
| **Database (DAM)** | MariaDB `server_audit` decoder + rules for destructive SQL, privilege changes, file read/write primitives, audit tampering, DB brute force |
| **Compliance** | CIS benchmark SCA, PCI DSS / GDPR / HIPAA / NIST 800-53 / TSC dashboards |
| **Operations** | Validated rule deployment with automatic rollback, 90-day ISM retention policy, sensor-health alerting |

---

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    W[Windows agents<br/>Sysmon + EventChannel + FIM]
    L[Linux agents<br/>auditd + journald + FIM]
    D[Docker hosts<br/>docker-listener + Falco eBPF]
    DB[(MariaDB<br/>server_audit)]
  end

  subgraph Wazuh Manager
    RC[wazuh-remoted]
    AN[wazuh-analysisd<br/>custom decoders + rules]
    SCA[SCA / CIS]
    VD[Vulnerability detection]
  end

  IDX[(Wazuh Indexer<br/>OpenSearch + ISM 90d)]
  DASH[Wazuh Dashboard<br/>Threat hunting · MITRE · Compliance]

  W --> RC
  L --> RC
  D --> RC
  DB --> L
  RC --> AN --> IDX --> DASH
  SCA --> IDX
  VD --> IDX
```

Deployment is **distributed**: manager, indexer and dashboard each run on their own VM on a KVM hypervisor, with TLS between components.

---

## Screenshots

> Internal IP addresses and hostnames are masked.

| | |
|---|---|
| **Overview**<br/>![Overview](screenshots/02-overview.jpg) | **Threat Hunting**<br/>![Threat hunting](screenshots/03-threat-hunting.jpg) |
| **MITRE ATT&CK**<br/>![MITRE](screenshots/04-mitre-attack.jpg) | **PCI DSS compliance**<br/>![PCI DSS](screenshots/05-pci-dss-compliance.jpg) |
| **File Integrity Monitoring (7 days)**<br/>![FIM](screenshots/06-file-integrity-monitoring.jpg) | **Vulnerability Detection**<br/>![Vulns](screenshots/07-vulnerability-detection.jpg) |
| **IT Hygiene**<br/>![IT hygiene](screenshots/08-it-hygiene.jpg) | **Custom rule alerts (level 5+)**<br/>![Custom rule alerts](screenshots/09-custom-rule-alerts.jpg) |
| **Agents (Windows, Ubuntu, Rocky, AlmaLinux)**<br/>![Agents](screenshots/10-agents.jpg) | **CIS Rocky Linux 9 benchmark (SCA)**<br/>![SCA](screenshots/11-configuration-assessment.jpg) |
| **MITRE ATT&CK framework view**<br/>![MITRE framework](screenshots/12-mitre-framework.jpg) | **327 custom rules loaded on the manager**<br/>![Custom rules](screenshots/13-custom-rules.jpg) |
| **22 custom rule files**<br/>![Custom rule files](screenshots/14-custom-rule-files.jpg) | |

---

## Repository layout

```
rules/
  ssh_bruteforce_rules.xml        100100-100103  T1110.001, T1078, T1087
  ransomware_windows_rules.xml    100200-100205  T1490, T1003.001, T1105, T1486, T1543.003
  database_monitoring_rules.xml   100750-100761  T1485, T1098, T1005, T1562.008, T1110
  docker_container_rules.xml      100821-100834  T1609, T1610, T1611, T1562.001, T1496, T1525
  falco_runtime_rules.xml         100835-100837  T1610, T1611
  platform_health_rules.xml       100841-100842  T1562.001
decoders/
  falco_decoder.xml               parent/child JSON decoder for Falco via journald
  mariadb_audit_decoder.xml       PCRE2 decoder for the 10-field server_audit CSV
scripts/
  deploy-rules.sh                 backup -> install -> analysisd -t -> restart -> rollback on failure
  check-image-integrity.sh        command-wodle check of running image digests vs allow-list
config/
  manager-ossec-snippets.xml      docker-listener, command wodle, Falco journald, SCA
  agent-linux-snippets.xml        auditd, MariaDB audit log, FIM
  agent-windows-snippets.xml      Sysmon, service-install events, ransomware FIM paths
  ism-retention-policy.json       90-day index lifecycle policy
docs/
  deployment.md                   build and deployment steps
  detection-coverage.md           rule-by-rule MITRE coverage matrix
  lessons-learned.md              Wazuh gotchas found the hard way
```

---

## Quick start

```bash
git clone https://github.com/sriramveeravalli17/wazuh-siem-soc-platform.git
cd wazuh-siem-soc-platform
sudo ./scripts/deploy-rules.sh      # backs up, validates with analysisd -t, rolls back on failure
```

Then merge the snippets in `config/` into the manager and agent `ossec.conf` files. Full steps: [docs/deployment.md](docs/deployment.md).

### Testing a rule

```bash
sudo /var/ossec/bin/wazuh-logtest
# paste a sample event, e.g. a MariaDB audit line:
20261201 10:11:12,db01,root,10.0.0.5,12,34,QUERY,shop,'DROP TABLE orders',0
# -> rule 100751 (level 10) "DB destructive statement by root"
```

Validated live: `docker run --privileged alpine` raised rule 100822 end-to-end. Run every other rule through `wazuh-logtest` before deploying.

---

## Lessons learned (short version)

- Custom rules chained to the **auditd** decoder must use `if_sid 80700`; `decoded_as` never fires.
- For parent/child decoders, `decoded_as` must name the **parent**, even when the child extracts the fields.
- A `<group name="x">` wrapper without a trailing comma merges with inner groups (`xx,y`) and silently breaks dashboard filters.
- Custom rule IDs must stay in the **100000+** range; IDs below that collide with the stock ruleset.
- A deploy gate that only greps for "error" can pass a broken rule. Check the exit code too, and always keep a rollback path.

More detail: [docs/lessons-learned.md](docs/lessons-learned.md).

---

## Roadmap

- [ ] Off-host alert forwarding (syslog/Kafka) so alerts survive a manager compromise
- [ ] Active Response: automatic host isolation on rule 100204
- [ ] Image signing (cosign) to replace the hourly digest check
- [ ] Threat-intel enrichment (MISP / OpenCTI IoC CDB lists)
- [ ] SELinux enforcing on the manager

## License

MIT. See [LICENSE](LICENSE).
