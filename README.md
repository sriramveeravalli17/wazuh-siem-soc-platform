# Wazuh SIEM / XDR SOC Platform

A self-hosted Security Operations Center built on **Wazuh** (manager, indexer, dashboard), extended with my own detection engineering. Everything in `rules/` and `decoders/` is the ruleset running on my manager: **327 custom rules in 22 files, mapped to 80 MITRE ATT&CK techniques**.

![Wazuh](https://img.shields.io/badge/Wazuh-4.14%20%7C%205.x-0095D5) ![OpenSearch](https://img.shields.io/badge/Indexer-OpenSearch-005EB8) ![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-C0392B) ![Falco](https://img.shields.io/badge/Runtime-Falco%20eBPF-00AEC7) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Highlights

| Area | Rule files | What they detect |
|---|---|---|
| **Windows endpoints & ransomware** | `windows_ransomware_rules.xml`, `fim_rules.xml`, `usb_device_rules.xml`, `sysmon_exceptions.xml` | Shadow-copy and backup deletion, Defender tampering, encoded PowerShell, known ransomware binaries, Run-key persistence, mass file changes, USB storage and exfiltration |
| **Linux runtime & hardening** | `apparmor_rules.xml`, `tetragon_command_rules.xml`, `log_integrity_rules.xml`, Falco decoder + exceptions | AppArmor denials and profile tampering, eBPF (Tetragon) command telemetry, credential-file access, log tampering |
| **Containers** | `local_rules.xml`, `docker_cloud_rules.xml` | Privileged containers, mass container launches, OOM kills, container stops and data-destruction patterns |
| **Cloud & identity** | `cloud_multi_rules.xml` (78 rules), `cloud_security_rules.xml` | Azure AD / Microsoft 365 / cloud control-plane changes: federation and MFA changes, consent grants, new credentials, logging disabled |
| **Threat intelligence** | `abuseipdb_rules.xml`, `ioc_rules.xml`, `dns_tunneling_rules.xml`, `yara_quarantine_rules.xml` | AbuseIPDB reputation on outbound connections, IOC matches from the TI platform, DNS tunnelling, VirusTotal / YARA hits with quarantine |
| **Response & anomaly** | `isolation_rules.xml`, `anomaly_rules.xml` | Active-response host isolation results, alert-volume spikes and failed-login bursts |
| **Database (DAM)** | `local_rules.xml` + `decoders/local_decoder.xml` | MariaDB `server_audit`: destructive DDL, privilege changes, sensitive-table reads, audit tampering, DB brute force |
| **Policy & AI-assisted SOC** | `opa_rules.xml`, `claude_mcp_rules.xml` | Open Policy Agent decisions; an audit trail of every action an AI assistant takes on the manager through MCP |
| **Operations** | `deploy-rules.sh`, `ism-retention-policy.json` | Validated rule deployment with rollback, 90-day index retention |

Full rule-by-rule list: [docs/detection-coverage.md](docs/detection-coverage.md).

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
rules/        22 custom rule files (327 rules), exported from the live manager
decoders/     falco_decoder.xml (Falco JSON via journald), local_decoder.xml (MariaDB server_audit)
scripts/      deploy-rules.sh - backup -> install -> analysisd -t -> restart -> rollback on failure
config/       ism-retention-policy.json - 90-day lifecycle for wazuh-alerts-*
docs/         deployment.md, detection-coverage.md (generated from rules/), lessons-learned.md
screenshots/  dashboard captures (IPs masked)
```

---

## Quick start

```bash
git clone https://github.com/sriramveeravalli17/wazuh-siem-soc-platform.git
cd wazuh-siem-soc-platform
sudo ./scripts/deploy-rules.sh      # backs up, validates with analysisd -t, rolls back on failure
```

Full steps: [docs/deployment.md](docs/deployment.md).

### Testing a rule

Run `sudo /var/ossec/bin/wazuh-logtest` and paste a sample event. For example, a MariaDB `server_audit` line containing `DROP TABLE` should hit rule 100751 ("MariaDB: destructive DDL statement executed").

Validated live: `docker run --privileged alpine` raises rule 100824 (level 12) end-to-end.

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
- [ ] Image signing (cosign) to replace the hourly digest check
- [ ] SELinux enforcing on the manager
- [ ] Tune Falco's default ruleset against a baseline week

## License

MIT. See [LICENSE](LICENSE).
