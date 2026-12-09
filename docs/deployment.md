# Deployment

## 1. Topology

| VM | Role | Notes |
|---|---|---|
| wazuh-manager | Manager + Falco | Rocky Linux 9, SCA on `cis_rocky_linux_9` |
| wazuh-indexer | OpenSearch indexer | ISM retention 90 days |
| wazuh-dashboard | Dashboard | Custom login page, TLS |
| agents | Windows (Sysmon) + Linux (auditd) + Docker hosts | |

All VMs run on a KVM hypervisor and are managed through Cockpit.

## 2. Install Wazuh (distributed)

Follow the official assisted install, generating certificates for all three nodes first:

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
curl -sO https://packages.wazuh.com/4.14/config.yml     # list the 3 nodes + IPs
bash wazuh-install.sh --generate-config-files
bash wazuh-install.sh --wazuh-indexer node-1    # on the indexer VM
bash wazuh-install.sh --start-cluster           # once, on the indexer VM
bash wazuh-install.sh --wazuh-server wazuh-1    # on the manager VM
bash wazuh-install.sh --wazuh-dashboard dashboard   # on the dashboard VM
```

## 3. Deploy the detection content

```bash
sudo ./scripts/deploy-rules.sh
```

The script:
1. backs up `/var/ossec/etc/rules` and `/var/ossec/etc/decoders` (aborts if the backup fails)
2. installs the XML files with `wazuh:wazuh 660`
3. validates with `wazuh-analysisd -t` (exit code **and** output)
4. restarts the manager and rolls back automatically if it does not come up

## 4. Agent prerequisites

**Linux / Docker hosts**
```bash
echo '-w /usr/bin/docker -p x -k docker_exec' | sudo tee /etc/audit/rules.d/docker.rules
sudo augenrules --load
```

**Falco (manager / Docker hosts)**
```bash
sudo dnf install -y falco          # choose the modern eBPF driver
sudo systemctl enable --now falco-modern-bpf.service
# in /etc/falco/falco.yaml: json_output: true
```

**Windows**: install Sysmon with a community config (e.g. SwiftOnSecurity / Olaf Hartong), then apply `config/agent-windows-snippets.xml`.

**MariaDB**
```sql
INSTALL SONAME 'server_audit';
SET GLOBAL server_audit_events = 'CONNECT,QUERY_DDL,QUERY_DCL,QUERY_DML';
SET GLOBAL server_audit_logging = ON;
```

## 5. Index retention

```bash
curl -k -u admin -X PUT "https://<indexer>:9200/_plugins/_ism/policies/wazuh-alerts-retention-90d" \
  -H 'Content-Type: application/json' -d @config/ism-retention-policy.json
```

Verify with `policy_id` right away. The `state` field only fills in after 30–48 minutes.

## 6. Image allow-list

```bash
docker images --digests --format '{{.Repository}}@{{.Digest}}' | grep -v '<none>' \
  | sudo tee /var/ossec/etc/lists/known-image-digests.txt
sudo cp scripts/check-image-integrity.sh /var/ossec/integrations/
```
Rebuild the list after every legitimate image update, otherwise rule 100833 will false-positive.
