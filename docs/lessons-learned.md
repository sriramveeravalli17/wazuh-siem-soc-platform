# Lessons learned

Problems I hit while building this platform, and how I fixed them.

### 1. `decoded_as` on auditd never fires
The stock auditd decoder has a catch-all base rule (80700). A custom rule using `<decoded_as>auditd</decoded_as>` is never evaluated. **Fix:** chain with `<if_sid>80700</if_sid>`. auditd `execve` arguments arrive as numbered fields (`a0`, `a1`, …), so match them with PCRE2 (`a\d+="--privileged"`) against the full log.

### 2. Parent vs child decoder name
For Falco I use a parent decoder (`program_name ^falco$`) and a child that runs `JSON_Decoder`. The child extracts the fields, but `decoder.name` on the alert is the **parent**, so rules must use `<decoded_as>falco</decoded_as>`.

### 3. Group-name concatenation
`<group name="windows_hardware">` (no trailing comma) followed by an inner `<group>windows_hardware,x,</group>` produced `windows_hardwarewindows_hardware` in `rule.groups`, which broke every dashboard panel filtering on that group. **Fix:** always end wrapper group names with a comma.

### 4. Custom rules on reserved IDs
Some early rules used IDs 2002–2034, inside Wazuh's stock range. I renumbered them to 100850+ (including every internal `if_sid` chain) and changed dashboard panels to query `rule.groups` instead of `rule.id`, so they work across the renumbering.

### 5. A validation gate that passed a broken rule
`set -e` + `grep -i error` let a bad rule through and the manager stayed down. **Fix:** capture `wazuh-analysisd -t`'s exit code, also grep for `will be ignored|invalid`, and add a `rollback()` that runs if validation fails *or* the manager does not start.

### 6. Silent skipped config append
`cp config.bak && tee -a ossec.conf` silently skipped the append when the backup directory did not exist. **Fix:** create the directory first, and confirm with `grep -c` afterwards.

### 7. Disk at 94 %
`logall_json` was writing 4.5 GB of archives that nothing read. Turned it off, added an ISM retention policy, rotated integration logs, and added a self-monitoring rule for disk usage.

### 8. Field choice for correlation
Decoding the DB client as `srcip` triggered GeoIP enrichment and broke on hostnames. Using custom field names (`client_host`, `db_user`) made `same_field` correlation reliable.
