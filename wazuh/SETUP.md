# Wazuh integration for the Cowrie capstone

Use a Wazuh manager and dashboard on a **separate private Ubuntu VM**. The data path is **Cowrie EC2 → log snapshot via SCP → Windows tracker → JSONL batch → Wazuh**. Cowrie does not need a Wazuh agent or an outbound firewall exception.

## 1. Add the exporter to your project

Extract the add-on into your existing `capstone-updated` folder. Merge the `agent` folder and replace `agent/q_agent.py` when prompted. This archive adds `agent/wazuh_export.py` and `wazuh/`. It contains no database, logs, tokens, or Q-learning model. Verify from your Windows project folder, using the same `$Python` variable as before.

```powershell
& $Python .\agent\wazuh_export.py --help
```

## 2. Prepare the private Wazuh VM

Skip the installation if Wazuh is already running. An all-in-one Ubuntu VM is the simplest deployment. Wazuh recommends 4 vCPUs, 8 GiB RAM and 50 GB storage for 1–25 agents. A local Ubuntu VM works if your laptop can spare those resources. From the **Wazuh VM**, follow the current Wazuh Quickstart. The installer shown there when this guide was prepared was:

```bash
curl -fLO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

Keep the generated dashboard credentials privately. Access the dashboard and SSH over your private analyst network or approved admin path. [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html)

## 3. Install the rules and connect the local log file

From Windows, use the username and address you can SSH to on the **Wazuh VM**.

```powershell
$Wazuh = 'analyst@REPLACE_WITH_PRIVATE_WAZUH_ADDRESS'
scp .\wazuh\capstone_rules.xml ($Wazuh + ':capstone_rules.xml')
ssh $Wazuh
```

On the Wazuh VM, check that rule IDs 100181–100185 are available with the first command. If any already belong to another integration, assign unused custom IDs and update the rule file and dashboard filters accordingly.

```bash
sudo grep -RE 'id="10018[1-5]"' /var/ossec/etc/rules
sudo install -o root -g wazuh -m 0640 \
  ~/capstone_rules.xml /var/ossec/etc/rules/capstone_rules.xml

sudo install -d -o root -g wazuh -m 0750 /var/ossec/logs/capstone
sudo touch /var/ossec/logs/capstone/events.jsonl
sudo chown root:wazuh /var/ossec/logs/capstone/events.jsonl
sudo chmod 0640 /var/ossec/logs/capstone/events.jsonl
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.before-capstone
sudo nano /var/ossec/etc/ossec.conf
```

Paste the following inside an existing `<ossec_config>` block, above the closing `</ossec_config>` tag. Save with Ctrl+O, Enter, then Ctrl+X. Add the entry only once.

```xml
<localfile>
  <location>/var/ossec/logs/capstone/events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

Test the rules with one invented event, then restart the manager before publishing a batch.

```bash
printf '%s\n' '{"event_id":"capstone.cowrie.evidence","sensor":"smoke-test","session":"example","stage":"decoy_reference"}' |
  sudo /var/ossec/bin/wazuh-logtest -U 100182:5:json

sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

Expected results are a match for 100182 and an active manager. If either fails, check the rule file, `ossec.conf`, and `sudo journalctl -u wazuh-manager -n 40 --no-pager`. [Wazuh localfile configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html) · [Custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html) · [Wazuh Logtest](https://documentation.wazuh.com/current/user-manual/reference/tools/wazuh-logtest.html)

To verify the dashboard before you have live evidence, append one synthetic line after the manager starts. In the dashboard, select the past 15 minutes and filter on `data.sensor:smoke-test` and `rule.id:100182`. Keep this sensor out of research counts.

```bash
printf '%s\n' '{"event_id":"capstone.cowrie.evidence","sensor":"smoke-test","session":"example","stage":"decoy_reference"}' |
  sudo tee -a /var/ossec/logs/capstone/events.jsonl >/dev/null
```

## 4. Export a batch on Windows

Import your latest Cowrie snapshot into `live.sqlite3` first. Replace the start time below with your recorded study start for the first batch. For later batches use the previous end as the next start. Every batch includes its start and excludes its end. Keep a note of both bounds.

```powershell
$Start = '2026-11-25T11:09:06Z'
$End = Read-Host 'Enter the UTC cutoff covered by your imported snapshots (YYYY-MM-DDTHH:mm:ssZ)'
$Batch = 'capstone-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '.jsonl'

& $Python .\agent\wazuh_export.py --db .\live.sqlite3 --sensor sg-cowrie-01 `
  --since $Start --until $End --controlled-sessions .\controlled-sessions.csv `
  --policy .\live-policy.json --output $Batch
```

If you have not trained `live-policy.json`, remove `--policy .\live-policy.json`. The exporter reads the database and omits raw command text, attempted passwords, source IPs, token secrets and hosted URLs. It excludes entries in your controlled-session CSV. It exports authenticated session evidence, so a window with only scans and failed logins can legitimately report zero.

### Include hosted honeytoken alerts when they arrive

Copy `wazuh/hosted-alerts-template.csv` to `hosted-alerts.csv` and enter only verified live alerts from the hosted service. The columns are:

| Column | Value |
| --- | --- |
| `alert_id` | A stable, unique local ID such as `hosted-001` |
| `token_id` | Tracker token ID from your placement inventory |
| `activated_at` | Hosted alert event timestamp in UTC with `Z` |
| `placement_started_at` | UTC timestamp when this specific hosted URL was installed, especially if you rotated the URL |

Add `--hosted-alerts .\hosted-alerts.csv` to the export command. Use a new output filename if you already created the batch. The exporter matches each supplied alert against authenticated references no earlier than placement and within one hour before the alert. Use `--window SECONDS` if your study specifies a different correlation window. It reports linked, ambiguous, or unmatched and omits a session or interval when the match is ambiguous or absent. There is no direct hosted webhook connection. Keep controlled hosted alerts out of the live CSV.

## 5. Load the batch and view the dashboard

From Windows, transfer the finished batch to the Wazuh host and note the printed filename.

```powershell
$Batch
scp $Batch ($Wazuh + ':' + $Batch)
ssh $Wazuh
```

On the Wazuh VM, replace the example filename with the one printed above. Append the batch once, after the manager is running.

```bash
wc -l ~/capstone-REPLACE_WITH_BATCH_TIMESTAMP.jsonl
sudo tee -a /var/ossec/logs/capstone/events.jsonl \
  < ~/capstone-REPLACE_WITH_BATCH_TIMESTAMP.jsonl >/dev/null
```

Keep a record of published filenames and time ranges. Republishing creates duplicate Wazuh alerts. Import complete source snapshots before selecting a batch end and track any late evidence you intentionally backfill.

In **Threat Hunting** or the Discover view with `wazuh-alerts-*`, select a dashboard time range covering when you appended the batch. Filter:

| Filter | Result |
| --- | --- |
| `rule.groups:capstone_deception` | All capstone alerts |
| `rule.id:100182` | Decoy-file references |
| `rule.id:100184` | Hosted activation linked to one Cowrie session |
| `rule.id:100185` | Hosted activation with several candidates |
| `data.session:YOUR_SESSION_ID` | One session's events and linked activation if present |

Use `data.observed_at` for the original activity time and `data.reference_to_activation_seconds` for the linked interval. The dashboard alert timestamp is the Wazuh processing time. If nothing appears, look for alerts on the manager:

```bash
sudo grep -F '"capstone_deception"' /var/ossec/logs/alerts/alerts.json | tail -n 3
```

If the manager shows alerts, check the dashboard's date filter and alert index. If it does not, check the export count, localfile location, rule test and append order. [Wazuh event logging](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)
