# Show Cowrie failed logins in Wazuh

This update adds failed SSH login events to the existing automated feed. Each event includes the observed source IP, attempted username, original timestamp and Cowrie session ID. It omits passwords, key material and raw command input. Publish the feed only to your private Wazuh VM.

## 1. Add the updated files

Extract the ZIP **into the existing `capstone-updated` folder**. Merge folders and replace the two updated Windows files when prompted. The ZIP follows the folder layout shown in your task configuration, where `sync-wazuh.ps1` is under `capstone-wazuh-automation\automation`. If you moved the scheduled script since then, copy the new script onto the path Task Scheduler actually runs.

This add-on updates your exporter and the scheduled sync. It also provides a new rule file and a replacement publisher for the Wazuh VM. It does not contain a database or study evidence.

## 2. Update the private Wazuh VM

In Windows PowerShell, from `capstone-updated`:

```powershell
scp .\wazuh\failed-login\capstone_failed_login.xml .\wazuh\failed-login\wazuh-publish.py capstone-wazuh:
ssh capstone-wazuh
```

At the Wazuh VM prompt, verify 100186 is unused before installing. If that ID exists in a different custom rule, choose a free custom ID and update the rule test and dashboard filter.

```bash
sudo grep -RE 'id="100186"' /var/ossec/etc/rules
sudo install -o root -g wazuh -m 0640 \
  ~/capstone_failed_login.xml /var/ossec/etc/rules/capstone_failed_login.xml
sudo install -o root -g root -m 0755 \
  ~/wazuh-publish.py /usr/local/sbin/capstone-wazuh-publish

printf '%s\n' '{"event_id":"capstone.cowrie.login_failed","sensor":"smoke-test","attempted_username":"example","source_ip":"192.0.2.1"}' |
  sudo /var/ossec/bin/wazuh-logtest -U 100186:5:json
```

If the rule test reports `Unit test OK`, restart the Wazuh manager:

```bash
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
exit
```

Keep the existing `localfile` entry and intake file. The upgraded publisher uses the same path and sudo permission. [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

## 3. Turn on failed-login export and run the task

On Windows, in `capstone-updated`, create this opt-in file. Enter one verified admin or controlled-test IP per line. This example uses the two addresses previously associated with your own administration. Use an empty file if you want to include all remote sources. Loopback and controlled session IDs from the existing CSV are excluded automatically.

```powershell
'192.0.2.10', '198.51.100.10' |
    Set-Content -LiteralPath .\wazuh-auth-exclude.txt -Encoding ascii

Start-ScheduledTask -TaskName 'Capstone Cowrie to Wazuh'
```

For later edits to the exclusion list, use `notepad .\wazuh-auth-exclude.txt`. This file enables failed-login export on future scheduled runs. No Task Scheduler arguments need to change for the existing folder layout.

Wait for the run to finish. Its `sync.log` should now include a `failed_logins` count. The task includes earlier attempts within its configured study window if those events are still in the downloaded snapshots. Already published evidence IDs are skipped. Wait for the Wazuh manager to finish starting before you run the task.

## 4. Find the events

In **Wazuh → Threat Hunting → Events**, choose a range covering the time the batch arrived and type:

```text
rule.id:100186 AND data.sensor:"sg-cowrie-01"
```

For the specific source you observed, use:

```text
rule.id:100186 AND data.source_ip:"192.0.2.44"
```

Expand a row, or add columns for `data.source_ip`, `data.attempted_username`, `data.observed_at` and `data.session`. `data.observed_at` is the original attempt time. Keep the full IP private in your dashboard and redact it when presenting. Rule 100186 shows failed authentication. Use the existing session feed and raw Cowrie logs to determine whether a source later logged in or issued commands.
