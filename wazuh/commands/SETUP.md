# Add Cowrie command input to Wazuh

The current Wazuh alerts contain session stages. This update adds a separate event for shell commands typed after a successful Cowrie login. It adds `data.command_input`, `data.session`, `data.source_ip` and `data.observed_at` for a private investigation view.

The command feed is opt-in. It excludes loopback, controlled sessions, and any source IPs listed in `wazuh-auth-exclude.txt`. It skips interactive program input and redacts generated lab tokens, common hosted Canarytoken URLs and recognizable secret assignments. Text longer than 512 characters is truncated and flagged. Arbitrary shell text can contain other secrets, so keep the feed private and review screenshots before sharing. Password guesses remain in your raw log only.

## 1. Replace the Windows integration files

Extract the update into your existing `capstone-updated` folder. Merge folders and replace the two Windows files. The scheduled script is packaged in the nested folder Task Scheduler currently uses. If you moved that script, copy the updated script to the path in the saved task action. Keep your existing database and evidence files.

## 2. Install the command rule and publisher

From **Windows PowerShell**, in `capstone-updated`:

```powershell
scp .\wazuh\commands\capstone_shell_command.xml .\wazuh\commands\wazuh-publish.py capstone-wazuh:
ssh capstone-wazuh
```

At the **private Wazuh VM** prompt, verify rule ID 100187 is unused. If it belongs to a different rule, use a free custom ID and update the sample test and dashboard filter.

```bash
sudo grep -RE 'id="100187"' /var/ossec/etc/rules
sudo install -o root -g wazuh -m 0640 \
  ~/capstone_shell_command.xml /var/ossec/etc/rules/capstone_shell_command.xml
sudo install -o root -g root -m 0755 \
  ~/wazuh-publish.py /usr/local/sbin/capstone-wazuh-publish

printf '%s\n' '{"event_id":"capstone.cowrie.command","sensor":"smoke-test","command_input":"uname -a","session":"command-column-test"}' |
  sudo /var/ossec/bin/wazuh-logtest -U 100187:5:json
```

If the test says `Unit test OK`, restart Wazuh and check it is active.

```bash
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
```

If you have no live post-login commands yet, you can check that the column appears by appending this single synthetic event after the manager starts. Keep sensor `smoke-test` out of the research results.

```bash
printf '%s\n' '{"event_id":"capstone.cowrie.command","sensor":"smoke-test","command_input":"uname -a","session":"command-column-test"}' |
  sudo tee -a /var/ossec/logs/capstone/events.jsonl >/dev/null
```

The existing intake file and sudoers rule stay in place. [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

## 3. Enable the real command feed

In **Windows PowerShell**, run:

```powershell
Set-Location -LiteralPath 'C:\Users\User\OneDrive\Documents\Capstone Project\capstone-updated'
New-Item -ItemType File -Path .\wazuh-command-export.enabled -Force | Out-Null
Start-ScheduledTask -TaskName 'Capstone Cowrie to Wazuh'
```

The next run log reports `shell_commands`. It backfills eligible commands available in the raw snapshots from the scheduled study start. A count of zero means the imported window had no eligible shell command input. A failed login has no shell command to display. Turn the optional feed off by moving or removing the empty marker file in the Windows project. Previously published command alerts remain indexed.

## 4. Add the Wazuh columns

Open **Threat Hunting → Events**, select a time range covering the sync, and search:

```text
rule.id:100187 AND data.sensor:"sg-cowrie-01"
```

For the synthetic test, use `rule.id:100187 AND data.sensor:"smoke-test"`. Expand one result to confirm that `data.command_input` is present. In **Discover** with `wazuh-alerts-*` selected, type `data.command_input` into the **Search field names** box and click the **+** beside the field. Add `data.session`, `data.source_ip`, and `data.observed_at` the same way. Use `data.observed_at` for the original Cowrie event time. If a field is missing, confirm there is a command alert in the selected index and time range before changing the dashboard. [OpenSearch field selector](https://docs.opensearch.org/latest/dashboards/discover/field-select/)
