# Automate Cowrie to Wazuh from Windows

This add-on automates the pipeline already in use. Windows pulls an AWS Cowrie snapshot, imports it into `live.sqlite3`, exports normalized JSONL, and delivers it to the private Wazuh VM. The AWS honeypot does not initiate any connections. The Wazuh publisher skips evidence or hosted alert IDs already in its intake file.

## 1. Put the files in your project

Extract the automation ZIP into your existing `capstone-updated` folder. You should see `automation\sync-wazuh.ps1` next to your existing `agent` directory. The Wazuh integration add-on must already be installed. Run the Windows commands below from that project folder.

## 2. Install the snapshot helper on AWS

In PowerShell, confirm `ssh capstone` reaches the **real Ubuntu shell on admin port 22022**. If your alias still uses port 22, add `Port 22022` under `Host capstone` in your Windows SSH config.

```powershell
scp .\automation\cowrie-snapshot.py capstone:cowrie-snapshot.py
ssh capstone
```

At the **AWS Ubuntu** prompt:

```bash
sudo install -o root -g root -m 0755 \
  ~/cowrie-snapshot.py /usr/local/sbin/capstone-snapshot
sudo -n /usr/local/sbin/capstone-snapshot
ls -lh ~/capstone-auto-logs.tgz
exit
```

Expected outcome is a nonempty archive. `sudo -n` must succeed without prompting. Your normal AWS admin account typically already has the required sudo access. If it does not, grant that account passwordless permission only to the installed snapshot command, or run snapshots manually until an administrator configures it.

## 3. Set up key-based SSH to the local Wazuh VM

Skip key generation if you already have a working Wazuh SSH key and alias. Otherwise, create a separate key in **Windows PowerShell**. If that filename already exists, use the existing key or pick a new filename. Enter a passphrase when asked.

```powershell
ssh-keygen -t ed25519 -f "$env:USERPROFILE\.ssh\capstone-wazuh"
scp -P 22222 "$env:USERPROFILE\.ssh\capstone-wazuh.pub" wazuhadmin@127.0.0.1:capstone-wazuh.pub
ssh -p 22222 wazuhadmin@127.0.0.1
```

At the **local Wazuh VM** prompt, authorize the public key. Run this once.

```bash
umask 077
mkdir -p ~/.ssh
chmod 700 ~/.ssh
printf '\n' >> ~/.ssh/authorized_keys
cat ~/capstone-wazuh.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
exit
```

Add this alias to your Windows `%USERPROFILE%\.ssh\config`:

```sshconfig
Host capstone-wazuh
    HostName 127.0.0.1
    Port 22222
    User wazuhadmin
    IdentityFile ~/.ssh/capstone-wazuh
    IdentitiesOnly yes
```

For a passphrase-protected key, start the Windows OpenSSH agent once from an **administrator PowerShell**:

```powershell
Set-Service ssh-agent -StartupType Automatic
Start-Service ssh-agent
```

Back in your **normal PowerShell**, load the Wazuh key and verify both connections can run without prompting. If your AWS key also has a passphrase, load that key with `ssh-add` as well. The first ordinary SSH connection to each alias should already have verified the host key.

```powershell
ssh-add "$env:USERPROFILE\.ssh\capstone-wazuh"
ssh -o BatchMode=yes capstone true
ssh -o BatchMode=yes capstone-wazuh true
```

Expected outcome is no output or password prompts. With a failing test, get the corresponding ordinary `ssh` command working first. [Microsoft OpenSSH key management](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement)

## 4. Install the Wazuh publisher

From Windows:

```powershell
scp .\automation\wazuh-publish.py capstone-wazuh:wazuh-publish.py
ssh capstone-wazuh
```

At the **Wazuh Ubuntu VM** prompt:

```bash
sudo install -o root -g root -m 0755 \
  ~/wazuh-publish.py /usr/local/sbin/capstone-wazuh-publish
sudo visudo -f /etc/sudoers.d/capstone-wazuh
```

Add exactly the following line, then save and exit. The trailing double quotes restrict the permission to this command with no arguments.

```sudoers
wazuhadmin ALL=(root) NOPASSWD: /usr/local/sbin/capstone-wazuh-publish ""
```

Test, then return to Windows:

```bash
sudo -n /usr/local/sbin/capstone-wazuh-publish </dev/null
sudo systemctl is-active wazuh-manager
exit
```

Expect a JSON count of zero appended records and an active manager. The publisher uses the existing `/var/ossec/logs/capstone/events.jsonl` file. Install the Wazuh integration and run its dashboard smoke test first if that file does not exist. The scheduled script only invokes these narrowly scoped helpers, rather than sending arbitrary privileged commands to either VM.

## 5. Run it once manually

Use the actual timestamp you recorded when you opened Cowrie on **port 22**. An ISO timestamp with Malaysia's `+08:00` offset works. The example below is a placeholder. If you want to import both periods, use the earlier UTC start and use the recorded switch time to separate periods in your analysis.

```powershell
$StudyStart = Read-Host 'Enter your recorded study start (for example 2026-11-25T22:00:00+08:00)'
& .\automation\sync-wazuh.ps1 -PythonPath $Python -StudyStart $StudyStart
```

`$Python` is the full path to the runtime you use for the tracker. If PowerShell flags the extracted script as downloaded, inspect it and then run `Unblock-File -LiteralPath .\automation\sync-wazuh.ps1`. The exporter uses your controlled-session CSV to exclude your test sessions. It includes `live-policy.json` and `hosted-alerts.csv` when those files exist.

Each run creates an `evidence\wazuh-sync-...` folder with the raw archive, extracted logs, model-derived export when present, and `sync.log`. The script re-exports the period from the selected study start through the fresh snapshot cutoff. The Wazuh publisher skips IDs already present in the intake, so a retry does not append another copy. For a small study this also lets a later snapshot add late observations. Preserve the intake file through the study because it is the publisher's record of what was sent. Existing duplicate alerts remain in Wazuh. If you need to revise an alert that was already published, handle it as an explicit correction rather than entering it again with the same ID.

The last output reports `appended` and `duplicates_skipped`, or says that no eligible records were in the window. Look in Wazuh for `rule.groups:capstone_deception AND data.sensor:"sg-cowrie-01"` with a time range that includes when the batch was sent.

## 6. Schedule it after the manual run passes

Use **Windows Task Scheduler → Create Task**, under the same Windows account that owns the SSH keys.

1. Under **General**, name it `Capstone Cowrie to Wazuh` and choose **Run only when user is logged on**.
2. Under **Triggers**, add a daily trigger at a time your laptop and Wazuh VM are normally on. Hourly collection is also possible if you need it, but daily fits a short capstone collection and uses less storage.
3. Under **Actions**, set **Program/script** to `powershell.exe`. To get the exact **Add arguments** line for your machine, run the block below and paste its single line. Keep `$Python` and `$StudyStart` from the manual run.

```powershell
$Script = (Resolve-Path -LiteralPath .\automation\sync-wazuh.ps1).Path
'-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -PythonPath "{1}" -StudyStart "{2}"' -f $Script, $Python, $StudyStart
```

4. Under **Settings**, leave overlapping instances disabled. Save the task, right-click it, select **Run**, and inspect the newest `sync.log`. A second successful run with no new observations should show no additions. Keep both the Windows host and the Wazuh VM running during scheduled uploads. [Microsoft Task Scheduler actions](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtaskaction)

The hosted Canarytoken service still emails you separately. Enter verified live alerts into `hosted-alerts.csv`, and the next batch will include them. There is no automatic email ingestion in this add-on.
