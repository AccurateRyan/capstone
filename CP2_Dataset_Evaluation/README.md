# Capstone 2 dataset evaluation

This directory contains the reproduction script. The original validation package contains two datasets and evaluation results. Keep the private inputs on the analyst machine when reproducing the evaluation.

## What the data represent

- `controlled_honeytoken_trials.jsonl` contains 21 labelled lab trials. A fresh local receiver database was used for each trial. Real HTTP requests went to the project’s receiver on loopback. The SSH reference events were generated fixtures. There are 15 receiver activation records. These events did not come from Thinkst’s hosted Web Bug or from unsolicited traffic.
- `archived_and_field_triage_dataset.jsonl` contains 566 training sessions from the Capstone 1 Cowrie archive and five holdout sessions from the later EC2 deployment. It contains pseudonymous session IDs, activity types, relative offsets and a structured transfer label. It excludes IP addresses, credentials, raw commands and downloaded files. The label indicates a recorded file entering the decoy. It is not an assessment of maliciousness or actual execution.
- `evaluation_results.json` contains measured coverage and simulated review costs. All eligible methods shared a four-unit budget per session. The explicit metadata rule uses the same field as the label because it is an operational routing baseline, not a predictor. The small holdout and two labelled training transfers limit generalisation.

## Reproduce the evaluation on Windows

In the project folder, recreate the equivalent historical SQLite database by importing the backed-up Cowrie JSON with your project’s passive tracker. Keep the archived binary artifacts out of this workflow.

```powershell
python .\agent\q_agent.py --db .\archive-review.sqlite3 ingest "PATH_TO_BACKUP_COWRIE_JSON" --sensor backup-review
```

Run the included `cp2_dataset_validation.py` with the project directory, the rebuilt archive database and the 1 December `wazuh-sync-20261201T145458792Z` snapshot folder. Use the project revision with `live-policy.json`, `controlled-sessions.csv` and `wazuh-auth-exclude.txt`. The script produces new controlled receiver times and token IDs on each run.

```powershell
python .\cp2_dataset_validation.py --project "PATH_TO_CAPSTONE_UPDATED" --archive-db "PATH_TO_ARCHIVE_REVIEW_SQLITE3" --field-snapshot "PATH_TO_WAZUH_SYNC_FOLDER" --output .\reproduced
```

## Extend Objective 2 with a real hosted receipt

With supervisor approval, create a separate Web Bug marked CP2 controlled test, or use the study URL and record its activation as controlled before triggering it. From a normal browser on your laptop, request the token once. Record the request time in UTC and save the provider’s alert email or alert-history entry. Verify the timestamp and matching token reminder. Record the token ID and the placement time if you will replay the alert via the project’s hosted-alert CSV. Keep the real URL private in shared reports. A hosted receipt demonstrates delivery from the controlled browser. Field counts may contain only unsolicited evidence. A local HTTP result is separate.
