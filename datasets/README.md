# Cowrie field observations and evaluation data

This release accompanies the final report. Its 9 December 2026 snapshot extends the earlier five-session analysis to 13 authenticated field sessions. Use this folder for the final figures.

## Verify the results

Download the whole repository and run either command from its root with Python 3.11 or later. The second command also starts a temporary local HTTP receiver to repeat the seven controlled scenarios three times each.

```sh
python datasets/verify.py
python datasets/verify.py --rerun-trials
```

The verifier cross-checks the published tables, trains the policies with seed 42 and reproduces the six comparisons in [results.json](results.json). It needs neither AWS access nor a running Wazuh server. It checks consistency and reproducibility. Independent verification of the original capture would require supervised access to private records.

## Live observations

Cowrie on AWS recorded SSH events from 25 November 2026 at 23:00 until 9 December at 15:04:13 Malaysia time (UTC+8, end exclusive). The first and last days are partial. Counting used original event times, removed identical JSON records and excluded known controlled sessions, configured administrative addresses, loopback and records missing a session or source.

| File | What to check |
| --- | --- |
| [Daily counts](daily_counts.csv) | 10,639 connections, 9,809 failed logins, 13 successful logins, 167 command inputs and 10 uploads. A connection can contain several attempts. |
| [Source distribution](source_distribution.csv) | 556 distinct source addresses. One accounted for 9,228 failures. Addresses do not identify individual people. |
| [Authenticated sessions](field_sessions.csv) | Cases A through M in login order. F1 through F6 group uploads with identical SHA-256 digests. Case J accounts for 144 of the 167 command inputs. |

An upload records a file entering the decoy. It does not establish execution. Raw logs, credentials, addresses, command strings, token URLs, original identifiers and uploaded files are withheld.

## Review recommendations

[Activity sequences](triage_sessions.json) contain 566 historical training sessions and 13 live holdout sessions. Match the holdout session label to the case column. Each sequence retains up to 32 post-login observations with relative times. This cap explains why the 65 holdout activities differ from the full command and upload counts.

The evaluation treats a recorded file entering the decoy as a positive observation. Both the deployed Q-learning policy and the fixed rules selected all 10 positives using 10 review units. The archive-trained policy used 20. The transfer metadata baseline reads the label directly. These comparisons measure review allocation on a small sample and demonstrate no accuracy advantage over the simple rules.

## Controlled honeytoken tests

[Trial records](controlled_trials.json) use generated Cowrie references and local HTTP requests. All 21 tests passed. The receiver recorded 15 activations, including nine linked, three unmatched and three ambiguous. Repeated requests can produce multiple records. These are controlled tests. No unsolicited hosted honeytoken activation was confirmed in the field study.
