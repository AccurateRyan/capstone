# Beyond Passive Defence

Capstone 2 source code for processing Cowrie SSH honeypot events, correlating honeytoken evidence, recommending analyst review priorities with an offline Q-learning policy, and exporting alerts to Wazuh.

| Directory | Contents |
| --- | --- |
| `agent/` | SQLite event tracker, honeytoken receiver and correlation, Q-learning policy, Wazuh exporter, and tests |
| `automation/` | Cowrie log snapshots, scheduled Windows synchronisation, and Wazuh publishing |
| `wazuh/` | Custom rules, configuration examples, and setup guides |
| `CP2_Dataset_Evaluation/` | Study evaluation and reproduction script. The archived and field inputs are managed separately |
| `orchestration/` | Optional Mininet lab topology |

The tests and synthetic policy evaluation can run without the original deployment or study data. See [automation setup](automation/SETUP.md) for the scheduled pipeline.

# Capstone setup and evaluation

This revision pairs Cowrie post-login telemetry with a synthetic credential honeytoken and an offline Q-learning policy for analyst triage. Run the Windows or Linux smoke test first, then use the Cowrie walkthrough for a controlled cross-environment demonstration. The tracker uses the Python standard library and SQLite.

## 1. Run the tracker and train the AI

1. Open a terminal in the repository root. Use Python 3.10 or newer. On Windows, substitute `py -3` for `python` if that is your Python launcher. On Ubuntu, use `python3` if needed.
2. Run the tests, then train the initial policy and evaluate it against the two baselines.

```text
python --version
python -m unittest discover -s agent -v
python agent/q_agent.py train --policy policy.json --episodes 20000 --seed 42
python agent/q_agent.py evaluate --policy policy.json --episodes 2000 --seed 314
```

3. Keep `policy.json` on the analyst host. Pass `--policy policy.json` to `timeline` or `report` to include review recommendations. The commands work without a model and still preserve evidence and correlate token activations. Training creates a new model file. For additional runs, choose a fresh filename.
4. Read `mean_return` as simulated evidence value minus simulated review cost per episode. Compare it alongside `mean_review_units` and `actionable_surfaced / actionable_total`. Run more training seeds with distinct model files and evaluate each on the same validation cases when you report variability.

### How the AI works

The Q-table is indexed by the current observable stage and the remaining review budget. Each session starts with four review units. The choices are `record`, `review`, and `priority_review`, costing zero, one, and two units respectively. In the simulator, a higher-effort review has a greater chance of surfacing actionable evidence. The simulated reward is five for surfacing an actionable item, less a review cost of 0, 0.45, or 1.25. The code uses a learning rate of 0.08, a discount factor of 0.95, and a decaying epsilon from 0.30 to 0.05. Each update looks ahead to the next observed stage and the remaining budget after the chosen action. Terminal steps have no future value.

The optional Cowrie replay uses observed stage order. Actionability, review effectiveness, and review cost are still modeled assumptions. Runtime recommendations are greedy and use the saved Q-table. They do not alter Cowrie, its session behavior, its firewall, or the evidence retained. The purpose of the budget is to evaluate triage recommendations for the defender.

### Replay your backup for the project report

1. Extract **only** the Cowrie JSON member to a private temporary folder using your archive viewer. The member path is `home/cowrie/cowrie/var/log/cowrie/cowrie.json`. The raw log includes data such as login attempts and command text. Leave the captured download in the original archive.
2. Replace `PATH_TO_COWRIE_JSON` with the actual path and run the import. Use a consistent sensor name. Every option for the database goes **before** the subcommand.

```text
python agent/q_agent.py --db replay.sqlite3 ingest "PATH_TO_COWRIE_JSON" --sensor backup-review
python agent/q_agent.py --db replay.sqlite3 sessions --sensor backup-review --limit 5
python agent/q_agent.py --db replay.sqlite3 train --from-sensor backup-review --policy replay-policy.json --episodes 20000 --seed 42
python agent/q_agent.py --db replay.sqlite3 evaluate --from-sensor backup-review --policy replay-policy.json --seed 314
python agent/q_agent.py --db replay.sqlite3 timeline --sensor backup-review --session SESSION_ID --policy replay-policy.json
```

3. Replace `SESSION_ID` with a value from `sessions`. Read the JSON lines in chronological order. You should see authentication and subsequent observations such as command input, file transfer or forwarding requests where present. Technique identifiers are evidence hints. For example, an SSH command in the decoy can suggest T1021.004 without demonstrating that a second host was reached. A Cowrie file-download event records a file entering Cowrie, rather than a file leaving it. [Cowrie event reference](https://docs.cowrie.org/en/stable/OUTPUT.html) · [MITRE ATT&CK SSH](https://attack.mitre.org/techniques/T1021/004/) · [MITRE ATT&CK Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)

The replay keeps authenticated sessions with at least two post-login observations, takes up to the first 32 activity observations per session, and groups sessions in first-login order. The earliest 80% supply alternating training episodes alongside synthetic scenarios. The latest 20% are held out. Evaluation uses the same labeled draws for each baseline. It verifies the staged snapshot fingerprint before using the replay-trained policy. Keep this database frozen for reproduction. Use another database for new runs.

### Results reproduced from the backup

The archive contains two Python scripts, a Cowrie event log, and one captured file. The tracker imported **5,716** selected observations from **11,165** JSON records without a parse error. A second import added **0** rows. The archive replay yielded **41 training sessions** and **11 held-out sessions**.

| Evaluation | Policy | Mean return | Mean review units | Actionable surfaced |
| --- | --- | ---: | ---: | ---: |
| Synthetic holdout, 2,000 episodes | Cold untrained | 0.0000 | 0.0000 | 0 / 2,566 |
| Synthetic holdout, 2,000 episodes | Fixed rules | 3.2468 | 2.4965 | 1,853 / 2,566 |
| Synthetic holdout, 2,000 episodes | Offline Q-learning | 1.7831 | 1.4915 | 1,051 / 2,566 |
| Cowrie holdout, 11 episodes | Cold untrained | 0.0000 | 0.0000 | 0 / 20 |
| Cowrie holdout, 11 episodes | Fixed rules | 3.5955 | 2.2727 | 11 / 20 |
| Cowrie holdout, 11 episodes | Offline Q-learning | 3.5955 | 2.2727 | 11 / 20 |

The trained policy saved review units on the synthetic benchmark at the cost of missing more actionable items. It tied fixed rules on the small Cowrie holdout. The cold baseline is an untrained all-zero table with no evaluation-time exploration, so ties select `record`. It shows the behavior before pretraining. Report the fixed-rule comparison as the meaningful baseline when discussing operational value.

## 2. Demonstrate a honeytoken on Windows without Cowrie

This smoke test writes a synthetic authenticated Cowrie session and makes a real local HTTP activation request. Use the same extracted project folder in both PowerShell windows.

**Window 1**

```powershell
python agent/q_agent.py --db smoke.sqlite3 serve
```

**Window 2**

```powershell
python agent/q_agent.py --db smoke.sqlite3 issue --sensor smoke --path /srv/backup.env --output smoke.env

$eventTime = [DateTimeOffset]::UtcNow.ToString('o')
@(
    @{eventid='cowrie.session.connect'; session='demo01'; timestamp=$eventTime}
    @{eventid='cowrie.login.success'; session='demo01'; timestamp=$eventTime}
    @{eventid='cowrie.command.input'; session='demo01'; timestamp=$eventTime; input='uname -a'}
    @{eventid='cowrie.command.input'; session='demo01'; timestamp=$eventTime; input='cat /srv/backup.env'}
    @{eventid='cowrie.session.closed'; session='demo01'; timestamp=$eventTime}
) | ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content -Encoding utf8 smoke.jsonl

python agent/q_agent.py --db smoke.sqlite3 ingest smoke.jsonl --sensor smoke
$token = ((Get-Content -LiteralPath smoke.env | Where-Object { $_ -like 'BACKUP_ACCESS_TOKEN=*' }) -split '=', 2)[1]
$activation = Invoke-WebRequest -UseBasicParsing -Method Post -Uri 'http://127.0.0.1:8765/activate' -ContentType 'text/plain' -Body $token
$activation.StatusCode
python agent/q_agent.py --db smoke.sqlite3 report --policy policy.json
python agent/q_agent.py --db smoke.sqlite3 timeline --sensor smoke --session demo01 --policy policy.json
```

Expect HTTP `204`, `correlation: linked`, candidate count `1`, session `demo01`, a reference evidence ID, and a nonnegative reference-to-activation interval. Run the POST again to see `repeated: true` on the second activation. A well-formed unknown token also receives `204`, without producing an activation record. Stop the receiver with Ctrl+C. For a fresh run, use fresh database and artifact names.

## 3. Demonstrate with Cowrie in an isolated Linux VM

Use a disposable Linux VM with an isolated network, no production connectivity, and controlled or disabled egress during testing. Bind the private activation receiver to loopback on the analyst machine. Use an analyst station you control for the real activation trial. Move the approved log and synthetic artifact between the two environments manually. There is no need to expose the receiver to the Internet.

1. **Prepare Cowrie.** Follow the official installation guide for your version. For the current Cowrie 3.x pip workflow, create a virtual environment in a dedicated lab directory, install Cowrie, and run `cowrie init` from its state directory. With an existing Cowrie installation, use its established virtual environment and state directory and back up its local configuration. [Cowrie installation and filesystem guide](https://docs.cowrie.org/en/stable/INSTALL.html)
2. **Set Cowrie limits.** In the lab instance's `etc/cowrie.cfg`, edit the existing sections or add them once. The walkthrough uses the shell emulator and SSH on the VM's loopback. Confirm outbound isolation at the VM or network boundary.

```ini
[ssh]
listen_endpoints = tcp:2222:interface=127.0.0.1

[telnet]
enabled = false

[honeypot]
contents_path = /absolute/path/to/lab-honeyfs

[output_jsonlog]
enabled = true
```

3. **Issue the token on the analyst machine.** Use a fresh lab database. `/etc/issue.net` is an example path for a known Cowrie filesystem entry. Confirm the selected path exists using your version's emulated filesystem. If you add a new path, add the path to Cowrie's emulated filesystem metadata as well as providing the content. [Cowrie filesystem customization](https://docs.cowrie.org/en/stable/INSTALL.html#customizing-the-honeypot)

```text
python agent/q_agent.py --db lab.sqlite3 issue --sensor cowrie-lab --path /etc/issue.net --output backup.env
python agent/q_agent.py --db lab.sqlite3 serve
```

4. **Place the artifact in Cowrie.** Move a copy of `backup.env` to the Cowrie VM. Use the operator-managed honeyfs directory configured in step 2. The copy operation below creates a file in Cowrie's content overlay. From Cowrie's state directory, start or restart the lab instance using its own CLI.

```bash
mkdir -p /absolute/path/to/lab-honeyfs/etc
cp /path/to/backup.env /absolute/path/to/lab-honeyfs/etc/issue.net
cowrie start
ssh -p 2222 root@127.0.0.1
```

5. **Generate your ground-truth observation.** Use a lab-only login accepted by your Cowrie user database. At the Cowrie prompt run `uname -a`, `cat /etc/issue.net`, and `exit`. Confirm the synthetic token is displayed. Save the relevant `var/log/cowrie/cowrie.json` from that same Cowrie state directory on the analyst machine as `lab-cowrie.json`. Import that log using the placement's exact sensor name.

```text
python agent/q_agent.py --db lab.sqlite3 ingest lab-cowrie.json --sensor cowrie-lab
```

6. **Activate from the analyst machine.** In a separate Bash terminal there, paste the token recovered from the controlled Cowrie view when prompted. The request body is the token with no trailing newline. On Windows, use the PowerShell POST from section 2 with the recovered token as `$token`.

```bash
read -rsp 'Paste the lab token: ' token
printf '\n'
printf '%s' "$token" | curl --fail --silent --show-error -o /dev/null \
  -w 'HTTP %{http_code}\n' --data-binary @- http://127.0.0.1:8765/activate
unset token
```

7. **Read the evidence.** Run the report and open the timeline using the returned session value. Repeat with two distinct authenticated sessions that each reference the same placement before activation. The result should be `ambiguous` with two candidates and no emitted interval. For the unmatched control, issue a fresh token at a new path and activate it before anyone references that path.

```text
python agent/q_agent.py --db lab.sqlite3 report --window 3600 --policy policy.json
python agent/q_agent.py --db lab.sqlite3 timeline --sensor cowrie-lab --session SESSION_ID --policy policy.json
```

The model is optional for collection. Use UTC-synchronized system clocks so issuance, references and activations can be ordered reliably. Evidence from a different sensor, evidence after activation, and references outside the configured window do not provide a match. The reference parser recognizes a supported read command with the exact registered absolute pathname, such as `cat /etc/issue.net`. It does not infer acquisition from relative aliases, shell compounds, file copies, or command success codes. The receiver records the explicit POST time. A placement can be retired with `python agent/q_agent.py --db lab.sqlite3 retire TOKEN_ID`. For another token, use a new virtual path or a fresh run database.

### Interpreting the evidence

- **Linked** means there is exactly one authenticated Cowrie session with a qualifying reference to the registered token's path before the activation. Use the evidence ID to find that reference in its timeline.
- **Ambiguous** means several sessions qualify. Preserve the candidate count and withhold a specific session attribution and interval.
- **Unmatched** means there is a token activation with zero qualifying references at report time. A subsequent import may add older evidence, so import the relevant Cowrie snapshots before finalizing each report.
- **Reference-to-activation time** is receiver time minus the earliest qualifying reference in the window, in seconds. This is the proposal's TTE proxy. It measures the time between observations. The actual time of token acquisition or execution is unknown. A callback can originate from an operator or intermediary. It provides no proof of physical identity, VPN bypass, or successful lateral movement.

### Optional Wazuh integration

The tracker produces newline-delimited JSON, and Wazuh can read that format. On the lab Wazuh agent, add this entry inside `<ossec_config>`, using a path readable by the Wazuh agent on that machine. Pre-create the empty file and restart the lab agent before publishing.

```xml
<localfile>
  <location>/absolute/path/to/activation-events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

On the manager, add a lab rule using an unused custom rule ID. Test one sampled JSON line with `/var/ossec/bin/wazuh-logtest`, then restart the manager to load the rule for the live pipeline.

```xml
<group name="capstone_deception,">
  <rule id="100180" level="5">
    <decoded_as>json</decoded_as>
    <field name="event_id">^capstone\.honeytoken\.activation$</field>
    <description>Capstone lab honeytoken activation</description>
  </rule>
</group>
```

Once Cowrie snapshots for the run have been imported, append a report batch on the analyst station or transfer the batch to the collector. In Bash, for the first batch use the command below. For later batches use `--after LAST_PUBLISHED_ACTIVATION_ID` to prevent republishing the same IDs. Keep that cursor with the same lab database. Filter the Wazuh alerts by `rule.id:100180` and inspect `data.correlation` and `data.reference_to_activation_seconds`. This is a manual batch export. It has no background forwarder.

```bash
python agent/q_agent.py --db lab.sqlite3 report --policy policy.json --after 0 >> /absolute/path/to/activation-events.jsonl
```

[Wazuh log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/monitoring-log-files.html) · [Wazuh JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) · [Wazuh Logtest](https://documentation.wazuh.com/current/development/wazuh-logtest.html)

## 4. Position the research contribution

| Reference | What already exists | What this capstone measures |
| --- | --- | --- |
| [Cowrie](https://docs.cowrie.org/en/stable/OUTPUT.html) | Session, command, authentication, transfer and forwarding events | How much of the relevant history can be associated with a controlled token use using token identity, sensor, path, time and an authenticated session |
| [Thinkst Canarytokens](https://help.canary.tools/hc/en-gb/articles/10905485310109-Canarytoken-Overview-and-Use-Cases) and [Tracebit](https://tracebit.com/canary-tokens) | Trackable decoys, activation alerts and placement context | Whether adding a Cowrie evidence trail and explicit ambiguity handling improves correct session-link coverage relative to a token-only alert |
| [Q-Cowrie](https://link.springer.com/article/10.1007/s10207-026-01221-5) | Q-learning for selecting adaptive honeypot responses | Whether offline Q-learning allocates a fixed analyst review budget better than fixed rules on the same session scenarios |

A defensible contribution is **the reproducible evaluation of session-to-honeytoken correlation and budgeted analyst triage in one Cowrie testbed**. The evidence trail is useful even when the static baseline wins. Treat any improvement in reviewer efficiency or session-link accuracy as a result to measure. The comparison describes the public capabilities of the reference systems and does not claim first use of these components.

### Suggested replacement objective language

> Build and evaluate a Cowrie-based framework that correlates authenticated decoy sessions with controlled honeytoken activations. Report the ambiguity of each correlation and the elapsed time from the first qualifying decoy reference to activation. Compare offline Q-learning for evidence triage against a fixed-rule policy under the same review budget.

For the methodology and discussion, describe the network setup accurately. The archived Mininet/Open vSwitch script is an optional software topology. DPU hardware acceleration, Mahalanobis-triggered reconfiguration, and adaptive terminal behavior remain proposal objectives outside this revision. Any latency or jitter claims require an instrumented comparison using the relevant network hardware. The private receiver has been tested locally. The Linux Cowrie deployment, cross-machine trial and Wazuh integration are walkthroughs to execute in your own lab.

### Evaluation cases for the dissertation

| Ground-truth case | Expected result |
| --- | --- |
| One authenticated session references the path, then operator activates | Linked to that session with an evidence ID and elapsed time |
| Two authenticated sessions reference one placement, then operator activates | Ambiguous with two candidates |
| Operator activates without an eligible reference | Unmatched |
| A reference arrives after activation, or is older than the configured window | Unmatched |
| An ordinary GET request, malformed POST, or well-formed unknown token | Zero activation rows |
| A second valid POST for the same token | A repeat record with the original token ID |
| Reimport the same Cowrie log | Zero additional observation rows |

Log ground truth independently for each trial using an observer-controlled session identifier and timestamps. Count correct links, wrong links, ambiguous cases and unmatched cases separately. Report correct-session precision as correct links divided by all emitted links, and link coverage as correct links divided by all ground-truth linkable cases. Report false activations on benign trials with an explicit denominator. Compare the measured interval with your ground-truth timestamps and summarize absolute error. Repeat cases with different token placements and time gaps, then report the sample sizes and conditions.

## Files

- `agent/q_agent.py` replaces the original prototype entry point with a passive replay and reporting CLI, token registry, and loopback receiver. It never executes a command found in Cowrie logs.
- `agent/policy.py` contains the trainer, Q-table persistence and baseline evaluation.
- `agent/test_capstone.py` checks the HTTP workflow, correlation controls, replay idempotency and the training split.
- `orchestration/topo_bridge.py` is the original Mininet topology source, included for context. It is optional for the tracking demonstration.
