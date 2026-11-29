# Suspicious Scheduled Task Persistence

## Objective

Identify process activity that may represent scheduled-task creation or modification combined with suspicious execution characteristics. The query uses a risk-scoring approach to prioritize events for analyst review.

Scheduled Tasks are a legitimate Windows automation feature. A high score is an investigation priority, not proof of persistence or compromise.

## Data source

- **Platform:** Microsoft Defender for Endpoint
- **Table:** `DeviceProcessEvents`
- **Lookback:** 14 days

## Detection logic

The query starts with process events involving `schtasks.exe`, PowerShell, PowerShell 7, or Command Prompt. It then adds points for combinations of indicators:

| Indicator | Score |
|---|---:|
| Scheduled-task creation or modification arguments | +30 |
| Encoded or obfuscated command indicators | +30 |
| Hidden or non-profile execution indicators | +20 |
| SYSTEM/highest privilege or selected schedule triggers | +20 |
| Suspicious parent process | +20 |
| Execution path references to selected writable/system data directories | +20 |

Only events with a cumulative score of **40 or higher** are returned.

The query groups matching events by device, account, executable, command line, initiating process, and risk score. It retains first/last seen times and event count.

## Risk interpretation

| Score | Triage priority |
|---:|---|
| 70+ | High |
| 40–69 | Medium |
| Below 40 | Not returned |

The score is a heuristic for prioritization. It is not a calibrated probability or malware verdict.

## Investigation guidance

Review:

- Scheduled task name, action, trigger, and run-as identity where available
- Full command line and whether a task was actually created or only attempted
- Parent process and its command line
- User, device, and execution time
- Executable/script path, hash, signature, and prevalence
- Related process, file, registry, and network events
- Whether the task matches approved software deployment or administration

Correlate the process event with task-registration telemetry or the task definition itself before concluding that persistence was established.

## False-positive considerations

Potential benign sources include:

- Endpoint management and software deployment
- Backup and monitoring agents
- IT automation
- Administrative maintenance scripts
- Security testing and red-team exercises

Tune only after reviewing the task action, parent process, user, device role, and business justification. Avoid blanket exclusions for administrative accounts or signed tools.

## Limitations

- The query scores process command-line evidence; it does not independently verify that a scheduled task was successfully registered.
- The parent-process list and command-line indicators are intentionally selective and will not cover every persistence method.
- File-location checks operate against the command line, so quoting, environment variables, path variations, or alternate syntax can affect matching.
- The 14-day lookback and score threshold should be validated against available telemetry and environment behavior.

## MITRE ATT&CK mapping

Potential mappings, depending on the evidence:

- **T1053.005 — Scheduled Task/Job: Scheduled Task** (primary)
- **T1059.001 — PowerShell**
- **T1027 — Obfuscated Files or Information**
- **T1105 — Ingress Tool Transfer**

Apply technique mappings only when the corresponding behavior is present in the event and investigation evidence.

## Validation status

The scenarios in [test-cases.md](test-cases.md) define expected query behavior. They are validation plans, not a claim that the scenarios have been executed in a lab.

## Files

- [Detection.kql](Detection.kql)
- [metadata.yaml](metadata.yaml)
- [test-cases.md](test-cases.md)
- [references.md](references.md)
