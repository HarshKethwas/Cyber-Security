# Suspicious PowerShell Execution

## Objective

Identify PowerShell process executions whose command lines contain indicators commonly associated with encoded commands, download activity, obfuscation, or hidden execution.

This is a broad behavioral detection. A match is a lead for investigation, not a verdict that the command is malicious.

## Data source

- **Platform:** Microsoft Defender for Endpoint
- **Table:** `DeviceProcessEvents`
- **Telemetry:** Process creation and command-line information

The query does not impose its own timestamp lookback. Set an appropriate time range in Advanced Hunting before running it, or add an environment-specific `Timestamp` filter before deploying it as a scheduled detection.

## Detection logic

The query:

1. Selects PowerShell executables: `powershell.exe`, `pwsh.exe`, and `powershell_ise.exe`.
2. Converts the process command line to lowercase for consistent matching.
3. Searches for indicators such as encoded-command flags, PowerShell download methods, expression evaluation, Base64 decoding, and hidden or non-profile execution switches.
4. Excludes several built-in service/application SIDs.
5. Aggregates matching events by device, account, executable, command line, and initiating process.
6. Returns first/last observed times and event counts to support triage.

## Investigation guidance

For each result, review:

- Full `ProcessCommandLine` and the actual decoded script content, where appropriate
- `DeviceName`, `AccountName`, and `AccountSid`
- `InitiatingProcessFileName` and `InitiatingProcessCommandLine`
- File path, hash, signature, and prevalence
- Related network, file, registry, and process activity
- Whether the execution aligns with an approved administrative task or software deployment

Useful investigation pivots include `DeviceNetworkEvents`, `DeviceFileEvents`, and related Defender alerts on the same device and around the event time.

## False-positive considerations

Legitimate activity can contain the same command-line indicators, including:

- Administrative and maintenance scripts
- Software deployment and endpoint-management tools
- Automation frameworks
- Developer workflows
- Security testing and red-team exercises

Do not create broad exclusions solely because a process is signed or launched by an administrator. Tune using verified device, account, parent-process, command-line, and business-context evidence.

## Limitations and tuning

- Several command-line indicators are broad and can match legitimate administration.
- The query excludes selected SIDs, but this is not a substitute for environment-specific validation.
- The query aggregates matching rows. Review raw process events when a detailed execution timeline is required.
- The query has no built-in lookback filter; constrain the Advanced Hunting time picker or add a configurable timestamp filter before operational deployment.
- The indicator list is not exhaustive and can be bypassed through alternate syntax, aliases, or other execution methods.

## MITRE ATT&CK mapping

Potential mappings, to be confirmed against the observed command and behavior:

- **T1059.001 — PowerShell**
- **T1027 — Obfuscated Files or Information**
- **T1140 — Deobfuscate/Decode Files or Information**
- **T1105 — Ingress Tool Transfer**

Not every result demonstrates all of these techniques.

## Validation status

The scenarios in [test-cases.md](test-cases.md) define expected query behavior. They are validation plans, not a claim that the scenarios have been executed in a lab.

## Files

- [Detection.kql](Detection.kql)
- [metadata.yaml](metadata.yaml)
- [test-cases.md](test-cases.md)
- [references.md](references.md)
