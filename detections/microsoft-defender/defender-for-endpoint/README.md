# Defender for Endpoint Detections

Microsoft Defender for Endpoint detection engineering projects built around endpoint telemetry and attacker behavior.

## Projects

### Office Application Child Process Detection & Hunting

Detects and hunts suspicious child processes launched by Microsoft Office applications.

- [Project README](office-application-child-process/README.md)
- [Suspicious Office Child Process](office-application-child-process/query-01-suspicious-office-child-process.kql)
- [Uncommon Office Child Process Hunt](office-application-child-process/query-02-uncommon-office-child-process.kql)
- [Metadata](office-application-child-process/metadata.yaml)

### Suspicious PowerShell Execution

Identifies PowerShell process command lines containing indicators associated with encoded execution, download activity, obfuscation, or hidden execution.

- [Project README](powershell-execution/README.md)
- [Detection query](powershell-execution/Detection.kql)
- [Metadata](powershell-execution/metadata.yaml)

### Suspicious Scheduled Task Persistence

Prioritizes process events combining scheduled-task activity with suspicious execution, privilege, parent-process, or file-location indicators.

- [Project README](scheduled-task-persistence/README.md)
- [Detection query](scheduled-task-persistence/Detection.kql)
- [Metadata](scheduled-task-persistence/metadata.yaml)

## Detection standard

Projects should document:

- Objective and threat scenario
- Data source and required telemetry
- Detection or hunt logic
- MITRE ATT&CK mapping
- Investigation pivots
- False-positive considerations
- Tuning guidance
- Validation test cases
- Response recommendations

Validation scenarios document expected behavior; they should not be described as executed tests unless they have actually been run.
