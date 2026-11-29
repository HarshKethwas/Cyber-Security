# Test Cases — Suspicious PowerShell Execution

Run only in an authorized lab or test tenant. These are expected-behavior scenarios; they have not been represented as executed tests.

| ID | Scenario | Expected query behavior |
|---|---|---|
| PSH-01 | PowerShell starts with an encoded-command indicator under a non-excluded user SID | Matching process appears |
| PSH-02 | PowerShell command line contains a download-method indicator | Matching process appears |
| PSH-03 | PowerShell runs a routine command with none of the listed indicators | No match from the indicator filter |
| PSH-04 | A matching command is launched under one of the excluded SIDs | Event is excluded |
| PSH-05 | A script uses an alternate syntax or indicator not in the list | May not match; demonstrates coverage limitation |

## Analyst validation

For positive results, confirm the exact command and script content, parent process, user context, file reputation, network connections, and whether the activity was authorized.

Do not treat a query match alone as proof of malicious execution.
