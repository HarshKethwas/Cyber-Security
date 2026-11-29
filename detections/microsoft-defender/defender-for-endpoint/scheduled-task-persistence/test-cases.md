# Test Cases — Suspicious Scheduled Task Persistence

Run only in an authorized lab or test tenant. These are expected-behavior scenarios; they have not been represented as executed tests.

| ID | Scenario | Expected query behavior |
|---|---|---|
| ST-01 | Scheduled-task creation command includes an encoded-command indicator | Score reaches or exceeds 60; event is returned |
| ST-02 | Scheduled-task creation command is launched by a listed suspicious parent process | Score reaches 50; event is returned |
| ST-03 | A scheduled-task command contains only the creation indicator and no other scored behavior | Score is 30; event is not returned |
| ST-04 | A PowerShell command contains hidden-execution and writable-path indicators but no task-creation indicator | Score reaches 40; event is returned for review |
| ST-05 | Routine process activity contains none of the scored indicators | Score remains below 40; event is not returned |

## Analyst validation

For each positive result, verify whether the task was actually registered, inspect its action and trigger, identify the run-as account, and correlate with task-registration telemetry and subsequent execution.

Do not treat the risk score alone as confirmation of persistence.
