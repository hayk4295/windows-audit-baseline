# Windows Audit Baseline

Use a local policy and a saved evidence snapshot to review a small fictional Windows fleet. The report makes three states visible: evidence meets the control, evidence contradicts it, or there is not enough typed evidence to decide. A missing registry/export value is not treated as an observed failure or a pass.

## Run

Requires Python 3.10+; no packages, Windows machine, permissions or network access.

```sh
python audit.py baseline.example.json snapshot.example.json
python audit.py baseline.example.json snapshot.example.json --json
python -m unittest -v
```

The included fixture reports **four passed, one failed, and one unknown**. The file server reports seven days against the fictional 14-day floor, and the workstation has no idle-lock evidence. Exit codes: **0** all controls pass; **1** at least one fail or unknown; **2** bad input or unreadable file. The original snapshot and policy are never changed. Reports use control names and outcomes, not raw evidence values.

## Input and practice

- A baseline maps each profile name to a nonempty list of controls. Each control has an ID, evidence field, operator, and expected value. Use `eq` for exact Boolean, integer or string matches, or `gte` for an integer minimum.
- Each snapshot host specifies its own ID, profile and evidence object. Unknown profiles and duplicate host IDs are input errors. Missing, null or wrong-type evidence is unknown, including integers where a Boolean is expected. Unused evidence is ignored.
- Copy the snapshot to a new filename, change the server retention to 14 and set the workstation idle lock to 10. Verify six passes and exit 0. Change the idle lock to the string `"10"` and explain why it is now unknown.

These values illustrate an invented organization policy, not Microsoft recommendations. Reported evidence is assumed to come from a trusted export. This CLI does not collect evidence, verify its freshness or origin, change any policy, connect to hosts, or certify compliance.
