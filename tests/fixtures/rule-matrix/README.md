# Rule matrix fixtures

Paired known-bad and known-good inputs for the release gate.

- `sast/known-bad/` must produce exactly the rule ID encoded by each test.
- `sast/known-good/` must produce zero SAST findings.
- `secrets/known-bad/` must produce the expected secret rule ID.
- `secrets/known-good/` must produce zero secret findings.

Every new security rule or false-positive fix needs one file in each side of
the matrix before the rule can ship.
