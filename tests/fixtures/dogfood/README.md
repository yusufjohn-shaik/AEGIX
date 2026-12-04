# Dogfood baseline

`aegix-self.baseline.json` records findings that Aegix intentionally produces
when it scans its own repository. Every entry is in test data, documentation
examples, or rule definitions:

- `crates/aegix-fix/src/lib.rs` contains vulnerable snippets used to test the
  remediation engine.
- `crates/aegix-fix/src/test_gen/` contains generated regression-test templates.
- `crates/aegix-core/src/suppression.rs` contains suppression examples.
- `crates/aegix-api/src/fuzzer.rs` contains injection payloads.
- `crates/aegix-dist/src/manifest.rs` contains archive path-traversal tests.
- `crates/aegix-mcp/src/executor/facade.rs` contains vulnerability explanations.
- `crates/aegix-sast/src/rules/builtin.rs` contains the rule regexes themselves.

The CI dogfood job scans production source with:

```bash
aegix scan . \
  --exclude tests \
  --exclude target \
  --exclude fuzz \
  --no-container \
  --baseline tests/fixtures/dogfood/aegix-self.baseline.json \
  --format sarif
```

A new finding is not suppressed unless its exact rule and location match the
baseline. Regenerate the baseline only after reviewing each new entry:

```bash
aegix scan . \
  --exclude tests \
  --exclude target \
  --exclude fuzz \
  --no-container \
  --save-baseline tests/fixtures/dogfood/aegix-self.baseline.json
```
