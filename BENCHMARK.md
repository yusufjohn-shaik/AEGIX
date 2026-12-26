# Benchmark

This is a small, reproducible local benchmark, not a competitive comparison.
It measures process wall time and peak resident memory for three workloads and
checks that the fixture app still produces its expected findings.

## How to reproduce

```bash
cargo build --release -p aegix-cli
./scripts/benchmark.sh
```

The script uses GNU `time`. On macOS, install it as `gtime`
(`brew install gnu-time`). It runs 5 measured batches of 50 scans per case
after one warmup batch, reports the mean wall time per scan, and reports the
largest peak RSS seen in any batch.

Environment overrides: `AEGIX_BIN`, `ITERATIONS`, `WARMUP`, and `BATCH`.

## Results

Measured on 2026-12-05 with Aegix 1.0.0, rustc 1.99.1, in the release profile.

| | |
| :--- | :--- |
| Host | AMD Ryzen 7 7840HS, 14 GiB RAM |
| OS | Linux 7.3.6 x86_64 |
| Command | `./scripts/benchmark.sh` |

| Case | Mean wall per scan | Peak RSS |
| :--- | ---: | ---: |
| SAST + secrets, vulnerable fixture app | 0.008 s | 9.4 MiB |
| Dogfood scan of Aegix with baseline | 0.045 s | 10.3 MiB |
| SCA audit of the root `Cargo.lock` | 0.004 s | 7.8 MiB |

The dogfood case scans Aegix itself while excluding `tests`, `target`, and
`fuzz`, and suppresses the 44 reviewed baseline findings. The SCA case parses
the workspace lockfile only, not the test fixtures.

## Detection check

The benchmark ends by scanning `tests/fixtures/vulnerable-app` as SARIF and
requiring exactly 5 deduplicated results (`CG-SECR-001` is deduplicated against
`CG-SEC-AWS-001` when both SAST and secret engines run). The paired rule matrix
is the broader detection gate:

```bash
cargo test -p aegix-sast -p aegix-secret -p aegix-container -p aegix-dast \
  --test fixture_matrix_test
```

It covers 28 rule cases (5 SAST, 8 secret, 8 container, 7 DAST header rules).

## Limits

- Timings include process startup and are measured on one warm machine.
- The fixture app and lockfile are small; these numbers show startup and
  scanning overhead, not large-repository throughput.
- No comparison with other scanners is implied.
