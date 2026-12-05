# Reproducible Builds

Aegix release binaries are built from locked dependencies with a fixed target
and the release profile in `Cargo.toml`. Two clean builds of the same commit,
toolchain, and target should produce byte-identical binaries.

## Linux x86_64 (musl, release target)

```bash
rustup target add x86_64-unknown-linux-musl
sudo apt-get install -y musl-tools   # Debian/Ubuntu

CARGO_TARGET_DIR=target/repro-a \
  cargo build --release --locked -p aegix-cli --target x86_64-unknown-linux-musl

CARGO_TARGET_DIR=target/repro-b \
  cargo build --release --locked -p aegix-cli --target x86_64-unknown-linux-musl

sha256sum \
  target/repro-a/x86_64-unknown-linux-musl/release/aegix \
  target/repro-b/x86_64-unknown-linux-musl/release/aegix

cmp \
  target/repro-a/x86_64-unknown-linux-musl/release/aegix \
  target/repro-b/x86_64-unknown-linux-musl/release/aegix
```

The two digests must match and `cmp` must exit 0. The
[`Reproducible Build`](.github/workflows/reproducible.yml) workflow runs the same
comparison on every push and pull request.

## Notes

- `Cargo.lock` is committed and every build uses `--locked`.
- The release profile uses thin LTO, one codegen unit, symbol stripping, and
  abort-on-panic.
- Reproducibility is checked for Linux x86_64 musl. The same source is used for
  the Linux aarch64 and macOS archives, but those targets are not yet checked
  byte for byte in CI.
- A reproducible binary is not automatically a safe binary. Verify the signed
  checksums and provenance described in the README before running a release.
