# Contributing to Cortex

Thank you for your interest in contributing to **Cortex**! Contributions, bug reports, and feature proposals are welcome.

## Development Setup

### Prerequisites
- **Rust** (stable toolchain, 2024 edition)
- **Windows** (MSVC toolchain) or **Linux** (GNU or musl toolchain)
- Optional: `cargo-llvm-cov` for code coverage, Python 3 for integration drills

### Build & Verify
Before submitting a pull request, please ensure all formatting, lint, and test checks pass:

```bash
# Check formatting
cargo fmt --all -- --check

# Run Clippy with warnings as errors
cargo clippy --all-targets -- -D warnings

# Run the unit and integration test suite
cargo test
```

## Pull Request Guidelines
1. **Keep changes focused:** One logical change or bug fix per pull request.
2. **Preserve read-only guarantees:** Cortex is strictly a read-only, non-destructive auditing tool. Never introduce probes that modify system state, terminate processes, or open outbound network connections.
3. **Add tests:** New sensors, exporters, or UI components should include unit tests.
4. **Update documentation:** If you add CLI flags, sensors, or change behavior, update `README.md` and the relevant files in `docs/`.
5. **Commit messages:** Use clear, descriptive commit messages (e.g., `feat(sensors): ...`, `fix(ui): ...`, `docs: ...`).

## Reporting Issues
Please open a GitHub Issue with:
- Operating system and architecture (e.g., Windows 11 x64, Linux x86_64)
- Steps to reproduce the issue
- Expected vs. actual behavior
- Relevant logs or error output (redact any sensitive host identifiers)
