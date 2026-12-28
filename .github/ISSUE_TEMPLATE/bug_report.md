---
name: Bug Report
about: Report a reproducible defect in AUFHEBER-VISOR (do not use for security vulnerabilities)
title: "[BUG] "
labels: bug
---

## Summary
Describe the unexpected behavior concisely.

## Environment
- AUFHEBER-VISOR version / commit SHA:
- Host kernel (`uname -a`):
- Compiler (`cc --version`):
- Build system (Make / CMake / Bazel):
- Hardware CPU flags (`PKU`/`OSPKE`/`RDTSCP`):

## Reproduction Steps
Provide a minimal C11 reproducer or test command (ideally reproducing under `make sanitize`).

## Observed vs. Expected Behavior
Include exact `AvStatus` return codes, sanitizer traces, or benchmark outputs.
