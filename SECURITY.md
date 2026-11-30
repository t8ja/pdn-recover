# Security Policy

## Handling Untrusted & Corrupted Binary Inputs

`pdn-recover` parses untrusted, truncated, and corrupted binary `.pdn` files (XML headers, MS-NRBF object graphs, and GZip/DEFLATE streams). We treat memory safety, integer overflow bounds, and DoS resilience (allocation bombs) as first-class security properties:

- **Memory Safety:** Core parsing, carving, and compositing are implemented in safe Rust; `unsafe` blocks are strictly confined to read-only `mmap` initialization and runtime-guarded SIMD swizzle intrinsics (`AVX2` / `SSSE3` / `NEON`).
- **Allocation Bounds:** NRBF array lengths, member counts, XML header lengths, and chunk sizes are strictly range-checked before allocation, and batch runs enforce `sysopt::MemoryBudget`.

## Reporting a Vulnerability

If you discover a crash, out-of-bounds read/write, excessive allocation / zip-bomb bypass, or other security issue:

1. Please **do not** disclose exploit details publicly before a fix is available.
2. Open a [GitHub Security Advisory](https://github.com/t8ja/pdn-recover/security/advisories/new) or contact the maintainers directly with a minimal reproducer (sanitized `.pdn` or hex snippet) and the output of `pdn-recover --version`.
