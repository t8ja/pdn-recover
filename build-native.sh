#!/usr/bin/env bash
# Auto-tuned native release build script for any arbitrary CPU architecture.
# Enables `-C target-cpu=native` so the compiler emits optimal instructions for the
# local CPU (e.g., AVX2+FMA+BMI2 on AMD Ryzen 5 3600 Zen 2, AVX-512, or ARM NEON).
set -euo pipefail

echo "Building pdn-recover & sysopt-probe with -C target-cpu=native..."
RUSTFLAGS="-C target-cpu=native" cargo build --release --workspace

echo ""
echo "Binaries ready:"
echo "  target/release/pdn-recover"
echo "  target/release/sysopt-probe"
echo ""
echo "Quick hardware probe:"
./target/release/pdn-recover --sysinfo
