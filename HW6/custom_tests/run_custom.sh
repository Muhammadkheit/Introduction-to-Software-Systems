#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."
make -B >/dev/null
echo "Running custom tests..."
for t in A B C D E F G H I; do
  echo "=== $t ==="
  ./nic_sim.exe custom_tests/${t}_param.in custom_tests/${t}_packets.in > custom_tests/out_${t}.txt
  nl -ba custom_tests/out_${t}.txt | sed -n '1,120p'
  echo
done
