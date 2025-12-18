#!/usr/bin/env bash
set -e

# rebuild first
make clean && make

# loop over test0, test1, test2
for i in 0 1 2; do
  echo "=== Running test$i ==="
  ./nic_sim.exe test${i}_param.in test${i}_packets.in > my_output${i}.out
  if diff -u test${i}_res.out my_output${i}.out; then
    echo "→ test$i passed ✅"
  else
    echo "→ test$i FAILED ❌  (see diff above)"
  fi
  echo
done
