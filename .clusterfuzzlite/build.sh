#!/bin/bash -eu
export PYTHONPATH="$SRC/quantumguard:${PYTHONPATH:-}"
for fuzzer in "$SRC"/quantumguard/.clusterfuzzlite/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done
