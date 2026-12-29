#!/bin/bash
# ClusterFuzzLite build script for CyberViser Hancock (Python / Atheris)
# $OUT is set by ClusterFuzzLite to its output directory
# $SRC is set by ClusterFuzzLite to the source directory

set -e

# Ensure we're in the correct directory
cd "$SRC"

# Install project and fuzzing dependencies
pip install --progress-bar off -r requirements.txt
pip install --progress-bar off atheris pyyaml

# Generate Atheris harnesses outside $OUT
FUZZ_SRC=$(mktemp -d)
export FUZZ_SRC
trap 'rm -rf "$FUZZ_SRC"' EXIT

python - <<'EOF'
import os, sys
sys.path.insert(0, os.getcwd())
from fuzzing_agent.specialists.clusterfuzz_integration import generate_clusterfuzzlite_harnesses
generate_clusterfuzzlite_harnesses(
    ['hancock_agent'],
    output_dir=os.environ['FUZZ_SRC'],
)
EOF

# Fail early if no fuzz targets were generated
if ! ls "${FUZZ_SRC}"/fuzz_*.py 1>/dev/null 2>&1; then
    echo "ERROR: No fuzz targets (fuzz_*.py) found in ${FUZZ_SRC}" >&2
    exit 1
fi

# Package each harness as an executable fuzz target
for fuzzer in "${FUZZ_SRC}"/fuzz_*.py; do
    compile_python_fuzzer "$fuzzer"
    target="${OUT}/$(basename "$fuzzer" .py)"
    if [ ! -x "$target" ]; then
        echo "ERROR: Fuzz target was not compiled: ${target}" >&2
        exit 1
    fi
done

echo "Fuzz targets written to ${OUT}:"
ls "${OUT}"
