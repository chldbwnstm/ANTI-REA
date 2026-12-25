#!/usr/bin/env bash
# Run portable unit tests from this checkout. No user directory or Docker socket mounts.
set -euo pipefail
cd "$(dirname "$0")/.."
image=python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPYFILE_DISABLE=1 tar -cf - \
  antirea/{__init__,scope,bindings,native_abi,python_frontend,python_runtime_hardening,python_mixed_module}.py \
  samples/multilang/bindings/{contract.json,fixture.c} samples/multilang/python/{arithmetic,control,exceptional}.py \
  tests/test_{scope,bindings,native_abi,python_frontend,python_context_vm,python_mixed_module,python_mixed_annotations,python_mixed_scopes}.py |
docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user 65534:65534 --pids-limit 64 --memory 512m --cpus 2 --tmpfs /tmp:rw,nosuid,nodev,size=128m \
  "$image" sh -ec 'cd /tmp && tar -xf - && python -B -m unittest discover -s tests -v'
