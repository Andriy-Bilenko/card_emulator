#!/usr/bin/env bash
# Unified test harness for card_emulator_pivot (C++ gtest + Python pytest).
#
#   test/run_tests.sh              # C++ (gtest + gcov gate) and Python (pytest + cov gate)
#   test/run_tests.sh --cpp        # C++ only
#   test/run_tests.sh --py         # Python only
#
# Env:
#   CE_CPP_COV_MIN  line-coverage gate for ce_emulate/ce_profile/ce_isodep (default 100)
#   CE_PY_COV_MIN   line-coverage gate for card_image_parse.py            (default 100)
#   CE_BUILD_DIR    CMake build dir (default test/build)
#   CE_HOST_SYSTEM_MBEDTLS=ON  use system mbedTLS >= 3.x instead of the fetched 3.6
#   CE_HOST_LOG=1   print engine LOG lines to stderr while testing
#
# Needs: cmake, g++, gcov, gcovr, python3 and network access on first run
# (googletest + mbedTLS are fetched by CMake; pytest/pytest-cov are pip-installed
# into .venv).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIVOT="$(cd "$HERE/.." && pwd)"
BUILD="${CE_BUILD_DIR:-$HERE/build}"
CPP_MIN="${CE_CPP_COV_MIN:-100}"
PY_MIN="${CE_PY_COV_MIN:-100}"

RUN_CPP=1
RUN_PY=1
case "${1:-}" in
  --cpp) RUN_PY=0 ;;
  --py) RUN_CPP=0 ;;
  "" | --all) ;;
  *) echo "usage: $0 [--cpp|--py|--all]" >&2; exit 2 ;;
esac

run_cpp() {
  echo "=== C++ host tests (gtest + gcov) ==="
  local extra=()
  if [ -n "${CE_HOST_SYSTEM_MBEDTLS:-}" ]; then
    extra+=(-DCE_HOST_SYSTEM_MBEDTLS="${CE_HOST_SYSTEM_MBEDTLS}")
  fi
  cmake -S "$HERE" -B "$BUILD" -DCE_COVERAGE=ON "${extra[@]}"
  cmake --build "$BUILD" -j"$(nproc)"

  # fresh counters so the report reflects exactly this run
  find "$BUILD" -name '*.gcda' -delete
  (cd "$BUILD" && ctest --output-on-failure)

  gcovr -r "$PIVOT" \
    --object-directory "$BUILD" \
    --filter "$PIVOT/ce_emulate(_tlv|_genac|_gpo)?\\.cpp" \
    --filter "$PIVOT/ce_profile\\.cpp" \
    --filter "$PIVOT/ce_isodep\\.cpp" \
    --print-summary \
    --txt "$BUILD/coverage.txt" \
    --html-details "$BUILD/coverage.html"
  cat "$BUILD/coverage.txt"
  if gcovr -r "$PIVOT" \
    --object-directory "$BUILD" \
    --filter "$PIVOT/ce_emulate(_tlv|_genac|_gpo)?\\.cpp" \
    --filter "$PIVOT/ce_profile\\.cpp" \
    --filter "$PIVOT/ce_isodep\\.cpp" \
    --fail-under-line "$CPP_MIN" >/dev/null; then
    echo "C++ line coverage gate (>= ${CPP_MIN}%) OK"
  else
    echo "C++ line coverage below ${CPP_MIN}% (see $BUILD/coverage.txt)" >&2
    return 1
  fi
}

run_py() {
  echo "=== Python tests (pytest, card_image_parse.py) ==="
  cd "$PIVOT"
  if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
  fi
  if [ ! -x .venv/bin/pytest ] || ! .venv/bin/python -c 'import pytest_cov' 2>/dev/null; then
    .venv/bin/pip install -q pytest pytest-cov
  fi
  .venv/bin/pytest test/ --cov=card_image_parse --cov-report=term-missing \
    --cov-fail-under="$PY_MIN"
}

[ "$RUN_CPP" = 1 ] && run_cpp
[ "$RUN_PY" = 1 ] && run_py
echo "ALL OK"
