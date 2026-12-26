#!/usr/bin/env bash
set -euo pipefail
umask 077
unset CDPATH PYTHONPATH PYTHONHOME ENV BASH_ENV
export LC_ALL=C TZ=UTC
if (( $# > 1 )) || { (( $# == 1 )) && [[ $1 != --offline-only ]]; }; then
  printf '%s\n' 'usage: bash artifact_eval/reproduce_all.sh [--offline-only]' >&2
  exit 2
fi
here=${BASH_SOURCE[0]}
if [[ $here == */* ]]; then
  cd -P -- "${here%/*}/.." || exit 2
else
  cd -P -- .. || exit 2
fi
py=(python3 -I -S -B -X pycache_prefix=/dev/null)
"${py[@]}" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || exit 2
printf '%s\n' 'Offline reproduction | no downloads, credentials or fixture execution'
"${py[@]}" artifact_eval/verify_bundle.py --checksums-only || exit 3
"${py[@]}" artifact_eval/verify_bundle.py || exit 4
"${py[@]}" -m unittest discover -s tests -t . || exit 5
"${py[@]}" raw_e2e_bench/e2e_runner.py --summary || exit 6
printf '%s\n' 'PASS  offline reproduction'
