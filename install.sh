#!/bin/bash
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH BASH_ENV ENV
umask 077
cd -P -- "$(dirname -- "$0")"
exec /usr/bin/python3 -IB installer/main.py "$@"
