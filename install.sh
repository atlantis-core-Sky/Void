#!/bin/sh
set -eu
command -v git >/dev/null || { echo "git missing" >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info>=(3,8), sys.version' || { echo "Python 3.8+ required" >&2; exit 1; }
case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) echo "unsupported arch: $(uname -m)" >&2; exit 1;; esac
python3 void.py corre ia/ejemplos/fib.signos --json
echo "VOID ready" >&2
