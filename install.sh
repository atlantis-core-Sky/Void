#!/bin/sh
set -eu
python3 --version
python3 void.py corre --json ia/ejemplos/fib.signos
echo "VOID ready. Try: python3 void.py corre --json ia/ejemplos/fib.signos"
