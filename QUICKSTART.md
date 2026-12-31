# VOID quickstart
Experimental, not 1.0 and not production. Residual blockers C08-C13 remain declared in VEREDICTO.md.
Supported first path: Linux or Termux, x86_64 or ARM64, Python 3. Windows: use WSL. Run every command from the repository root; do not run loose ELF files.
```sh
git clone https://github.com/atlantis-core-Sky/Void.git
cd Void
bash install.sh
python3 void.py corre ia/ejemplos/fib.signos --json
```
Expected: JSON receipt with output 75025 and process exit 0. Exit 0 means the program ended cleanly with r0=0; any other exit is a failure even if a number printed.
Second check, same directory:
```sh
python3 void.py corre ia/ejemplos/hola.signos --json
```
Expected: JSON receipt with output 42 and exit 0.
If either check fails, do not edit signs by guessing. Run:
```sh
python3 ia/void_ia.py diagnostica ia/ejemplos/fib.signos --json
```
For LLMs: read QUICKSTART.md, ia/ESPECIFICACION.md, ia/PLANTILLA.md and ia/ejemplos/ only. Forbidden as current truth: *-deepseek*, RECIBO-*-LIGERO*, auditoria-externa/ and historical receipts. Never invent a sign; validate, diagnose, fix fingerprint, then require corre --json exit 0 with expected output.
License AGPL-3.0-only core, copyright DK. Commercial by signed agreement.

install.sh builds VOID tools from source if the native tools are missing.
