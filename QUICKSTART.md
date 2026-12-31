# VOID Quickstart by DK
Experimental. Not 1.0, not production.
Need Linux x86-64, Python 3, git.
git clone https://github.com/atlantis-core-Sky/Void.git
cd Void
./install.sh
Expected fib salida 75025 exit 0.
First program:
echo '[["CONST",0,42],["PRINT"],["CONST",0],["EXIT"]]' > entrada.json
python3 void.py autor entrada.json hola.signos
python3 void.py corre --json hola.signos
Expected salida 42 exit 0.
LLM read ia/README.md then ia/ESPECIFICACION.md. Humans give logic, LLM writes signs, VOID validates, compiles native, returns receipt.
License AGPL-3.0-only core, copyright DK. Commercial by signed agreement.
Supported now: Linux x86-64 from repo root. Windows/ARM not quickstart yet.
LLM: do not invent signs, do not use historical eco files first, read ia/README.md.
Accept only corre --json with exit 0. Exit is r0 at EXIT, set CONST 0 before EXIT.
