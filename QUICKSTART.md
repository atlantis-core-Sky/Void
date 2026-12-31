# VOID Quickstart by DK
Experimental. Not 1.0, not production.
Need: Linux x86-64, Python 3, git.
git clone https://github.com/atlantis-core-Sky/Void.git
cd Void
python3 ia/void_ia.py corre --json ia/ejemplos/fib.signos
Expected salida 75025 exit 0.
Write program: create entrada.json [["CONST",0,42],["PRINT"],["CONST",0],["EXIT"]]
python3 ia/void_ia.py autor entrada.json hola.signos
python3 ia/void_ia.py corre --json hola.signos
Read ia/README.md and ia/ESPECIFICACION.md. Humans give logic, LLM writes signs, VOID validates, compiles native, returns receipt.
License AGPL-3.0-only core, copyright DK. Commercial by signed agreement.
