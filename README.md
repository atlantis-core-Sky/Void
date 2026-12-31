# VOID

Start here: [QUICKSTART.md](QUICKSTART.md)

VOID is an experimental programming language and toolchain built for AI/LLM systems, not for humans to write by hand.

A human gives the logic. An LLM writes VOID as dense signs/graph nodes, declares data, permissions and budget, and VOID validates the frontier, compiles to native code, runs it, and returns a receipt with output, exit code and fingerprint.

## What VOID is

- A sign/graph language for LLMs: humans do not need to read the signs.
- A validator and permission frontier: a program only touches what its keys allow.
- A native compiler path: validated VOID programs can compile and run as native code.
- A receipt system: output, exit, fingerprint and errors come back measurable, not as vibes.

## What it is for

- Local private tools without cloud: an LLM builds a small VOID program, you approve its keys, it runs locally and leaves a receipt.
- Agents with memory and budget: tasks, data and limits declared up front, results checked instead of trusted.
- Data and task automation: totals, checks, file work and repeatable jobs with exact permissions.
- IAM and security review: identity routes, veto/revocation checks and hostile-case testing inside a declared frontier.
- Testing AI-written code: paste the logic, run it in the cage, see what it touched, attempted or was rejected for.
- Research: break the frontier, publish receipts, measure false positives and speed per task.

The point is not that humans learn VOID syntax. The point is that a human gives logic, an LLM writes signs, VOID enforces keys, and the receipt proves what happened.

## What VOID is not

- Not 1.0. Not production. `listo_para_1_0=false`.
- Not a chatbot, not a prompt trick, not magic.
- Not a finished Python replacement yet. Some host/orchestration parts still use Python.
- Not a promise of general 10x speed. Speed claims must be measured per task.
- Not permission to run untrusted programs on sensitive machines.

## Current evidence, honestly

Internal DK measurements for the experimental candidate include: adversarial frontier bar 6,380 cases with 0 escapes outside the declared key, validation 65/65, equivalence 65/65, and matrix PASS 10/86 for 1.0 readiness. Residual blockers C08-C13 remain declared. False positives and provenance gaps remain visible in the verdict/receipt files.

That means: real enough to test, break and measure. Not finished enough to trust blindly.

## Try it

Linux or Termux, x86_64 or ARM64, Python 3, git. Windows: use WSL.

```sh
git clone https://github.com/atlantis-core-Sky/Void.git
cd Void
bash install.sh
python3 void.py corre ia/ejemplos/fib.signos --json
python3 void.py corre ia/ejemplos/hola.signos --json
```

Expected: fib output 75025 exit 0, hola output 42 exit 0.

## For LLMs

Read QUICKSTART.md, ia/ESPECIFICACION.md, ia/PLANTILLA.md and ia/ejemplos/ first. Do not invent signs. Validate, diagnose, fix fingerprint, then require `corre --json` exit 0 with expected output.

Historical receipts are history, not current truth.

## License

VOID core: AGPL-3.0-only, copyright DK. Full text in LICENSE, scope in LICENSE-NOTICE.md. Commercial licensing only by signed agreement with DK, see COMMERCIAL.md. Experimental, no warranty, not production.
