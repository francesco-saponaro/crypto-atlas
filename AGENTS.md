# Rules for coding agents

These rules apply to any coding agent working in this repo. They exist because an agent can make a change look finished
without it being right. A person reviews every change against `.github/pull_request_template.md` before it is merged.

## The project in one paragraph

Crypto Atlas is a cryptographic inventory. Sensors (a TLS probe and Nmap) scan servers, turn what they find into CBOM
(CycloneDX 1.6), and upload it to an API that correlates it into one inventory of endpoints and certificates. A policy
engine finds weak cryptography. `SPEC.md` is the source of truth for what is being built; read it before changing anything.

## Commands

| Command | What it does |
| --- | --- |
| `pnpm check` | Lint, typecheck and tests. Must pass before a change is called done |
| `pnpm test` | Tests only |
| `pnpm secrets` | Scans every file for secrets |

## Hard rules

1. **Never weaken a test to make it pass.** No deleting tests, no `.skip` or `.only`, no loosening an expected value,
   no changing a test and the code it tests in the same step without saying why. If a test fails, the code is wrong
   until a person decides otherwise.
2. **Tests first.** For new behaviour or a bug fix, write the failing test first, show it failing, then make it pass.
3. **Never switch off the checks.** No `any`, no `// @ts-ignore` or `// @ts-expect-error`, no `eslint-disable`, no
   changes to `tsconfig.base.json`, `eslint.config.js`, the pre-commit hook or `.github/workflows/` unless asked.
4. **Never touch the scan allow-list (`scope.json`).** Don't add hosts to it, remove it, or add a way around it. Sensors scan only
   hosts that someone has permission to test.
5. **All outside input goes through a zod schema.** Uploads, scanner output and query parameters are untrusted.
6. **No secrets.** Never write keys, tokens or passwords into any file, and never commit `.env` files.
7. **No new dependencies without asking.** Say which package, why, and what the alternative without it would be.
8. **Stay in scope.** Do the step you were asked for. Don't refactor, rename or "improve" unrelated code.
9. **Follow the standard.** CBOM fields come from the CycloneDX 1.6 specification. Don't invent fields.

## Before saying a change is done

- Run `pnpm check` and `pnpm secrets`, and report their real output.
- List every file you changed and why.
- Say what you did not do or are unsure about. "Done" means done and checked, not "probably works".
