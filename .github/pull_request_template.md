## What and why

<!-- What this change does, in one or two sentences, and which part of SPEC.md it belongs to. -->

## Review checklist

- [ ] The tests for this change were written first, and I saw them fail before the code made them pass
- [ ] No test was deleted, skipped or loosened to make it pass
- [ ] `pnpm check` and `pnpm secrets` pass locally, and CI is green
- [ ] Every input from outside (uploads, scanner output, query parameters) is checked by a zod schema
- [ ] Scanning still only reaches hosts on the allow-list
- [ ] No `any`, `@ts-ignore` or `eslint-disable` was added
- [ ] No secrets, and no `.env` files
- [ ] Any new dependency is explained here
- [ ] `SPEC.md` and the README still match what the code does
- [ ] If a coding agent wrote part of this, I have read and understood every line, and it follows `AGENTS.md`
