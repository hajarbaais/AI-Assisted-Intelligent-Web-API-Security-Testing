## What and why

<!-- One or two sentences. Link the backlog item / epic (E1..E16). -->

## Type

- [ ] feature  - [ ] fix  - [ ] test  - [ ] docs  - [ ] refactor  - [ ] lab / benchmark

## Definition of Done (plan section 10.1)

- [ ] CI is green (backend tests + frontend build)
- [ ] Unit tests for the new plugin/function, and an integration test against at least one lab target
- [ ] New checks are tagged with WSTG / OWASP / CWE IDs
- [ ] Documented (README section or docs page) and visible in the UI or the report
- [ ] **No request leaves the scope**: plugins use `ctx.http` only, firewall tests pass
- [ ] No secret, password or real target in the code, tests or examples

## Shared contracts

- [ ] This PR does **not** change `scope/schema.py`, the `validate()` signature or the plugin contract
- [ ] ...or it does, and the other member agreed (explain below)

## How to test

<!-- Commands and expected result. -->

## Reviewer

<!-- The other member reviews. No direct push to main. -->
