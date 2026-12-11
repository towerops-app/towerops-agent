# TowerOps Agent

## Workflow

- Keep changes on a branch off the latest `main`; never commit or push directly to `main`.
- Run `make test`, `make vet`, and `make lint` before pushing.
- Use `make proto` after changing `proto/agent.proto`; keep it identical to the server's canonical schema.
- Use `gh pr create --base main` for pull requests.

## Conventions

- Preserve credential confidentiality in logs, errors, tests, and retained scheduler state.
- Bound queues by bytes where payload sizes vary, and make cancellation release workers, timers, sockets, and spool capacity.
- Keep the legacy wire path working when adding capability-gated protocol features.
- Prefer deterministic tests and existing package seams; avoid sleeps for synchronization.

## Mutation testing

- `make mutate-diff` mutates only lines changed from `main`; run it before pushing logic changes. `make mutate` runs everything and takes over an hour.
- Config lives in `.gremlins.yaml`. A surviving mutant means a missing assertion: add an ordinary test next to the code's other tests, then rerun with `gremlins unleash --mutant <id>`.
