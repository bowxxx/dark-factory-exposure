# Exposure — Dark Factory result (Krilin Solo)

- **Team:** Krilin Solo (solo entrant)
- **Track:** Exposure
- **Factory:** three coding-agent seats (planner / builder / checker) in
  Band Desktop, all on the `antigravity-acp` harness with model
  `gemini-4-hydrogen` (free tier, $0 spend). See `FACTORY.md` and
  `mandates/`.
- **Stage reached: stage 1 only.** The shared free Antigravity quota was
  exhausted about nine minutes into the submitted run, before the checker
  verdict and before stages 2–4. This repository is submitted honestly as
  a stage-1-only entry; there are no `stage-2/` … `stage-4/` folders.

## How to read this repository

| Path | What it is |
| --- | --- |
| `FACTORY.md` | Factory design, seats, workflow, costs, and the honest run report (timing, quota failure, test result). |
| `mandates/planner.md`, `mandates/builder.md`, `mandates/checker.md` | Generic seat mandates, one per seat, each naming its harness and model. They contain no track-specific detail. |
| `room.json` | Full Band session download for the submitted run (room `35600fc6-1480-4396-b4c4-f2c64597444d`), unedited. |
| `usage.json` | Output of `python -m harness usage`. It reads Claude Code / Codex session logs only, so the Antigravity seats do not appear in it; their model, time and $0 spend are reported in `FACTORY.md` instead. No token numbers are invented. |
| `stage-1/` | The complete stage-1 service the band built: `Dockerfile`, `RUN.md`, and Python 3.12 standard-library-only source (SQLite-backed). Build and run instructions are in `stage-1/RUN.md`. |

## Run summary (honest)

- Submitted run: 2026-12-16, dispatch 13:55 UTC, quota exhausted
  14:04 UTC. The stage-1 dispatch was the only human input.
- The planner delegated the complete spec to builder and checker; the
  builder produced `stage-1/`; the checker prepared an independent
  verification suite but the quota died before its verdict.
- Local coordinator check afterwards: the builder's stage-1 unittest
  suite passes 6/7. The one failure is a wrong expectation in the
  builder's own test (plan size 500 vs expected 150), not a service bug
  per the spec's slot rules. The stage-1 code was **not** hand-edited
  after the run.
- Clean-container build was not verified locally (no Docker on the VM);
  the Dockerfile is `python:3.12-slim` with zero external dependencies.
- Cost: **$0** (free tier only). Stages 2–4 were not attempted in this
  run because the quota reset (6 days 11 hours) fell after the deadline.
