# two-bot-codeql-control
Operator-only control repo: runs reviewed CodeQL scanner and trusted publisher for two-bot-next. Dispatch-only; no PR triggers; candidate code never runs here with credentials.

Use the host's `codeql-control-dispatch <pr-number> <head-sha>` helper for manual recovery. It reads the live PR head before submitting the dispatch. The automated dispatcher uses the same helper and serializes submissions.

Each dispatch supersedes the active run for that PR. GitHub applies concurrency before a runner starts, so submitting a stale SHA directly can cancel the current scan. The runner checks the head again before starting scan setup.
