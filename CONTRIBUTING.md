# Contributing

1. Fork and create a branch.
2. Set up development as described in `docs/INSTALL.md` ("Local development").
3. Run the checks before opening a pull request (`pip install -r backend/requirements-dev.txt` first):
   ```bash
   cd backend && python -m pytest          # backend + CLI tests (SQLite)
   cd ../frontend && npm ci && npm run build
   ```
   Changes touching the database layer should also be tested on PostgreSQL (see `docs/TESTING.md`).
4. Rules of the project:
   - Every module that touches a target must start through `scans.start_scan` (which calls `scope.authorise_operation()`) and make every request through `ctx.check()` + `net.*`. No exceptions.
   - No feature may implement covert surveillance, credential theft, destructive payloads or stealth.
   - Do not add fake or placeholder scan results; an unfinished feature is shown as unfinished.
   - Add tests for new behaviour, especially anything security-relevant.
