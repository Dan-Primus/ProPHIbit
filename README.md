# ProPHIbit

Keeps PHI out of Claude Code. See [docs/architecture.md](docs/architecture.md) for the design.

**Status:** the server, plugin, log viewer and dashboard work in the lab. Use made-up data only. See the known gaps in the design before considering real PHI.

## Run the server

1. `.\setup.ps1` creates `.env` with random secrets.
2. Read the [SQL Server licence](https://go.microsoft.com/fwlink/?linkid=857698), then set `ACCEPT_EULA=Y` in `.env`.
3. `docker compose up -d --build`
4. `docker compose exec api dotnet ProPHIbit.Server.dll add-user <name> --admin` prints an access token once. Running it again replaces the token.
5. Put the token in `$env:PROPHIBIT_ADMIN_TOKEN` and run `.\test-server.ps1`.

Other server commands: `disable-user <name>` and `purge`.

Back up `PROPHIBIT_DATA_KEY`. Without it, stored originals can't be read.

## Website: dashboard and log

Open the server's address in a browser: `http://127.0.0.1:5080` in the lab. Accounts are separate from plugin tokens and are made on the server:

`docker compose exec api dotnet ProPHIbit.Server.dll add-site-user <name> <role>...`

This prints a generated password once. Save it in a password manager. Running it again replaces the password and roles and ends the person's sessions. `disable-site-user <name>` removes access at once.

| Role | Can do |
|---|---|
| `viewer` | See the dashboard, search the log and see masked text |
| `investigator` | Also see the dashboard for one person, and reveal an original after giving a reason |
| `administrator` | Read the audit trail. Can't see the log without one of the other roles. |

Run `.\test-site.ps1` after changing it. It makes temporary accounts, adds log entries and disables the accounts when done.

## Plugin

Needs a recent Claude Code; tested on 2.1.353. On a version too old to run the masking, such as 2.1.87, it blocks every prompt. On Windows it also needs Git Bash.

The source is in `plugin/`, and this folder is a plugin marketplace named `prophibit`. Its two settings are the server URL (`http://127.0.0.1:5080` in the lab) and an access token. Each user should have their own token, created without `--admin`.

Once installed, it applies to every session, and an unreachable server blocks all prompts. To turn it off, use `/plugin`, which also stops logging. To keep the log but stop masking and blocking, use log-only mode.

### Log-only mode

```powershell
docker compose exec api dotnet ProPHIbit.Server.dll set-setting log_only 1
```

Nothing is masked or blocked, **so PHI reaches Claude**. The log shows "Would mask" and "Would block" instead. It applies to everyone using the server from their next prompt. Use `0` to enforce again.

## Detection rules

Edit `src/ProPHIbit.Server/policy.json`, change its `version`, then run `docker compose restart api`.

- `types`: which kinds of PHI to look for, and the minimum score for each.
- `patterns`: custom rules. `context` words raise the score when they appear nearby. Use single words in their base form ("admit", not "admitted"). Very common words such as "see" are ignored, so put those and any phrases in the pattern itself.
- `always_catch` and `always_ignore`: word lists. Ignored words match exactly and only when they stand alone, so "Jack Docker" is still masked. Never add a word that is also a person's name.

After any change, run `.\tests\test-detection.ps1`. It reports false alarms and fails if any made-up identifier in `tests/detection-cases.json` is missed. Add real false alarms to that file, reworded so they hold no real data.

## API

All `/v1` calls need `Authorization: Bearer <token>`.

| Call | Purpose |
|---|---|
| `GET /health` | Is the server ready? |
| `GET /mode` | Is log-only mode on? Needs no token. |
| `POST /v1/check` | Check content. `action` is `allow`, `mask` or `block`. Anything other than a 200 response means "block". |
| `GET /v1/admin/settings` | Feature flags and retention periods |
| `PUT /v1/admin/settings/{name}` | Change one: `{"value": 0}` |
