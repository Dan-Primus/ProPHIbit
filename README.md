# ProPHIbit

*Prohibit loss of PHI*

Keeps PHI out of Claude Code. See [docs/architecture.md](docs/architecture.md) for the design.

**Status:** the server, plugin, log viewer, dashboard and rules page work in the lab. Use made-up data only. See the known gaps in the design before considering real PHI.

## Run the server

1. `.\setup.ps1` creates `.env` with random secrets.
2. Read the [SQL Server licence](https://go.microsoft.com/fwlink/?linkid=857698), then set `ACCEPT_EULA=Y` in `.env`.
3. `docker compose up -d --build`
4. `docker compose exec api dotnet ProPHIbit.Server.dll add-user <name> --admin` prints an access token once. Running it again replaces the token.
5. Put the token in `$env:PROPHIBIT_ADMIN_TOKEN` and run `.\test-server.ps1`.

Other server commands: `disable-user <name>` and `purge`.

To update an older setup, run `.\setup.ps1` again first. It adds any missing database passwords to `.env` and changes nothing else.

Back up `PROPHIBIT_DATA_KEY`. Without it, stored originals can't be read.

## Database

Everything is in one SQL Server database, `ProPHIbit`. The test server uses `ProPHIbitTest`. The `db-setup` container creates or updates the tables and logins each time the server is started with `docker compose up`, then exits.

| Login | Password in `.env` | Can do |
|---|---|---|
| `prophibit_app` | `PROPHIBIT_DB_PASSWORD` | Used by the server. Reads and writes the main tables. Can add audit entries, but not change or delete them. |
| `prophibit_reader` | `PROPHIBIT_READER_PASSWORD` | Read only, for tools such as SSMS |
| `sa` | `MSSQL_SA_PASSWORD` | Everything. Only for setup. |

SQL Server can't be reached from outside Docker unless you add a port in a `compose.override.yaml`.

## Website: dashboard, log and rules

Open the server's address in a browser: `http://127.0.0.1:5080` in the lab. Accounts are separate from plugin tokens. Make the first administrator on the server:

`docker compose exec api dotnet ProPHIbit.Server.dll add-site-user <name> administrator`

This prints a generated password once. Save it in a password manager. After that, administrators add people, change roles, replace passwords and make plugin tokens on the **Users** page. They can't change their own account there.

The server commands still work, and are the way back in if no administrator can sign in. `add-site-user <name> <role>...` on an existing account replaces the password and roles and ends the person's sessions. `set-site-roles <name> <role>...` replaces the roles and keeps the password. `disable-site-user <name>` removes access at once.

| Role | Can do |
|---|---|
| `viewer` | See the dashboard, search the log and see masked text |
| `investigator` | Also see the dashboard for one person, and reveal an original after giving a reason |
| `rule-manager` | Edit, test and publish detection rules. Can't see the log without one of the other roles. |
| `administrator` | Manage website accounts and plugin tokens, and read the audit trail. Can't see the log without one of the other roles. |

Everyone who can sign in also sees **Release notes**, which lists the commits, and **About**, which lists every dependency and its version. Both are filled in when the server is built with Docker, so a commit shows up after the next build.

To test a change, start the test server, which has its own database, and run the scripts:

1. `docker compose --profile test up -d --build api-test`
2. `.\test-site.ps1`
3. `.\test-rules.ps1`, at least a minute later because of the sign-in limit
4. `.\tests\test-fhir.ps1`
5. `.\tests\test-database.ps1`
6. `docker compose --profile test stop api-test`

## Plugin

Needs a recent Claude Code; tested on 2.1.353. On a version too old to run the masking, such as 2.1.87, it blocks every prompt. On Windows it also needs Git Bash.

The source is in `plugin/`, and this folder is a plugin marketplace named `prophibit`. Its two settings are the server URL (`http://127.0.0.1:5080` in the lab) and an access token. Each user should have their own token, from the website's Users page.

Once installed, it applies to every session, and an unreachable server blocks all prompts. To turn it off, use `/plugin`, which also stops logging. To keep the log but stop masking and blocking, use log-only mode.

### Log-only mode

```powershell
docker compose exec api dotnet ProPHIbit.Server.dll set-setting log_only 1
```

Nothing is masked or blocked, **so PHI reaches Claude**. The log shows "Would mask" and "Would block" instead. It applies to everyone using the server from their next prompt. Use `0` to enforce again.

### Override

```powershell
docker compose exec api dotnet ProPHIbit.Server.dll set-setting allow_override 1
```

Off by default. When on, the plugin asks before it masks a typed prompt or blocks an image or document you attached, and **Override** sends the original. It also offers Override when Claude tries to write a placeholder. Meant for made-up data: an override sends real PHI just as easily. Each one shows as "Overridden" in the log and goes in the audit trail.

There is no override for what Claude fetches, such as files and query results, for slash commands, or when a check fails. Needs plugin 0.3.0 or later.

## Detection rules

Edit them on the website's Rules page, with the `rule-manager` role. Changes are saved as your own draft. A live preview shows what the draft would mask, and which test examples would newly get through. Test the draft, then publish it: it applies to everyone from the next check, with no restart. To undo a change, use an old version as a draft and publish it.

- **Types:** which kinds of PHI to look for, and the minimum score (cutoff) for each.
- **Patterns:** custom rules. Nearby words raise the score. Use single words in their base form ("admit", not "admitted"). Very common words such as "see" are ignored, so put those and any phrases in the pattern itself. Every repeat needs a limit of 100 or less, because one slow pattern would hold up everyone's checks.
- **Word lists:** ignored words match exactly and only when they stand alone, so "Jack Docker" is still masked. Never add a word that is also a person's name.
- **Test examples:** made-up texts that every draft is tested against. Add real false alarms, reworded so they hold no real data.

**FHIR JSON** is also masked by field, such as `Patient.name` and `subscriberId`. That part is built in, not a rule you can edit, but switching off a type also switches it off there. See [the design](docs/architecture.md#fhir-json).

`policy.json` and `detection-cases.json` in `src/ProPHIbit.Server` only fill a new, empty database. Editing them later changes nothing.

`.\tests\test-detection.ps1` checks a running server against the examples in `detection-cases.json`.

## API

All `/v1` calls need `Authorization: Bearer <token>`.

| Call | Purpose |
|---|---|
| `GET /health` | Is the server ready? |
| `GET /mode` | Is log-only mode on? Needs no token. |
| `POST /v1/check` | Check content. `action` is `allow`, `mask` or `block`. Anything other than a 200 response means "block". |
| `POST /v1/override` | Record that the person sent their own masked or blocked content anyway: `{"check_id": "..."}` |
| `GET /v1/admin/settings` | Feature flags and retention periods |
| `PUT /v1/admin/settings/{name}` | Change one: `{"value": 0}` |
