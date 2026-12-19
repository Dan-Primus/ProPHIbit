# ProPHIbit: proposed architecture

Status: draft, 2026-12-19. Built and tested in the lab: the server (except legal holds), the plugin, and the website with its log viewer, dashboard, rules page and audit trail.

## Goal

Keep PHI out of Claude Code prompts and tool results. One central server holds the detection rules and the log, so every user gets updates at once and there is one place to see what was checked and what was done.

## Overview

```mermaid
flowchart LR
  subgraph PC["Each user's PC"]
    CC[Claude Code] --> H[ProPHIbit plugin hook]
  end
  subgraph SRV["ProPHIbit server"]
    API[ProPHIbit API<br/>sign-in, policy, logging]
    AN[Presidio analyzer]
    AM[Presidio anonymizer]
    DB[(Log database)]
    API --> AN
    API --> AM
    API --> DB
    V[Admin site<br/>log, dashboard, rules] --> DB
  end
  H -- "HTTPS, server URL from plugin settings" --> API
  CC -- "allowed or masked content only" --> M[Claude]
```

| Part | Job |
|---|---|
| **Plugin** | Sends content to the server and carries out its decision. Holds no detection rules. |
| **ProPHIbit API** | The only address users connect to. Identifies the user, applies policy, calls Presidio, writes the log. |
| **Presidio** | Finds and masks PHI. Reachable only from the API. |
| **Log database** | Check records, original content and the audit trail. The audit trail has its own schema and permissions. |
| **Admin site** | Web pages for the log viewer, dashboard and detection rules. Requires sign-in, and every view and change is recorded. |

Presidio needs the API in front of it because it has no built-in sign-in, user identity or audit log.

## How the plugin works

The plugin is a **hooks module**, a newer kind of Claude Code hook that can rewrite content. Standard hooks can only block a prompt.

| Where | What ProPHIbit does |
|---|---|
| Typed prompt | Masks it and sends it on. The user sees the masked text. |
| Slash command | Masks what follows the command name |
| Tool result or error, `@` file, CLAUDE.md, hook output | Masks it before it joins the conversation |
| `Write`, `Edit`, `NotebookEdit`, `Bash`, `PowerShell` | Blocks the call if it contains a placeholder such as `<PERSON>`, which would overwrite the real value |
| Images and documents | Blocks or withholds them, and logs that it did |

Shell commands that clearly only read or search may contain a quoted placeholder. The server decides, from a short list of read-only commands. Redirects to files, substitutions and any command not on the list stay blocked.

Text that Claude Code writes itself, such as tool lists and the working folder, isn't checked. Masking a folder path would break file access.

### When something fails

| Problem | Result |
|---|---|
| Server down, wrong token, unsafe URL or settings missing | Prompts are blocked and other content is withheld |
| Server fails partway through a session | Tool results are withheld |
| Module didn't load, or Claude Code is too old to support it | A standard hook in the same plugin blocks every prompt |

In log-only mode none of these block. The plugin remembers the server's last answer, so if the server can't be reached, content passes unlogged and the user sees a notice. If the module didn't load, the standard hook asks the server for the mode, and blocks if it gets no answer.

The standard hook needs a signal from the module naming the current session. It is a shell command, so on Windows it needs Git Bash.

## Plugin settings

| Setting | Example | Notes |
|---|---|---|
| `server_url` | `https://prophibit.example.com` | Lab or work server |
| `api_token` | (secret) | Marked sensitive, so it goes in Claude Code's credential store |

Neither is marked required. Claude Code doesn't load a module whose required settings are missing, so the plugin checks them itself and blocks. Plain `http` is accepted only for a server on the same PC.

Policy, such as minimum scores and what to block, lives on the server and not in the plugin. New detection rules therefore need no update on users' PCs.

## API

`POST /v1/check`

```json
{
  "event": "UserPromptSubmit",
  "session_id": "...",
  "prompt_id": "...",
  "tool_name": null,
  "content": "Patient John Smith ..."
}
```

```json
{
  "check_id": "...",
  "action": "mask",
  "masked_content": "Patient <PERSON> ...",
  "findings": [{ "type": "PERSON", "count": 1 }],
  "policy_version": "2026-12-18.1"
}
```

`action` is `allow`, `mask` or `block`. `GET /health` reports on the API, Presidio and the database. The user comes from the token, never from the request body.

## Log

The log is internal and records everything, including original content while `log_originals` is on.

**Check record:** one per check

| Field | Purpose |
|---|---|
| Time, user, machine | Who and when |
| Session ID, prompt ID | Link a prompt to the tool calls it caused |
| Event, tool name | What was checked |
| Action | `allowed`, `masked`, `blocked`, `overridden` or `error`. In log-only mode, `would_mask` and `would_block`. |
| Finding types, positions and scores | Why |
| Masked content | What was asked, with detected PHI removed |
| Policy version, flag values, duration | Reproduce decisions and spot slow checks |

**Original content:** stored in a separate table, linked by `check_id`, and encrypted with its own key. Keeping it apart lets it have tighter access and a shorter retention period than the check records.

Masked content can still contain PHI that detection missed, so the whole log is handled as PHI. Checks that never reach the server can't be in the log.

### Feature flags

Flags live on the server and take effect without a plugin update.

| Flag | Default | Effect |
|---|---|---|
| `log_only` | Off | Mask and block nothing, and log what would have happened. PHI reaches Claude. |
| `allow_override` | Off | Let people send their own masked prompt or blocked image anyway. Each use is logged and audited before anything is sent. Never offered for tool results, because people may not know what is in them, or when a check fails, because it couldn't be recorded. |
| `log_originals` | On | Store original content for new checks |
| `log_masked_content` | On | Store masked content. When off, only the check details are kept. |
| `log_allowed` | On | Log checks where nothing was found |

- Only administrators can change a flag. Each change records who, when, and the old and new values.
- Turning `log_originals` off affects new checks only. Originals already stored stay until they expire or an administrator purges them.

### Retention

Each kind of data has its own period, set on the server. These are starting points, to be confirmed with work's records policy.

| Data | Proposed period |
|---|---|
| Original content | 30 days |
| Check records, including masked content | 1 year |
| Audit trail | 6 years |

- A daily job deletes expired data and records what it removed as counts, never content.
- A legal hold pauses deletion for chosen users or dates.
- Backups need the same limits, or deleted data lives on in them.

### Viewing the log

Viewing is through a web page on the server, never by direct database access, which the audit trail would not record. The lab has a read-only database login (`prophibit_reader`) for looking at made-up data. Leave it out at work.

| Role | Can do |
|---|---|
| **Viewer** | Search check records and see masked content |
| **Investigator** | Also reveal an original, one record at a time, after entering a reason |
| **Rule manager** | Edit, test and publish detection rules. Cannot see log content. |
| **Administrator** | Read the audit trail. Change flags, retention and roles. Cannot see log content by default. |

The audit trail records every search, dashboard view, record opened, original revealed (with its reason), export, purge, legal hold, and change to rules, flags, retention or roles. It is append-only: no role can edit or delete entries through ProPHIbit. The entry is written before the data is shown, so if auditing fails, nothing is displayed.

A database administrator could still bypass the page. At work, send a copy of the audit trail to a separate system they don't control.

As built:
- **Accounts** are separate from plugin tokens and have generated passwords. Administrators manage both on the Users page. They can't change their own account, so they can't give themselves access to the log or lock everyone out. They could still make a second account with other roles, which the audit trail shows. Tokens that can change settings are only made on the server. One person can have several roles. At work, don't give one person both Investigator and Administrator.
- **Sessions** end after 30 minutes idle or 8 hours, at sign-out, and when an account is changed or disabled. Restarting the server also signs everyone out.
- **Search text and reasons are masked** before they go in the audit trail, because it is kept for 6 years. If masking isn't available, the search or reveal is refused. Detection can still miss something.
- **A revealed original** is hidden again after 2 minutes.
- **Not built yet:** changing flags or retention from the site, export, and legal holds. Flags and retention change through the API or on the server.

## Log storage

**SQL Server**, 2022 or later.

| Need | How SQL Server covers it |
|---|---|
| Security | Encryption of the database files and backups, per-role permissions, built-in access auditing |
| Querying | SQL, with full-text search as an optional component |
| Reporting and dashboard | The log viewer's own dashboard, plus Power BI if wanted |
| Retention | Date-partitioned tables make bulk deletion cheap |

Alternatives considered:
- **PostgreSQL:** equally capable and free. The best fallback if licensing is a problem, but encrypting the database files needs the disk or an add-on.
- **Elasticsearch or OpenSearch:** better free-text search at very large volume. Another system to secure, and weaker for transactional data such as rules and roles.

Design rules:
- The application encrypts originals before saving them, with keys held outside the database, so a database administrator or stolen backup can't reveal them. This means **originals can't be searched**. Search runs on masked content and check details.
- The dashboard reads counts and check details only, never prompt content. Give Power BI views with the same limits.
- The audit trail is in the same database, in its own `audit` schema. The server's login can read and add entries but not change or delete them. Expired ones are removed by a stored procedure that reads the retention setting itself. The server can still change that setting, so this limits mistakes and stolen logins but doesn't replace a copy elsewhere. Restoring the database to an earlier point also rolls back the audit trail.
- SQL Server's append-only ledger tables would make tampering evident, but they don't allow deleting rows, which conflicts with a retention period. Test this before choosing them.
- Use a free Developer edition in the lab. It isn't licensed for production, so work needs a licensed edition.

### Dashboard

**Built:** checks over time, findings by type, where they came from, close calls, response time and failed checks. It says when log-only mode is on, and counts PHI that reached Claude apart from PHI that was masked. Figures for one user need the Investigator role, because they can be read as monitoring staff. Each view is recorded in the audit trail.

Close calls are findings less than 0.05 above their cutoff under the current rules. Findings just below a cutoff would show possible misses, but the server doesn't record those yet.

### Release notes and About

Open to every signed-in role, because neither holds log data.

- **Release notes** lists the latest 500 commits. The Docker build reads them from the repository's history and keeps only the ID, date and message.
- **About** describes ProPHIbit and lists every dependency with its version, indented under what needs it. Server packages come from the build's own list, Presidio's from its images during the build, and the SQL Server version from the database itself.
- Presidio's images are fixed by digest in `compose.yaml`, so the list matches what runs.

## Managing detection rules

ProPHIbit needs its own rule management. Presidio has no admin screen, rule history or approvals. ProPHIbit stores the rules and sends them with each request, so Presidio stays a standard container and needs no restart when a rule changes.

Tested on the lab containers, 2026-12-18:

| Setting | Can be sent per request? |
|---|---|
| Minimum score | Yes, one value for all types |
| Minimum score per PHI type | **No.** ProPHIbit must apply these itself to the results. |
| Which PHI types to look for | Yes |
| Custom pattern rules with context words | Yes. An 8-digit MRN rule scored 0.3, raised to 0.65 by the nearby word "MRN". |
| Word lists to always catch | Yes. Caught a clinic name the default rules missed. |
| Word lists to always ignore | Yes |
| Masking style per type | Yes. Replace and partial mask both worked. |

Changing Presidio's language model isn't a per-request setting. Treat it as a server upgrade.

### FHIR JSON

Presidio needs sentence-like text, so it misses most names, dates and IDs in JSON. When content holds FHIR JSON, the server also masks by field (`FhirFinder.cs`) and combines the results with Presidio's.

| Field | Placeholder |
|---|---|
| Names, and the `display` of a link to a patient | `<PERSON>` |
| Street, city and postcode. State and country are left to Presidio. | `<LOCATION>` |
| Phone and email | `<PHONE_NUMBER>`, `<EMAIL_ADDRESS>` |
| Identifiers, member and authorization numbers, record IDs and links to them | `<MRN>` |
| Every date more exact than a year | `<PATIENT_DATE>` |
| Files held as base64, which can't be checked | `<FHIR_ATTACHMENT>` |

- Masked values are also masked where they repeat in that FHIR content's descriptions and HTML summary.
- It works on JSON inside a prompt, with line numbers, cut off at the end, or held as a string in other JSON.
- Providers, insurers, locations and FHIR definitions aren't masked by field. Presidio still checks them, and can mask an NPI or provider name.
- All IDs get the same placeholder. `Patient/<MRN>` shows the type of record, but not which one if there are several.
- **Not covered by field:** FHIR XML, a fragment without its `resourceType` (such as a search result or the middle of a file), and typed answers in a questionnaire. Only Presidio checks those.

### Features

Built:

- **Rule editor:** PHI types, score per type, patterns, always-catch and always-ignore lists. Each person has their own draft.
- **Test before publishing:** a draft runs against saved, made-up examples next to the rules in force. The page lists what changes and marks changes that could let PHI through. Publishing a draft that misses a known detail needs an explicit confirmation, which is audited.
- **Try an image:** shows Presidio's own black-out of a picture. A trial only, with Presidio's rules rather than ProPHIbit's. In a test on 2026-12-19 it left record numbers and street addresses visible. Images sent to Claude aren't changed: Claude Code lets a plugin read or drop a pasted image, but not replace it.
- **Versions:** each published policy is numbered, never changed, and recorded on every check. An old one can be published again. Every server asks the database for the newest version on each check, so a publish applies at once.
- **Pattern safety:** every repeat in a new pattern needs a limit, and the pattern must pass a timed test on the ProPHIbit server before Presidio sees it. This catches the common kinds of slow pattern, not every kind.
- **Placeholders of removed types** stay protected, because old conversations can still hold them.

Not built yet:

- **Approval:** at work, a second person approves a change. Loosening a rule can leak PHI. Today one rule manager can publish alone.
- **Report a mistake:** users flag a false alarm or a miss, which feeds the examples after the PHI is replaced with made-up values.
- **Masking style, and block or mask, per type.**

The **Rule manager** role edits, tests and publishes rules. It doesn't grant access to log content.

## Known gaps

- **Detection isn't perfect.** Bare 10 to 12 digit numbers, such as timestamps, are sometimes masked as phone numbers, and some PHI will be missed.
- **Images and PDFs** can't be checked, so the plugin blocks or withholds them.
- **Local copies:** the prompt as typed may remain in prompt history on the user's PC. Not checked yet.
- **Editing near masked text is limited.** Claude can't change a line by quoting its real values, because it never sees them.
- **Tools act on real data.** A command Claude runs can still read PHI and send it elsewhere. Only what returns to Claude is masked.
- **Raw PHI goes to the server** so it can be checked. It also stores it while `log_originals` is on. It needs HTTPS and must be approved to handle PHI.
- **Users can turn off an ordinary plugin.** At work it should be force-enabled through managed settings. How users are prevented from disabling it, and whether the URL can be preset, still needs checking.
- **Database setup uses `sa`** in the lab. It runs in its own container (`db-setup`) and exits. The server itself uses `prophibit_app`, which can't alter tables or the audit trail's history. Work needs a dedicated setup login instead of `sa`.
- **HTTPS isn't set up.** The lab server only accepts connections from its own PC.

## Alternative considered: LiteLLM gateway

[Presidio's LiteLLM sample](https://presidio.dataprivacystack.org/samples/docker/litellm/) masks traffic in a proxy between the user's apps and the AI provider. Reviewed from documentation on 2026-12-18. Not tested.

**Decision:** keep the hooks and the ProPHIbit server. Don't use LiteLLM as the base.

**Update after building the plugin:** it now masks prompts without a block and resend, and covers `@` files, CLAUDE.md and failed tool output. That removes the first two advantages below and the stated reason to revisit.

In its favor:
- It can mask a prompt in transit, with no block and resend.
- It sits in the path of everything sent, so it could cover `@` files, CLAUDE.md and failed tool output. Its documentation doesn't confirm that it scans all of these.
- It already has per-type scores, custom rules, and mask or block per type.

Against it:
- [Anthropic's gateway documentation](https://code.claude.com/docs/en/llm-gateway-protocol) says rewriting or redacting requests breaks Claude Code's message handling, and to "inspect without modifying".
- No equivalent was found to encrypted originals, reveal with a reason, or audited log viewing. Its admin audit log needs a paid licence.
- Its Claude Code guide uses API keys, billed per token. Whether it works with subscription logins wasn't confirmed.
- All Claude traffic would depend on it, not only the PHI checks.
- Open bugs that would affect this project: blocked requests are logged with the text that got them blocked ([BerriAI/litellm#50127](https://github.com/BerriAI/litellm/issues/50127)), and Presidio checks run one at a time per process ([BerriAI/litellm#47579](https://github.com/BerriAI/litellm/issues/47579)).
- Whether it blocks when Presidio is down isn't documented on the pages reviewed.

**Possible later use:** a gateway that only inspects and blocks, calling the same `/v1/check`, as a backstop for what hooks miss. Rules and the log would stay in one place.

**Revisit if** blocking and resending prompts proves too disruptive. Start with a lab trial, using made-up data, of whether masking in transit breaks Claude Code.

## Lab and work

Both run the same server and plugin. Only `server_url`, the token and the server's policy differ. The lab uses made-up data only.

## Build order

1. **Server:** API with `/v1/check`, Presidio, the log, feature flags and retention, run with Docker Compose.
2. **Plugin:** prompts, tool results, files and placeholder protection.
3. **Log viewer and dashboard (built):** sign-in, roles and the audit trail. Must exist before any real PHI is logged.
4. **Rule management (built, except approval):** rule editor, versions and test examples. Approval by a second person is needed before work use.
5. **Work readiness:** company sign-in, managed rollout, approved retention periods, audit copy.

## Decisions

| # | Question | Proposed |
|---|---|---|
| 1 | Log masked or original prompts? | **Decided:** both, with a flag to turn originals off |
| 2 | What happens when the server is down? | Block |
| 3 | Should masking be reversible? | No, at first. It would mean sending real values back to users' PCs. |
| 4 | If the log can't be written, should checks stop? | Block, so nothing goes through unrecorded |
| 5 | How long is each kind of data kept? | 30 days, 1 year and 6 years, to be confirmed |
| 6 | Where is the log stored? | **Decided:** SQL Server, with originals encrypted by the application |
| 7 | What language? | **Decided:** C#/.NET 10 for the server. The plugin is TypeScript, which hooks modules require, so nothing extra is installed on users' PCs. |
| 8 | Use LiteLLM as the base? | **Decided:** no. Possible later as an inspect-and-block backstop. |
| 9 | What does the site look like? | **Decided:** the "Blue chart" design: white and cobalt, magenta for blocked |
