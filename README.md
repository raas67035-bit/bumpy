<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d020e29f559b78c07664018e5c0bbfa17734c256177933fdbb330fcbebaac8af -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5ab6c25d0fc37d7b0e9b3f6cb4f5430ca3d1ad435b15f36c1c7bb5abd5d97121 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:74f8cee4d33030a84d0c2d7b71a306349be47136e0ce84071f41e26a6acbcc52 -->

# Bumpy

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3404a71f2679db8f1d4d7683887f0a55439817d5198125024e47c3c57874e2a7 -->

Bumpy serves the unchanged website capture in `site/source/`. The existing backend, reminder worker and Railway configuration remain in place. The captured site expects different APIs and includes recorded responses and third-party payment links; login, dashboard actions, reminders and payment flows are not integrated with this capture. The application security policy blocks the capture’s inline replay script.

<!-- /coderabbit-ai-generated:v1 -->

## Setup

Use Python 3.12 and `python3.12 start.py`, or use Docker Compose after copying `.env.example` to `.env`. Set `PUBLIC_URL`, Discord bot and OAuth settings, and `TOKEN_KEY` for encrypted account tokens. For Compose, set `DOMAIN` and grant UID 10001 write access to `data/`. Use one application instance per database.

Configure both OAuth redirect URLs in your Discord application: `PUBLIC_URL` plus `/auth/discord/callback` for the main dashboard, and `PUBLIC_URL` plus `/reminders/auth/discord/callback` for reminders. These are separate workspaces and use separate login sessions. Set the interactions endpoint to `PUBLIC_URL` plus `/discord/interactions`; `/status`, `/health`, and `/reminders` are registered by the main application when its bot credentials are configured.

## Data and payments

The main application uses `DB_PATH` (default `data/bumpy.db`). Reminders use `REMINDERS_DB_PATH`, defaulting to `reminders.db` beside `DB_PATH`. Never point both paths at the same file. If a previous reminders deployment put its database in `DB_PATH`, set `REMINDERS_DB_PATH` to that existing file and choose a different `DB_PATH`; neither database is automatically migrated into the other.

Crypto invoice creation and confirmation are temporarily unavailable: the previous code activated subscriptions without verifying transactions. They require a real verification provider before they can be enabled. Stripe and Discord have not been tested against live services; do not treat the test suite as confirmation of production payment or Discord behavior.

## Verify

Run `python -m unittest -v` in the installed environment. Tests use temporary databases and mocked provider responses. See [repository structure](docs/STRUCTURE.md).

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->