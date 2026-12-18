<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f4d8f01bd88a392c7fc733ca2d637cca656a4bda98e73fd082b25920de6bd1a7 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:32c5716e80843c02b575f748498d8011f81b434d38fbcf361e8aae4bc9014571 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:82527c8ea50d4ea28dcf78ae4b9cb47db5293b2c40205d64ea05407d6ba197f1 -->

# Repository structure

- `app/main.py`, `app/engine.py`, `app/billing.py`: main dashboard, scheduler, and existing Stripe integration.
- `app/reminders/`: separate reminder application, worker, OAuth session and SQLite database.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5e90d0734a51a498f83a5a3123398f7dbebb5f2e8cf690d87e111a2dddf120c1 -->

- `site/source/`: unchanged pages and assets extracted from `ss.zip`, served by `app/site.py`.

<!-- /coderabbit-ai-generated:v1 -->
- `tests/`: tests for reminders and the integration boundary. `test_app.py` covers the main application.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a876d4a1c07d1fbfd5d34d1bc50d8ec6243f5c1245c183e428ed35f6e00224fa -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:602915aa7654995ba4083aa7f3cde8b10bf488d2dc7f0a45b430feb2eabe8bac -->

- `docs/live/`, `docs/historical/`: notes and tests retained from earlier snapshots.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

Crypto payments are disabled until transaction verification is implemented. Both applications use separate databases and require separate OAuth callbacks; see [README](../README.md).

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
