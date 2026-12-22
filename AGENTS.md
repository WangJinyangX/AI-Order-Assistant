# AGENTS.md

## Project scope

AI-Order-Assistant is a Java/Spring Boot campus commerce application with a Python/FastAPI agent. It supports local demonstrations with synthetic data; it is not evidence of production payment or delivery integration.

- `java-gateway/`: Java 21, same-origin browser pages, identity, catalog, quotes, inventory, payments, fulfillment and migration ownership.
- `agent-service/`: Python 3.13, FastAPI, LangGraph, model and tool orchestration; business data and authoritative mutations remain in Java.
- `compose.yaml`: the sole current default Compose entry point. `deploy/docker/` contains infrastructure build contexts; `deploy/compose/` contains scene overlays, bind-mounted configuration, and CI-only fixtures.
- `scripts/operations/`: initialization, backup/recovery, local release and integration operations; `scripts/acceptance/` and `scripts/browser/`: isolated business and model acceptance; `scripts/`: remaining cross-cutting checks and distribution tools; load/ contains load scenarios, docs/ guides, and licenses/ corresponding source materials.

Read [CONTRIBUTING](CONTRIBUTING.md), [project structure](docs/project-structure.md), [commerce workflows](docs/campus-commerce.md), [operations](docs/operations.md) and [distribution](docs/distribution.md) before modifying the corresponding areas.

## Architectural boundaries

- Preserve role and merchant isolation, server-side pricing, inventory and transaction invariants, idempotency and explicit customer confirmation.
- Agent tools may prepare a quote or cart; orders and payments are authoritative Java workflows. The older single-merchant path remains supported, with compatibility verification.
- Do not rewrite applied Flyway migrations. Add incremental migration scripts; review upgrade, backup and restoration requirements separately.
- Keep external provider calls outside database transactions; retain recoverable pending/unknown states. Never use real orders, payments, SMS or customer data in tests.
- Prefer existing module boundaries and meaningful regression tests to gratuitous abstraction or directory changes.

## Verification

Follow the exact commands and supported dependency versions in CONTRIBUTING and [.github/workflows/ci.yml](.github/workflows/ci.yml). Choose relevant unit, integration and browser tests, then run the applicable full checks before release. Report skipped or unavailable checks explicitly.

- Java: `mvn -B -ntp test -f java-gateway/pom.xml`.
- Python: from `agent-service/`, install `requirements.txt` plus `requirements.lock.txt`, then run `python -m unittest discover -s tests -v`.
- Format/JavaScript: `python scripts/check-format.py`; `node scripts/check-static-js.mjs`.
- Compose: `python scripts/check-compose.py`; `python scripts/check-cloud-compose.py`.
- Use isolated Compose projects for database, recovery, browser and simulated-payment tests. Live model evaluation requires explicit permission and is separately reported; fixtures do not prove real-model quality.

## Delivery and privacy

Keep local configuration, credentials, runtime data, personal maintenance notes and temporary evidence out of Git, image contexts and release archives. Use synthetic fixtures and sanitized result summaries. Build and verify candidates by exact source revision, then follow the distribution guide for tagged releases, published image digests and anonymous pulls. Verify upgrades and recovery before removing temporary resources; leave existing user data and unrelated work untouched.
