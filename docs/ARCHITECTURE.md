# Themis Enterprise Architecture

Themis Enterprise is a production-grade agent framework designed for regulated environments such as Healthcare, Finance, Legal, and Aerospace. It is built around four core principles:

1. **Immutability First**: All operations are recorded into a cryptographic append-only log.
2. **Auditability by Default**: Every agent interaction, tool call, and skill load is logged.
3. **Compliance as Code**: Pre-execution gates enforce policies (like HIPAA encryption or SOC2 segregation of duties).
4. **Transparency Over Secrecy**: Full execution traceability with Ed25519 digital signatures.

## Components

### Core (`themis_enterprise/core`)
The `ThemisEnterpriseAgent` acts as the execution wrapper. It is responsible for triggering pre-execution and post-execution hooks into the audit log. The `EventDispatcher` runs an async pub/sub queue to pass events.

### Storage (`themis_enterprise/storage`)
- **ImmutableAuditLog**: A SQLite WAL-mode or Postgres backend enforcing append-only rules.
- Cryptographic hash chains link events (similar to a Merkle tree sequence).

### Skills (`themis_enterprise/skills`)
Agents do not run arbitrary code. They run *Skills* that have been reviewed through a strict PR-like workflow (`approval_workflow.py`). A developer submits a skill, and an authorized reviewer must approve it. The approved skill is then signed with an Ed25519 key.

### Compliance (`themis_enterprise/compliance`)
- **RBAC**: Controls permissions for creating, approving, and loading skills.
- **Constraints**: Blocks agent execution if it violates YAML-defined constraints (e.g. `finance.yaml`).

### API Layer
A FastAPI REST API exposes the framework to standard infrastructure, alongside OpenTelemetry tracing for monitoring.
