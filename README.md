<p align="center">
  <img src="./themis_logo.png" alt="Themis Agent — Justice. Law. Innovation." width="420"/>
</p>

<h1 align="center">Themis Enterprise</h1>
<p align="center"><em>The AI agent that regulated industries can actually trust.</em></p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue.svg" alt="Python 3.11+"/>
  <img src="https://img.shields.io/badge/postgres-15+-blue.svg" alt="PostgreSQL 15+"/>
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT License"/>
  <img src="https://img.shields.io/badge/Status-Alpha-orange.svg" alt="Alpha"/>
  <img src="https://img.shields.io/badge/Compliance-SOC2%20%7C%20HIPAA%20%7C%20GDPR--Ready-success.svg" alt="Compliance"/>
</p>

---

## The Problem We're Solving

AI agents are getting powerful fast. They can write code, call APIs, move data, approve workflows, and make decisions — all without a human in the loop.

That's incredible. It's also terrifying if you work in healthcare, finance, law, or any other regulated industry.

Here's what keeps compliance officers up at night:

**"Who told the AI to do that?"**
When an AI agent takes an action — say, it approves a transaction, modifies a patient record, or deploys a configuration change — *can you prove exactly what it did, when, why, and under whose authority?* In most AI frameworks today, the honest answer is: **no**.

**"How do I know the agent wasn't tampered with?"**
What if someone quietly changed the instructions the AI was following? What if a "skill" (a set of AI instructions) was modified after it was approved? In a regulated environment, you need to cryptographically prove that the AI acted on exactly what was reviewed and signed off.

**"Who is allowed to do what?"**
AI agents don't inherently understand organizational hierarchies. A junior developer shouldn't be able to push a new AI capability to production without a reviewer signing off. An external auditor should be able to read logs but never modify them. Most agent frameworks treat permissions as an afterthought.

**"How do I hand this to an auditor?"**
SOC 2 Type II, HIPAA, GDPR — these aren't just acronyms. They are legal requirements with specific technical controls that must be demonstrated with evidence. "Trust me, the AI did the right thing" is not evidence.

---

## Why This Matters Right Now

Enterprises are deploying AI agents into production systems faster than the governance frameworks can keep up. The gap between "the AI can do this" and "we can prove the AI did this correctly and safely" is where regulatory risk lives.

A hospital using an AI agent to triage patient data could face HIPAA violations if it can't produce an audit trail. A fintech company using agents to flag transactions could fail a SOC 2 audit with no immutable log. A law firm using AI to draft documents could face liability if there's no record of who approved the AI's instructions.

**The industry has been solving the "can the AI do it" problem. Nobody has properly solved the "can we prove the AI did it right" problem. That's exactly what Themis Enterprise solves.**

---

## How We Solve It

Themis Enterprise is built on one core philosophy: **every action an AI agent takes must be attributable, verifiable, and auditable — forever.**

Here's how that philosophy translates into engineering:

### 1. Cryptographically Immutable Audit Log

Every single action — a skill being created, submitted, approved, executed, or rejected — is written to an append-only log. Each entry is chained to the previous one using SHA-256 hashes and signed with Ed25519 keys stored in HashiCorp Vault.

This means if *anyone* — an insider, a bug, or an attacker — tampers with a single log entry, the entire chain breaks. You can run a verification endpoint at any time and get a mathematically provable answer: *"This log is intact"* or *"Something changed at entry #4,721."*

You're not trusting a database flag that says "immutable." You're trusting math.

### 2. Governed Skill Approval Workflow

In Themis Enterprise, AI "skills" are the instructions and workflows that the agent follows. No skill can be used in production without going through a formal approval process:

```
DRAFT → PENDING_REVIEW → APPROVED
```

A developer writes a skill. A reviewer (a different person — enforced by the system) must approve it. Once approved, the skill is digitally signed. When the agent loads the skill to execute it, the signature is verified. If it doesn't match, the skill is rejected. The system enforces **segregation of duties** — the same person cannot write and approve their own AI instructions.

This is the same governance model used for code deployment in secure software teams, now applied to AI agent behavior.

### 3. Role-Based Access Control (RBAC)

Not everyone should be able to do everything. Themis Enterprise has a fine-grained permission system built in from day one:

| Who | What they can do |
|-----|-----------------|
| **Developer** | Create and submit skills for review |
| **Reviewer** | Approve or reject submitted skills |
| **Compliance Officer** | Read audit logs, generate compliance reports |
| **Auditor** | Read-only access to audit evidence |
| **Admin** | Full system access |

These aren't labels — they're enforced at the API level with JWT authentication. A developer literally cannot call the approve endpoint. An auditor literally cannot modify anything.

### 4. One-Click Compliance Reports

When your SOC 2 auditor asks for evidence of access controls and audit trails, you don't scramble through logs. You call one endpoint and get a structured JSON report mapped to specific SOC 2 Trust Service Criteria (CC6.1, CC7.2, SI1.1, IR1) or HIPAA Technical Safeguard requirements (45 CFR §164.312).

The reports are generated from the immutable audit log, so they're not something someone typed up — they're derived from cryptographically verified evidence.

---

## Who This Is For

- **Compliance Engineers** who need to prove AI systems meet SOC 2, HIPAA, or GDPR requirements
- **Enterprise AI Teams** deploying agents into regulated workflows who need governance built in, not bolted on
- **Security Architects** who need to answer "what did the AI do and can we prove it?" with confidence
- **CISOs and CTOs** in healthcare, finance, or legal who want to greenlight AI initiatives without betting the company on trust alone

---

## What Makes This Different From Other AI Frameworks

| Feature | Typical AI Framework | Themis Enterprise |
|---------|---------------------|-------------------|
| Audit logging | Optional, basic logging | Cryptographic hash-chained, tamper-evident |
| Skill/prompt governance | None | Full approval workflow with segregation of duties |
| Access control | None or API keys | JWT + RBAC with fine-grained permissions |
| Compliance reports | Manual, ad hoc | Automated SOC2 / HIPAA exports |
| Key management | Env variables | HashiCorp Vault integration |
| Proof of integrity | "Check the DB" | Mathematically verifiable chain |

---

## Quick Start

### Run Locally (2 minutes)

```bash
# Clone the repo
git clone https://github.com/themis-enterprise-org/themis-enterprise.git
cd themis-enterprise

# Start everything (API + PostgreSQL + Vault)
docker-compose up -d

# Verify it's running
curl http://localhost:8000/health
# → {"status": "healthy"}
```

Swagger docs are available at **http://localhost:8000/docs**.

### The Core Workflow in 5 API Calls

**Step 1 — Get an auth token**
```bash
curl -X POST "http://localhost:8000/auth/token?user_id=alice&email=alice@acme.com&roles=developer" \
  -H "Content-Type: application/json" > token.json

TOKEN=$(jq -r .access_token token.json)
```

**Step 2 — Create a skill (as a Developer)**
```bash
curl -X POST http://localhost:8000/api/v1/skills \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "skill_id": "triage-patient-data",
    "content": "# Patient Data Triage\n\nSteps:\n1. Read incoming record\n2. Apply risk scoring\n3. Flag for human review if score > 0.8",
    "auto_submit": true
  }'
```

**Step 3 — Approve the skill (as a Reviewer — a different person)**
```bash
curl -X POST http://localhost:8000/api/v1/skills/triage-patient-data/1/approve \
  -H "Authorization: Bearer $REVIEWER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"approval_note": "Reviewed logic, tested on synthetic data. Approved."}'
```

**Step 4 — Query the audit trail**
```bash
curl "http://localhost:8000/api/v1/audit/events?actor=alice&limit=10" \
  -H "Authorization: Bearer $TOKEN"
```

**Step 5 — Generate a compliance report for your auditor**
```bash
curl -X POST "http://localhost:8000/api/v1/audit/export/soc2?period_start=2026-01-01&period_end=2026-06-01" \
  -H "Authorization: Bearer $COMPLIANCE_TOKEN" > soc2_report.json
```

---

## Architecture at a Glance

```
┌─────────────────────────────────────────────────┐
│              FastAPI REST Layer                  │
│       JWT Auth  ·  RBAC Enforcement             │
└───────────────────────┬─────────────────────────┘
                        │
              ┌─────────▼──────────┐
              │   Business Logic   │
              │  SkillManager      │
              │  AuditStore        │
              └─────────┬──────────┘
                        │
         ┌──────────────▼───────────────┐
         │         Storage Layer        │
         │  ┌───────────────────────┐   │
         │  │  audit_log            │   │  ← SHA-256 hash chain
         │  │  (append-only)        │   │    Ed25519 signatures via Vault
         │  ├───────────────────────┤   │
         │  │  skill_versions       │   │  ← DRAFT / PENDING / APPROVED
         │  ├───────────────────────┤   │
         │  │  user_roles           │   │  ← RBAC enforcement
         │  └───────────────────────┘   │
         │         PostgreSQL 15+       │
         └──────────────────────────────┘
                        │
              ┌─────────▼──────────┐
              │  HashiCorp Vault   │
              │  (Key Management)  │
              └────────────────────┘
```

---

## Installation Options

### Docker Compose (Recommended for development)
```bash
docker-compose up -d
```

### From Source
```bash
pip install -r requirements.txt
pip install -e .[postgres,dev]
uvicorn themis_enterprise.api.main:app --reload
```

### Kubernetes (Production)
```bash
kubectl create namespace themis-enterprise

kubectl create secret generic themis-db-secret \
  --from-literal=database-url=postgresql://themis:password@postgres:5432/themis_audit \
  -n themis-enterprise

kubectl create secret generic vault-token-secret \
  --from-literal=token=your-vault-token \
  -n themis-enterprise

kubectl apply -f kubernetes/ -n themis-enterprise

kubectl wait --for=condition=ready pod \
  -l app=themis-enterprise \
  -n themis-enterprise --timeout=300s
```

---

## Compliance Coverage

### SOC 2 Type II
Covers Trust Service Criteria: **CC6.1** (Logical access), **CC7.2** (System monitoring), **SI1.1** (System inputs), **IR1** (Incident response).

### HIPAA
Covers **45 CFR §164.312**: Audit controls, Access controls, Encryption, and Integrity safeguards.

### GDPR
Log structure supports data subject access requests and demonstrates lawful processing accountability.

---

## Running Tests
```bash
pip install pytest pytest-asyncio testcontainers[postgres]
pytest tests/unit/ -v
```

---

## Contributing

1. Fork the repo and create a feature branch: `git checkout -b feature/my-feature`
2. Write tests — all PRs require test coverage
3. Ensure `pytest` and `black` pass
4. Submit a Pull Request with a clear description of what you changed and why

---

## License

MIT License — see [LICENSE](LICENSE) for details.

Copyright © 2026 Themis Enterprise Team

---

## Acknowledgments

Built on [Themis Agent](https://github.com/NousResearch/themis-agent) by Nous Research.
Compliance frameworks: SOC 2 Trust Services Criteria, HIPAA Security Rule, GDPR Articles 5 & 25.

---

<p align="center">
  <em>Named after Themis — the Greek goddess of justice, law, and order.<br/>
  Because AI should be accountable to the same.</em>
</p>
