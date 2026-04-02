# ☁️ CloudSentry — AWS Security Posture Management (CSPM)

> **AWS misconfiguration scanner mapping 25 security checks to CIS Benchmark v2.0 and NIST SP 800-53, with a Streamlit compliance dashboard and auto-generated Terraform remediation snippets.**

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?logo=streamlit)
![Boto3](https://img.shields.io/badge/AWS-Boto3-FF9900?logo=amazonaws)
![Docker](https://img.shields.io/badge/Container-Docker-2496ED?logo=docker)
![Tests](https://img.shields.io/badge/Tests-Pytest%20%2B%20Moto-green?logo=pytest)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## ✨ Features

- **25 security rules** across S3, IAM, EC2, RDS, and CloudTrail
- **CIS AWS Benchmark v2.0** control mapping with per-control pass/fail status
- **NIST SP 800-53 Rev 5** family-level compliance scoring
- **Auto-generated remediation** — every finding includes Terraform HCL + AWS CLI fix
- **AI Fix Advisor** — Claude explains findings in plain English (NFR-010 compliant)
- **PDF & CSV exports** — executive summary + full findings table
- **Demo Mode** — explore the full dashboard with zero AWS credentials
- **Scan History** — track posture score trends over time via SQLite (SE-054)
- **Concurrent scanning** — all 5 service scanners run in parallel (NFR-001)
- **Zero-loss refresh** — last scan automatically restores on browser refresh (NFR-021)
- **71% Test Coverage** — 68 tests across all core modules (NFR-033)

---

## 📋 All 25 Scan Rules

| Rule ID | Service | Check | Severity | CIS Ref |
|---------|---------|-------|----------|---------|
| SE-001 | S3 | Bucket grants public ACL (AllUsers / AuthenticatedUsers) | CRITICAL | 2.1.1 |
| SE-002 | S3 | Block Public Access not fully enabled | HIGH | 2.1.2 |
| SE-003 | S3 | Server-side encryption not configured | HIGH | 2.1.3 |
| SE-004 | S3 | Versioning disabled | MEDIUM | — |
| SE-005 | S3 | Access logging disabled | LOW | 2.1.5 |
| SE-010 | IAM | AdministratorAccess directly attached to user | CRITICAL | 1.16 |
| SE-011 | IAM | Access key older than 90 days | HIGH | 1.14 |
| SE-012 | IAM | Root account has active access keys | CRITICAL | 1.4 |
| SE-013 | IAM | IAM users with console access but no MFA | HIGH | 1.10 |
| SE-014 | IAM | Weak account password policy | MEDIUM | 1.8 |
| SE-015 | IAM | Wildcard Action:* in IAM role inline policy | HIGH | — |
| SE-016 | IAM | Unused credentials (90+ days inactive) | MEDIUM | 1.12 |
| SE-020 | EC2 | SSH (port 22) open to 0.0.0.0/0 | CRITICAL | 5.2 |
| SE-021 | EC2 | RDP (port 3389) open to 0.0.0.0/0 | CRITICAL | 5.3 |
| SE-022 | EC2 | EC2 instance without IAM instance profile | MEDIUM | — |
| SE-023 | EC2 | Unencrypted EBS volume | HIGH | 2.2.1 |
| SE-024 | EC2 | All ports/traffic open to 0.0.0.0/0 | CRITICAL | 5.4 |
| SE-030 | RDS | RDS instance publicly accessible | CRITICAL | 2.3.1 |
| SE-031 | RDS | RDS storage encryption disabled | HIGH | 2.3.2 |
| SE-032 | RDS | Automated backups disabled | MEDIUM | — |
| SE-033 | RDS | Deletion protection disabled | MEDIUM | — |
| SE-040 | CloudTrail | No multi-region trail actively logging | HIGH | 3.1 |
| SE-041 | CloudTrail | Log file validation disabled | HIGH | 3.2 |
| SE-042 | CloudTrail | CloudTrail S3 bucket is publicly accessible | CRITICAL | 3.3 |
| SE-043 | CloudTrail | No CloudWatch Metric Filter for root account usage | MEDIUM | 4.3 |
| SE-044 | CloudTrail | Management events not logged | MEDIUM | 3.4 |

---

## 🚀 Quick Start

### 1. Clone & install dependencies

```bash
git clone https://github.com/your-username/cloudsentry.git
cd cloudsentry
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env — add ANTHROPIC_API_KEY if you want AI explanations
```

### 3. Run the app

```bash
streamlit run app.py
```

Open [http://localhost:8501](http://localhost:8501) in your browser.

### 4. Try Demo Mode

No AWS credentials needed — click **🎮 Demo Mode** in the sidebar to explore the full dashboard with realistic sample data.

---

## 🐳 Docker (NFR-022)

The most robust way to run CloudSentry is via **Docker Compose**, which persists your scan history in a local volume.

```bash
# Start the app with a single command
docker compose up --build
```

- **Dashboard:** [http://localhost:8501](http://localhost:8501)
- **Persistence:** Scan history is saved in the `cloudsentry_data` volume.
- **Config:** Update `docker-compose.yml` to add your `ANTHROPIC_API_KEY`.

---

## ⚙️ Configuration

| Variable | Required | Description |
|----------|----------|-------------|
| `ANTHROPIC_API_KEY` | Optional | Enables AI Fix Advisor (Claude) |
| `AWS_DEFAULT_REGION` | Optional | Default region for scans (default: `us-east-1`) |

AWS credentials are entered directly in the Streamlit sidebar — never stored in environment files.

---

## 🎮 Demo Mode

Click **🎮 Demo Mode** in the sidebar. No credentials needed.

The demo presents a realistic insecure AWS account (`acme-production`) with:
- 5 CRITICAL findings (public S3 bucket, root access keys, open security groups, public RDS)
- 5 HIGH findings (stale access keys, CloudTrail gaps, EBS encryption, wildcard IAM policies)
- 4 MEDIUM findings (no MFA, weak password policy, missing backups, no instance profile)
- 1 LOW + 1 INFO

Posture Score: **51.2 / 100** — a realistic "before remediation" snapshot.

---

## 🧪 Running Tests

```bash
# Run all tests
pytest tests/ -v

# Run a specific scanner's tests
pytest tests/test_s3.py -v

# Run with coverage
pytest tests/ --cov=scanner --cov-report=term-missing
```

Tests use [moto](https://github.com/getmoto/moto) to mock all AWS API calls — **no real AWS account needed**.

---

## 📊 Compliance Frameworks

### CIS AWS Foundations Benchmark v2.0
Maps 20 CIS controls across IAM, Storage, Compute, RDS, Logging, and Networking sections. Each finding links to the specific CIS control it violates. Compliance score = passing controls / total controls × 100.

### NIST SP 800-53 Rev 5
Maps 11 controls across 5 control families:
- **AC** — Access Control (Account Management, Enforcement, Least Privilege)
- **AU** — Audit and Accountability (Event Logging, Audit Protection)
- **CP** — Contingency Planning (System Backup, Recovery)
- **IA** — Identification and Authentication (MFA, Authenticator Management)
- **SC** — System and Communications Protection (Boundary Protection, Encryption at Rest)

A family FAILS if any of its controls appear in an open finding.

---

## 🗂️ Repository Structure

```
cloudsentry/
├── app.py                    # Streamlit UI (NFR-010/011/021/053)
├── database.py               # SQLite Scan persistence (SE-054)
├── openapi.yaml              # Module API Documentation (NFR-032)
├── docker-compose.yml        # Orchestration (NFR-022)
├── Dockerfile
├── requirements.txt
├── .github/workflows/test.yml
├── scanner/
│   ├── engine.py             # Orchestrator (Parallel Execution - NFR-001)
│   ├── utils.py              # AWS Throttle Backoff (SE-052) + Log Scrubbing (NFR-010)
│   ├── s3.py                 # SE-001 to SE-005
│   ├── iam.py                # SE-010 to SE-016
│   ├── ec2.py                # SE-020 to SE-024
│   ├── rds.py                # SE-030 to SE-033
│   └── cloudtrail.py         # SE-040 to SE-044
├── compliance/
│   ├── engine.py             # CIS + NIST scoring (NFR-031 compliant)
│   ├── cis_mapping.json      # 20 CIS AWS v2.0 controls
│   └── nist_mapping.json     # 11 NIST 800-53 Rev5 controls
├── reports/
│   ├── pdf_report.py         # ReportLab PDF (NFR-003 compliant)
│   └── csv_report.py         # CSV export
├── ai/
│   └── fix_advisor.py        # Anthropic AI Integration
├── data/
│   └── demo_findings.json    # 16 synthetic findings
└── tests/
    ├── test_s3.py ... test_cloudtrail.py
    ├── test_utils.py         # Input validation & backoff tests
    ├── test_compliance.py    # Framework mapping tests
    └── test_database.py      # SQLite storage tests
```

---

## 🎯 Target Roles

This project is designed to demonstrate skills relevant to:

| Role | Relevant Skills Demonstrated |
|------|------------------------------|
| **Cloud Security Engineer** | AWS API scanning, boto3, security misconfiguration detection, threat modeling |
| **GRC Analyst** | CIS Benchmark mapping, NIST 800-53 control families, compliance scoring, executive reporting |
| **DevSecOps Engineer** | Python tooling, Docker containerization, GitHub Actions CI/CD, pytest + moto testing |

---

## 📄 License

MIT — free to use for academic, portfolio, and commercial purposes.
