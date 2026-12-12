# 🛡️ Self-Healing Cloud Infrastructure (AWS + Terraform)

[![Terraform](https://img.shields.io/badge/Terraform-1.5%2B-7B42BC?style=flat&logo=terraform&logoColor=white)](https://www.terraform.io/)
[![AWS](https://img.shields.io/badge/AWS-eu--north--1-FF9900?style=flat&logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Phase%201-Completed-10B981?style=flat)](#)

> **Automated, event-driven cloud security remediation lab.**
>
> Provision hardened baseline infrastructure with Terraform, monitor control-plane API calls in real time via CloudTrail & EventBridge, and automatically revert unauthorized security misconfigurations using Python & AWS Lambda.

---

## 🎯 Why This Project?

In modern cloud environments, human errors and compromised credentials often lead to critical misconfigurations—such as exposing SSH (`0.0.0.0/0`) or making private S3 buckets public. Relying solely on manual alert triage introduces dangerous detection-to-remediation delays.

This project demonstrates a **Zero-Trust, Event-Driven Remediation** architecture built 100% as Infrastructure as Code (IaC) within the AWS Free Tier.

---

## 🏗️ System Architecture

```mermaid
flowchart LR
    subgraph IaC ["1. Infrastructure as Code"]
        TF["Terraform (HCL)"]
    end

    subgraph Target ["2. Protected Environment (eu-north-1)"]
        VPC["Isolated VPC & Security Group<br/>(Default Deny Ingress)"]
        S3["Target S3 Bucket<br/>(4-Layer Public Access Block)"]
    end

    subgraph Detection ["3. Audit & Detection"]
        CT["AWS CloudTrail<br/>(API Audit & SHA-256 Validation)"]
        EB["Amazon EventBridge<br/>(Planned - Phase 2)"]
    end

    subgraph Response ["4. Automated Remediation"]
        L["AWS Lambda (Python / boto3)<br/>(Planned - Phase 2)"]
    end

    TF -->|Provisions| Target
    TF -->|Configures| CT
    Target -.->|Logs API Calls| CT
    CT -.->|Streams Events| EB
    EB ==>|Triggers < 3s| L
    L ==>|Auto-Reverts Misconfiguration| Target

    style IaC fill:#1e293b,stroke:#64748b,color:#fff
    style Target fill:#0f172a,stroke:#3b82f6,color:#fff
    style Detection fill:#1e1b4b,stroke:#8b5cf6,color:#fff
    style Response fill:#064e3b,stroke:#10b981,color:#fff
```

---

## 🚀 Project Roadmap & Status

### ✅ Phase 1: Hardened Baseline & API Audit Layer *(Completed)*

All foundational resources are defined declaratively in Terraform and deployed to **`eu-north-1` (Stockholm)**:

| Component | File | Security & Architectural Purpose |
| :--- | :--- | :--- |
| **Provider & Governance** | `provider.tf` | Pinned provider versions (`~> 5.0`), enforced `default_tags` (`Project`, `ManagedBy`, `Environment`) for asset attribution, and scoped region to comply with SCP guardrails. |
| **Network & Firewall** | `target_infra.tf` | Custom VPC (`10.0.0.0/16`) paired with a stateful Security Group enforcing an implicit **Default Deny** on all inbound traffic. |
| **Data Protection** | `target_infra.tf` | Idempotently named S3 bucket (`random_id`) locked down with all 4 **Public Access Block** layers against ACL and bucket policy leaks. |
| **Control-Plane Audit** | `cloudtrail.tf` | Dedicated CloudTrail logging management events + global IAM/STS activity, backed by a least-privilege S3 bucket policy and cryptographic **SHA-256 log validation**. |

### ⏳ Phase 2: Event-Driven Detection & Auto-Remediation *(Up Next)*

* **Real-Time Event Routing:** Configure Amazon EventBridge rules to intercept `AuthorizeSecurityGroupIngress` and `Put/DeleteBucketPublicAccessBlock` API calls.
* **Serverless Remediation Engine:** Deploy a Python (`boto3`) AWS Lambda function with built-in **anti-loop protection** (`userIdentity` filtering) to immediately roll back unauthorized changes.
* **Least-Privilege IAM:** Restrict Lambda execution permissions strictly to the target Security Group and S3 Bucket ARNs.
* **Live Attack Simulation:** Trigger intentional misconfigurations via AWS CLI and verify sub-10-second automated recovery in CloudWatch Logs.

---

## 📂 Repository Structure

```text
aws-self-healing-cloud/
├── .gitignore          # Protects state files (*.tfstate), local plugins, and build artifacts
├── provider.tf         # Terraform & AWS provider constraints, region, and resource tagging
├── target_infra.tf     # Target VPC, Default-Deny Security Group, and hardened S3 bucket
├── cloudtrail.tf       # CloudTrail audit trail, dedicated log storage, and bucket policy
├── outputs.tf          # Dynamic resource identifiers exported post-deployment
└── README.md           # Project architecture and deployment documentation
```

---

## 🛠️ Quick Start (Reproducing Phase 1)

1. **Authenticate via AWS CLI**:
   ```powershell
   aws configure
   # Set Default region name: eu-north-1
   ```
2. **Initialize & preview the execution plan:**
   ```powershell
   terraform init
   terraform plan
   ```
3. **Deploy the baseline infrastructure:**
   ```powershell
   terraform apply
   ```
4. **Inspect provisioned resource IDs:**
   ```powershell
   terraform output
   ```

---

## 🔒 Security Best Practices Applied

* **Zero Root Usage:** All IaC deployments run through a dedicated `terraform-admin` IAM identity.
* **State File Hygiene:** `.tfstate` files are strictly excluded from version control via `.gitignore` to prevent infrastructure metadata leakage.
* **Forensic Log Integrity:** CloudTrail log file validation generates signed SHA-256 digest files to detect any tampering with audit logs.