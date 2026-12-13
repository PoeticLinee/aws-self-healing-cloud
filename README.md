# 🛡️ Self-Healing Cloud Infrastructure (AWS + Terraform)

[![Terraform](https://img.shields.io/badge/Terraform-1.5%2B-7B42BC?style=for-the-badge&logo=terraform&logoColor=white)](https://www.terraform.io/)
[![AWS](https://img.shields.io/badge/AWS-eu--north--1-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Lambda](https://img.shields.io/badge/AWS_Lambda-boto3-FF9900?style=for-the-badge&logo=awslambda&logoColor=white)](https://aws.amazon.com/lambda/)

![Phase 1](https://img.shields.io/badge/Phase_1-Completed_✅-10B981?style=flat-square)
![Phase 2](https://img.shields.io/badge/Phase_2-In_Progress_🚧-F59E0B?style=flat-square)
![Free Tier](https://img.shields.io/badge/AWS-Free_Tier-3B82F6?style=flat-square)
![IaC](https://img.shields.io/badge/100%25-Infrastructure_as_Code-7B42BC?style=flat-square)

> ⚡ **Event-driven cloud security remediation lab.**
> Someone opens SSH to the world or turns off S3 protection? The infrastructure **fixes itself** — in seconds.

---

## 🎯 Why This Project?

| 😱 Problem | 💡 Solution |
| :--- | :--- |
| Human errors & stolen credentials create misconfigurations (`0.0.0.0/0`, public S3) | 🔍 Watch every control-plane API call in real time |
| Manual alert triage = dangerous delay | 🤖 Auto-rollback with serverless Python |
| Hard-to-audit "click-ops" | 📜 Everything defined as Terraform code |

---

## 🏗️ Architecture

![AWS Self-Healing Cloud Architecture](docs/architecture.png)

**Flow in 6 steps:**

`⚠️ Misconfiguration` ➜ `📡 CloudTrail` ➜ `🔀 EventBridge` ➜ `⚡ Lambda` ➜ `🔧 Auto-fix` ➜ `📝 CloudWatch Logs`

---

## 🚀 Roadmap

### ✅ Phase 1 — Hardened Baseline & Audit Layer

| | Component | File | Purpose |
| :-: | :--- | :--- | :--- |
| 🌍 | **Provider & Governance** | `provider.tf` | Pinned versions, `default_tags`, scoped region |
| 🔥 | **Network & Firewall** | `target_infra.tf` | VPC `10.0.0.0/16` + Security Group with **Default Deny** |
| 🪣 | **Data Protection** | `target_infra.tf` | S3 bucket with all **4 Public Access Block** layers |
| 🕵️ | **Control-Plane Audit** | `cloudtrail.tf` | CloudTrail + least-privilege log bucket + **SHA-256 validation** |

### 🚧 Phase 2 — Detection & Auto-Remediation

- [x] 🐍 **Lambda remediation engine** (`remediation.py`) — *done*
- [ ] 🔀 EventBridge rules → Lambda trigger (Terraform)
- [ ] 🔐 Least-privilege IAM role scoped to target SG & bucket ARNs
- [ ] 💥 Live attack simulation + recovery timing in CloudWatch

---

## 🤖 Remediation Engine (`remediation.py`)

Python 3.12 + `boto3`. Receives CloudTrail events from EventBridge and rolls back unauthorized changes.

### 🎬 What it reacts to

| 🚨 Event | 🎯 Target | 🛠️ Automatic Action |
| :--- | :--- | :--- |
| `AuthorizeSecurityGroupIngress` | 🔥 Security Group | Revokes **all** inbound rules → back to **Default Deny** |
| `PutBucketPublicAccessBlock` | 🪣 S3 Bucket | Restores all 4 protections to `True` |
| `DeleteBucketPublicAccessBlock` | 🪣 S3 Bucket | Restores all 4 protections to `True` |

### 🧠 Smart by design

- ♻️ **Anti-loop protection** — ignores events caused by its own IAM role, so the Lambda never triggers itself
- 🎯 **Scoped to targets only** — acts exclusively on the configured Security Group and bucket
- 🔁 **Idempotent** — if the resource is already compliant, it does nothing
- 📝 **Structured JSON logs** — who, from where, when, and what was fixed

### ⚙️ Configuration

| Variable | Description |
| :--- | :--- |
| `TARGET_SG_ID` | 🔥 Security Group to protect |
| `TARGET_BUCKET_NAME` | 🪣 S3 bucket to protect |

### 🧾 Example incident log

```json
{
  "alert": "SECURITY_INCIDENT_REMEDIATED",
  "resource_type": "EC2_SECURITY_GROUP",
  "resource_id": "sg-0abc123...",
  "trigger_event": "AuthorizeSecurityGroupIngress",
  "actor_arn": "arn:aws:iam::123456789012:user/someone",
  "source_ip": "203.0.113.10",
  "action_taken": "Revoked unauthorized inbound rules to restore Default Deny"
}
```

<details>
<summary><b>👨‍💻 Show full source code (<code>remediation.py</code>)</b></summary>

```python
import json
import os
import boto3

ec2_client=boto3.client("ec2")
s3_client=boto3.client("s3")

TARGET_SG_ID=os.environ["TARGET_SG_ID"]
TARGET_BUCKET_NAME=os.environ["TARGET_BUCKET_NAME"]
LAMBDA_ROLE_NAME="self-healing-lambda-role"

def lambda_handler(event, context):
    detail = event.get("detail") or {}
    event_name = detail.get("eventName", "UnknownEvent")
    actor_arn = (detail.get("userIdentity") or {}).get("arn", "UnknownActor")
    source_ip = detail.get("sourceIPAddress", "UnknownIP")
    event_time = detail.get("eventTime", "UnknownTime")

    if LAMBDA_ROLE_NAME in actor_arn:
        print(f"Skipping self-action for event '{event_name}' triggered by '{actor_arn}'")
        return {"statusCode": 200, "body": "Ignored self-triggered event"}

    if event_name == "AuthorizeSecurityGroupIngress":
        remediate_security_group(detail, actor_arn, source_ip, event_time)
    elif event_name in ("PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"):
        remediate_s3_public_access(detail, event_name, actor_arn, source_ip, event_time)
    else:
        print(f"Unhandled event received: {event_name}")

    return {"statusCode": 200, "body": f"Processed {event_name}"}

def remediate_security_group(detail, actor_arn, source_ip, event_time):
    group_id = (detail.get("requestParameters") or {}).get("groupId")
    if group_id != TARGET_SG_ID:
        return

    response = ec2_client.describe_security_groups(GroupIds=[group_id])
    current_permissions = response["SecurityGroups"][0].get("IpPermissions", [])

    if not current_permissions:
        print(f"No inbound rules found on {group_id}; already compliant.")
        return

    ec2_client.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=current_permissions
    )

    print(json.dumps({
        "alert": "SECURITY_INCIDENT_REMEDIATED",
        "resource_type": "EC2_SECURITY_GROUP",
        "resource_id": group_id,
        "trigger_event": "AuthorizeSecurityGroupIngress",
        "actor_arn": actor_arn,
        "source_ip": source_ip,
        "event_time": event_time,
        "revoked_rules": current_permissions,
        "action_taken": "Revoked unauthorized inbound rules to restore Default Deny"
    }, default=str))

def remediate_s3_public_access(detail, event_name, actor_arn, source_ip, event_time):
    bucket_name = (detail.get("requestParameters") or {}).get("bucketName")

    if bucket_name != TARGET_BUCKET_NAME:
        return

    s3_client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    print(json.dumps({
        "alert": "SECURITY_INCIDENT_REMEDIATED",
        "resource_type": "S3_BUCKET",
        "resource_id": bucket_name,
        "trigger_event": event_name,
        "actor_arn": actor_arn,
        "source_ip": source_ip,
        "event_time": event_time,
        "action_taken": "Restored all 4 S3 Public Access Block protections to True"
    }))
```

</details>

---

## 📂 Repository Structure

```text
aws-self-healing-cloud/
├── 📄 provider.tf         # Provider constraints, region, tagging
├── 🌐 target_infra.tf     # VPC, Default-Deny SG, hardened S3 bucket
├── 🕵️ cloudtrail.tf       # Audit trail + log storage + bucket policy
├── 🐍 remediation.py      # Lambda auto-remediation engine
├── 📤 outputs.tf          # Exported resource identifiers
├── 🖼️ docs/               # Architecture diagram
├── 🚫 .gitignore          # Keeps state files out of Git
└── 📘 README.md
```

---

## 🛠️ Quick Start

```powershell
aws configure                # region: eu-north-1
terraform init
terraform plan
terraform apply
terraform output
```

---

## 🔒 Security Practices

| | Practice | Why |
| :-: | :--- | :--- |
| 👤 | **No root usage** | Deployments via dedicated `terraform-admin` IAM identity |
| 🗄️ | **State file hygiene** | `*.tfstate` excluded from Git |
| 🔏 | **Log integrity** | CloudTrail SHA-256 digests detect tampering |
| 🔑 | **Least privilege** | Lambda role limited to target resources only |

---

## 🧰 Tech Stack

`Terraform` · `AWS CloudTrail` · `Amazon EventBridge` · `AWS Lambda` · `Python 3.12` · `boto3` · `CloudWatch Logs` · `IAM` · `S3` · `VPC`

---

<div align="center">

⭐ *If you find this project useful, drop a star!* ⭐

</div>