# 🛡️ Self-Healing Cloud Infrastructure (AWS + Terraform)

[![Terraform](https://img.shields.io/badge/Terraform-1.5%2B-7B42BC?style=for-the-badge&logo=terraform&logoColor=white)]([https://www.terraform.io/](https://www.terraform.io/))
[![AWS](https://img.shields.io/badge/AWS-eu--north--1-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)](https://aws.amazon.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Lambda](https://img.shields.io/badge/AWS_Lambda-boto3-FF9900?style=for-the-badge&logo=awslambda&logoColor=white)](https://aws.amazon.com/lambda/)

![Phase 1](https://img.shields.io/badge/Phase_1-Completed_✅-10B981?style=flat-square)
![Phase 2](https://img.shields.io/badge/Phase_2-Completed_✅-10B981?style=flat-square)
![Phase 3](https://img.shields.io/badge/Phase_3-In_Progress_🚧-F59E0B?style=flat-square)
![Free Tier](https://img.shields.io/badge/AWS-Free_Tier-3B82F6?style=flat-square)
![IaC](https://img.shields.io/badge/100%25-Infrastructure_as_Code-7B42BC?style=flat-square)

> ⚡ **Event-driven cloud security remediation lab.**
> Someone opens SSH to the world, modifies an existing firewall rule, turns off S3 protection, or stops CloudTrail logging? The infrastructure **fixes itself** — in seconds — and **emails you** the forensic report.

---

## 🎯 Why This Project?

| 😱 Problem | 💡 Solution |
| :--- | :--- |
| Human errors & stolen credentials create misconfigurations (`0.0.0.0/0`, rule edits, public S3) | 🔍 Watch every control-plane API call in real time |
| Attackers blind logging before moving laterally (**MITRE ATT&CK `T1562.008`**) | 🛡️ Dual-layer CloudTrail defense: event-driven recovery + `rate(5m)` watchdog |
| Manual alert triage = dangerous delay | 🤖 Auto-rollback with serverless Python + instant SNS email alert |
| Silent automation failures drop events | 📬 SQS Dead-Letter Queue (14-day retention) + CloudWatch error alarm |
| Hard-to-audit "click-ops" | 📜 Everything defined as Terraform code |

---

## 🏗️ Architecture

![AWS Self-Healing Cloud Architecture](docs/architecture.png)

**Happy path (event-driven):**

`⚠️ Misconfiguration / Tampering` ➜ `📡 CloudTrail` ➜ `🔀 EventBridge` ➜ `⚡ Lambda` ➜ `🔧 Auto-fix` ➜ `📝 CloudWatch Logs` + `📧 SNS Email Alert`

**Defense-in-Depth watchdog (CloudTrail `T1562.008`):**

`⏱️ EventBridge Schedule (rate 5m)` ➜ `⚡ Lambda` ➜ `🔎 GetTrailStatus` ➜ *(if stopped)* `▶️ StartLogging` + `📧 CRITICAL SNS Alert`

**Failure path:**

`❌ Lambda error` ➜ `📬 SQS DLQ (14d)` + `🚨 CloudWatch Alarm` ➜ `📧 SNS Email Alert`

---

## 📂 Repository Structure

```text
aws-self-healing-cloud/
├── 📄 provider.tf         # Providers (aws, random, archive), region, tagging
├── ⚙️ variables.tf        # Sensitive alert_email input variable (local terraform.tfvars is gitignored)
├── 🌐 target_infra.tf     # VPC, Default-Deny SG, hardened S3 bucket
├── 🕵️ cloudtrail.tf       # Audit trail + log storage + bucket policy
├── 🚨 alerting.tf         # SNS topic & email subscription, SQS DLQ, CloudWatch error alarm
├── 🔐 iam.tf              # Lambda execution role + least-privilege policy + log group
├── ⚡ lambda.tf           # Lambda packaging, DLQ config, env vars & deployment (256 MB)
├── 🔀 eventbridge.tf      # 4 event rules + 1 scheduled watchdog, targets & invoke permissions
├── 🐍 remediation.py      # Lambda auto-remediation, CloudTrail defense & SNS alerting engine
├── 📤 outputs.tf          # Exported resource identifiers
├── 🖼️ docs/               # Architecture diagram + demo & alert screenshots
├── 🚫 .gitignore          # Keeps state files, build artifacts (*.zip), and *.tfvars out of Git
└── 📘 README.md
```

---

## 🧱 Protected Resources & Audit (`target_infra.tf`, `cloudtrail.tf`)

The baseline defines what is protected and records control-plane API calls.

| | Component | File | Purpose |
| :-: | :--- | :--- | :--- |
| 🌍 | **Provider & Governance** | `provider.tf` | Pinned versions, `default_tags`, scoped region |
| 🔥 | **Network & Firewall** | `target_infra.tf` | VPC `10.0.0.0/16` + Security Group with **Default Deny** |
| 🪣 | **Data Protection** | `target_infra.tf` | S3 bucket with all **4 Public Access Block** layers |
| 🕵️ | **Control-Plane Audit** | `cloudtrail.tf` | CloudTrail + least-privilege log bucket (`aws:SourceArn`) + **SHA-256 validation** |

<details>
<summary><b>👨‍💻 Show full source code (<code>target_infra.tf</code>)</b></summary>

```hcl
resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_vpc" "lab_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "self-healing-vpc"
  }
}

resource "aws_security_group" "target_sg" {
  name        = "self-healing-target-sg"
  description = "Protected security group monitored by EventBridge and Lambda"
  vpc_id      = aws_vpc.lab_vpc.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "self-healing-target-sg"
  }
}

resource "aws_s3_bucket" "target_bucket" {
  bucket        = "self-healing-target-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "target_bucket_pab" {
  bucket = aws_s3_bucket.target_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

</details>

<details>
<summary><b>👨‍💻 Show full source code (<code>cloudtrail.tf</code>)</b></summary>

```hcl
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  trail_name = "self-healing-audit-trail"
  trail_arn  = "arn:aws:cloudtrail:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"
}

resource "aws_s3_bucket" "trail_bucket" {
  bucket        = "self-healing-cloudtrail-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail_bucket_pab" {
  bucket = aws_s3_bucket.trail_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "trail_bucket_policy" {
  bucket = aws_s3_bucket.trail_bucket.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.trail_bucket.arn
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.trail_bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "main_trail" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail_bucket.id
  include_global_service_events = true
  is_multi_region_trail         = false
  enable_log_file_validation    = true

  depends_on = [aws_s3_bucket_policy.trail_bucket_policy]
}
```

</details>

---

## 🔀 Event Detection (`eventbridge.tf`)

EventBridge connects the audit layer to the remediation engine with **5 rules**: 4 real-time CloudTrail API rules plus 1 scheduled watchdog checking trail health independently.

| | Rule | Source | Events / Schedule | Filter |
| :-: | :--- | :--- | :--- | :--- |
| 🔥 | `detect-sg-ingress-change` | `aws.ec2` | `AuthorizeSecurityGroupIngress` | Flat `groupId` (target SG only) |
| ✏️ | `detect-sg-rules-modify` | `aws.ec2` | `ModifySecurityGroupRules` | Nested `ModifySecurityGroupRulesRequest.GroupId` (target SG only) |
| 🪣 | `detect-s3-public-access-change` | `aws.s3` | `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` | Target bucket name only |
| 🚨 | `detect-cloudtrail-tampering` | `aws.cloudtrail` | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` | Trail name/ARN verified in Lambda (`name` vs `trailName`) |
| ⏱️ | `check-cloudtrail-status` | Schedule | `rate(5 minutes)` | Calls `GetTrailStatus` directly (Defense-in-Depth) |

### ✨ Highlights

- 🎯 **Filtered for CloudTrail quirks** — `ModifySecurityGroupRules` uses a separate rule because CloudTrail nests its ID under PascalCase `ModifySecurityGroupRulesRequest.GroupId` rather than flat `groupId`
- 🛡️ **Dual-layer `T1562.008` protection** — `detect-cloudtrail-tampering` reacts immediately to tampering events, while the `rate(5 minutes)` watchdog catches stopped trails even if an event is delayed or dropped
- 🔗 **No hardcoded IDs** — SG ID and bucket name come straight from Terraform resources
- 🔑 **Scoped invoke permissions** — each of the 5 `aws_lambda_permission` resources allows only its own rule ARN
- 🧱 **One Lambda, five triggers** — the handler routes scheduled events and CloudTrail `eventName` values cleanly

<details>
<summary><b>👨‍💻 Show full source code (<code>eventbridge.tf</code>)</b></summary>

```hcl
resource "aws_cloudwatch_event_rule" "sg_ingress_rule" {
  name        = "detect-sg-ingress-change"
  description = "Triggers remediation Lambda when inbound rules are added to the target Security Group"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
      requestParameters = {
        groupId = [aws_security_group.target_sg.id]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_target" {
  rule      = aws_cloudwatch_event_rule.sg_ingress_rule.name
  target_id = "InvokeRemediationLambdaSG"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sg" {
  statement_id  = "AllowExecutionFromEventBridgeSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_ingress_rule.arn
}

resource "aws_cloudwatch_event_rule" "s3_pab_rule" {
  name        = "detect-s3-public-access-change"
  description = "Triggers remediation Lambda when Public Access Block is weakened or deleted on the target bucket"

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName   = ["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]
      requestParameters = {
        bucketName = [aws_s3_bucket.target_bucket.id]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "s3_target" {
  rule      = aws_cloudwatch_event_rule.s3_pab_rule.name
  target_id = "InvokeRemediationLambdaS3"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_s3" {
  statement_id  = "AllowExecutionFromEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_pab_rule.arn
}

# --- 3. Security Group Rule Modification Detection ---

resource "aws_cloudwatch_event_rule" "sg_modify_rule" {
  name        = "detect-sg-rules-modify"
  description = "Triggers remediation Lambda when existing inbound rules on the target Security Group are modified"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["ModifySecurityGroupRules"]
      requestParameters = {
        ModifySecurityGroupRulesRequest = {
          GroupId = [aws_security_group.target_sg.id]
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_modify_target" {
  rule      = aws_cloudwatch_event_rule.sg_modify_rule.name
  target_id = "InvokeRemediationLambdaSGModify"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sg_modify" {
  statement_id  = "AllowExecutionFromEventBridgeSGModify"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_modify_rule.arn
}

# --- 4. CloudTrail Defense Evasion Detection (MITRE T1562.008) ---

resource "aws_cloudwatch_event_rule" "cloudtrail_tampering_rule" {
  name        = "detect-cloudtrail-tampering"
  description = "Detects attempts to stop, delete, modify, or blind the CloudTrail audit trail"

  event_pattern = jsonencode({
    source      = ["aws.cloudtrail"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["cloudtrail.amazonaws.com"]
      eventName   = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
    }
  })
}

resource "aws_cloudwatch_event_target" "cloudtrail_tampering_target" {
  rule      = aws_cloudwatch_event_rule.cloudtrail_tampering_rule.name
  target_id = "InvokeRemediationLambdaCloudTrail"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_cloudtrail" {
  statement_id  = "AllowExecutionFromEventBridgeCloudTrail"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudtrail_tampering_rule.arn
}

# --- 5. Scheduled CloudTrail Health Watchdog (Defense-in-Depth) ---

resource "aws_cloudwatch_event_rule" "cloudtrail_watchdog_rule" {
  name                = "check-cloudtrail-status"
  description         = "Periodically verifies that the CloudTrail audit trail is actively logging"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_cloudwatch_event_target" "cloudtrail_watchdog_target" {
  rule      = aws_cloudwatch_event_rule.cloudtrail_watchdog_rule.name
  target_id = "InvokeRemediationLambdaWatchdog"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_watchdog" {
  statement_id  = "AllowExecutionFromEventBridgeWatchdog"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudtrail_watchdog_rule.arn
}
```

</details>

---

## 🤖 Remediation Engine (`remediation.py`)

Python 3.12 + `boto3`. Receives CloudTrail and scheduled watchdog events from EventBridge, rolls back unauthorized changes, logs structured JSON, and sends SNS email alerts.

### 🎬 What it reacts to

| 🚨 Event | 🎯 Target | 🛠️ Automatic Action |
| :--- | :--- | :--- |
| `AuthorizeSecurityGroupIngress` | 🔥 Security Group | Revokes **only public** (`0.0.0.0/0`, `::/0`) rules covering ports `22`, `3389`, or all traffic (`-1`) + SNS alert |
| `ModifySecurityGroupRules` | 🔥 Security Group | Same selective check via nested `ModifySecurityGroupRulesRequest.GroupId` + SNS alert |
| `PutBucketPublicAccessBlock` | 🪣 S3 Bucket | Restores all 4 protections to `True` + SNS alert |
| `DeleteBucketPublicAccessBlock` | 🪣 S3 Bucket | Restores all 4 protections to `True` + SNS alert |
| `StopLogging` (`T1562.008`) | 🕵️ CloudTrail | Calls `cloudtrail:StartLogging` immediately + **CRITICAL** SNS alert |
| `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` (`T1562.008`) | 🕵️ CloudTrail | Alert-only (`CRITICAL_CLOUDTRAIL_TAMPERING`) + **CRITICAL** SNS alert for triage & Terraform recovery |
| `Scheduled Event` (`rate 5m`) | 🕵️ CloudTrail | Checks `GetTrailStatus`; if `IsLogging` is `False`, runs `StartLogging` + **CRITICAL** SNS alert |

### 🧠 Smart by design

- ♻️ **Exact anti-loop protection** — verifies `type == "AssumedRole"` and matches `sessionContext.sessionIssuer.arn` against `LAMBDA_ROLE_ARN` (prevents substring and session-name spoofing)
- 🎯 **Scoped to targets only** — handles both flat `groupId` and nested `ModifySecurityGroupRulesRequest.GroupId`, plus `name` vs `trailName` (matching both short trail name and full ARN)
- 🔁 **Selective & idempotent** — non-risky SG rules (e.g. `443` or internal CIDRs) stay untouched; re-applying the S3 block leaves a compliant bucket unchanged
- 📧 **Alert only on real incidents** — `Skipping self-action`, `NO_RISKY_RULES_FOUND`, and healthy watchdog checks produce zero inbox spam; SNS subjects are clipped to the 100-char limit
- 📝 **Log-before-alert & fail-loud** — structured JSON is written to CloudWatch before calling `sns:Publish`; SNS errors are intentionally not swallowed so failed deliveries trigger the alarm and route to SQS DLQ

### ⚙️ Configuration

| Variable | Description |
| :--- | :--- |
| `TARGET_SG_ID` | 🔥 Security Group to protect |
| `TARGET_BUCKET_NAME` | 🪣 S3 bucket to protect |
| `LAMBDA_ROLE_ARN` | 🔐 Exact IAM role ARN used by the anti-loop check |
| `SNS_TOPIC_ARN` | 📧 SNS topic receiving remediation incident alerts |
| `TARGET_TRAIL_NAME` | 🕵️ CloudTrail trail name monitored and restarted on `StopLogging` |
| `TARGET_TRAIL_ARN` | 🕵️ Full CloudTrail ARN matched against `requestParameters` |

### 🧾 Example incident log (`T1562.008`)

```json
{
  "alert": "SECURITY_INCIDENT_REMEDIATED",
  "severity": "CRITICAL",
  "mitre_attack": "T1562.008",
  "resource_type": "CLOUDTRAIL",
  "resource_id": "self-healing-audit-trail",
  "trigger_event": "StopLogging",
  "actor_arn": "arn:aws:iam::123456789012:user/someone",
  "source_ip": "203.0.113.10",
  "event_time": "2026-12-28T12:00:51Z",
  "action_taken": "Restarted CloudTrail logging via StartLogging"
}
```

<details>
<summary><b>👨‍💻 Show full source code (<code>remediation.py</code>)</b></summary>

```python
import json
import os
import boto3

ec2_client = boto3.client("ec2")
s3_client = boto3.client("s3")
sns_client = boto3.client("sns")
cloudtrail_client = boto3.client("cloudtrail")

TARGET_SG_ID = os.environ["TARGET_SG_ID"]
TARGET_BUCKET_NAME = os.environ["TARGET_BUCKET_NAME"]
LAMBDA_ROLE_ARN = os.environ["LAMBDA_ROLE_ARN"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
TARGET_TRAIL_NAME = os.environ["TARGET_TRAIL_NAME"]
TARGET_TRAIL_ARN = os.environ["TARGET_TRAIL_ARN"]

RISKY_PORTS = {22, 3389}
SG_EVENTS = ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules")
S3_EVENTS = ("PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock")
CLOUDTRAIL_EVENTS = ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors")


def is_self_action(user_identity):
    if user_identity.get("type") != "AssumedRole":
        return False

    session_issuer = (user_identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    return session_issuer.get("arn") == LAMBDA_ROLE_ARN


def send_alert(subject, incident):
    sns_client.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=subject[:100],
        Message=json.dumps(incident, indent=2, default=str)
    )


def lambda_handler(event, context):
    if event.get("source") == "aws.events" and event.get("detail-type") == "Scheduled Event":
        check_cloudtrail_health(event.get("time", "UnknownTime"))
        return {"statusCode": 200, "body": "Checked CloudTrail health"}

    detail = event.get("detail") or {}
    event_name = detail.get("eventName", "UnknownEvent")
    user_identity = detail.get("userIdentity") or {}
    actor_arn = user_identity.get("arn", "UnknownActor")
    source_ip = detail.get("sourceIPAddress", "UnknownIP")
    event_time = detail.get("eventTime", "UnknownTime")

    if is_self_action(user_identity):
        print(f"Skipping self-action for event '{event_name}' triggered by '{actor_arn}'")
        return {"statusCode": 200, "body": "Ignored self-triggered event"}

    if event_name in SG_EVENTS:
        remediate_security_group(detail, event_name, actor_arn, source_ip, event_time)
    elif event_name in S3_EVENTS:
        remediate_s3_public_access(detail, event_name, actor_arn, source_ip, event_time)
    elif event_name in CLOUDTRAIL_EVENTS:
        remediate_cloudtrail_tampering(detail, event_name, actor_arn, source_ip, event_time)
    else:
        print(f"Unhandled event received: {event_name}")

    return {"statusCode": 200, "body": f"Processed {event_name}"}


def covers_risky_port(rule):
    protocol = str(rule.get("IpProtocol", ""))
    if protocol == "-1":
        return True

    if protocol not in ("tcp", "udp"):
        return False

    from_port = rule.get("FromPort")
    to_port = rule.get("ToPort")
    if from_port is None or to_port is None:
        return False

    return any(from_port <= port <= to_port for port in RISKY_PORTS)


def find_risky_permissions(ip_permissions):
    risky = []

    for rule in ip_permissions:
        if not covers_risky_port(rule):
            continue

        bad_ipv4 = [
            {"CidrIp": r["CidrIp"]}
            for r in rule.get("IpRanges", [])
            if r.get("CidrIp") == "0.0.0.0/0"
        ]
        bad_ipv6 = [
            {"CidrIpv6": r["CidrIpv6"]}
            for r in rule.get("Ipv6Ranges", [])
            if r.get("CidrIpv6") == "::/0"
        ]

        if not bad_ipv4 and not bad_ipv6:
            continue

        entry = {"IpProtocol": rule["IpProtocol"]}
        if "FromPort" in rule:
            entry["FromPort"] = rule["FromPort"]
        if "ToPort" in rule:
            entry["ToPort"] = rule["ToPort"]
        if bad_ipv4:
            entry["IpRanges"] = bad_ipv4
        if bad_ipv6:
            entry["Ipv6Ranges"] = bad_ipv6

        risky.append(entry)

    return risky


def extract_sg_group_id(detail, event_name):
    params = detail.get("requestParameters") or {}
    if event_name == "ModifySecurityGroupRules":
        return (params.get("ModifySecurityGroupRulesRequest") or {}).get("GroupId")
    return params.get("groupId")


def remediate_security_group(detail, event_name, actor_arn, source_ip, event_time):
    group_id = extract_sg_group_id(detail, event_name)
    if group_id != TARGET_SG_ID:
        return

    response = ec2_client.describe_security_groups(GroupIds=[group_id])
    current_permissions = response["SecurityGroups"][0].get("IpPermissions", [])
    risky_permissions = find_risky_permissions(current_permissions)

    if not risky_permissions:
        print(json.dumps({
            "status": "NO_RISKY_RULES_FOUND",
            "resource_type": "EC2_SECURITY_GROUP",
            "resource_id": group_id,
            "trigger_event": event_name,
            "actor_arn": actor_arn,
            "source_ip": source_ip,
            "event_time": event_time
        }))
        return

    ec2_client.revoke_security_group_ingress(
        GroupId=group_id,
        IpPermissions=risky_permissions
    )

    incident = {
        "alert": "SECURITY_INCIDENT_REMEDIATED",
        "resource_type": "EC2_SECURITY_GROUP",
        "resource_id": group_id,
        "trigger_event": event_name,
        "actor_arn": actor_arn,
        "source_ip": source_ip,
        "event_time": event_time,
        "revoked_rules": risky_permissions,
        "action_taken": "Revoked public (0.0.0.0/0 or ::/0) high-risk inbound rules (SSH/RDP/all-traffic)"
    }
    print(json.dumps(incident, default=str))
    send_alert(f"[AWS Self-Healing] SG remediated: {group_id}", incident)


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

    incident = {
        "alert": "SECURITY_INCIDENT_REMEDIATED",
        "resource_type": "S3_BUCKET",
        "resource_id": bucket_name,
        "trigger_event": event_name,
        "actor_arn": actor_arn,
        "source_ip": source_ip,
        "event_time": event_time,
        "action_taken": "Restored all 4 S3 Public Access Block protections to True"
    }
    print(json.dumps(incident))
    send_alert(f"[AWS Self-Healing] S3 remediated: {bucket_name}", incident)


def remediate_cloudtrail_tampering(detail, event_name, actor_arn, source_ip, event_time):
    params = detail.get("requestParameters") or {}
    trail_ref = params.get("trailName") if event_name == "PutEventSelectors" else params.get("name")

    if trail_ref not in (TARGET_TRAIL_NAME, TARGET_TRAIL_ARN):
        return

    if event_name == "StopLogging":
        cloudtrail_client.start_logging(Name=TARGET_TRAIL_NAME)
        incident = {
            "alert": "SECURITY_INCIDENT_REMEDIATED",
            "severity": "CRITICAL",
            "mitre_attack": "T1562.008",
            "resource_type": "CLOUDTRAIL",
            "resource_id": TARGET_TRAIL_NAME,
            "trigger_event": event_name,
            "actor_arn": actor_arn,
            "source_ip": source_ip,
            "event_time": event_time,
            "action_taken": "Restarted CloudTrail logging via StartLogging"
        }
        print(json.dumps(incident))
        send_alert(f"[AWS Self-Healing] CRITICAL: CloudTrail restarted ({TARGET_TRAIL_NAME})", incident)
        return

    incident = {
        "alert": "CRITICAL_CLOUDTRAIL_TAMPERING",
        "severity": "CRITICAL",
        "mitre_attack": "T1562.008",
        "resource_type": "CLOUDTRAIL",
        "resource_id": TARGET_TRAIL_NAME,
        "trigger_event": event_name,
        "actor_arn": actor_arn,
        "source_ip": source_ip,
        "event_time": event_time,
        "request_parameters": params,
        "action_taken": "Alert-only (manual triage & Terraform drift recovery recommended)"
    }
    print(json.dumps(incident, default=str))
    send_alert(f"[AWS Self-Healing] CRITICAL: CloudTrail {event_name} ({TARGET_TRAIL_NAME})", incident)


def check_cloudtrail_health(event_time):
    status = cloudtrail_client.get_trail_status(Name=TARGET_TRAIL_NAME)
    if status.get("IsLogging"):
        return

    cloudtrail_client.start_logging(Name=TARGET_TRAIL_NAME)
    incident = {
        "alert": "SECURITY_INCIDENT_REMEDIATED",
        "severity": "CRITICAL",
        "mitre_attack": "T1562.008",
        "resource_type": "CLOUDTRAIL",
        "resource_id": TARGET_TRAIL_NAME,
        "trigger_event": "ScheduledWatchdog_IsLoggingFalse",
        "detected_at": event_time,
        "action_taken": "Detected stopped CloudTrail via scheduled watchdog and restarted logging via StartLogging"
    }
    print(json.dumps(incident))
    send_alert(f"[AWS Self-Healing] CRITICAL: CloudTrail restarted ({TARGET_TRAIL_NAME})", incident)
```

</details>

---

## 📧 Alerting & Resilience (`alerting.tf`, `variables.tf`)

Auto-remediation shouldn't happen silently — and failed invocations shouldn't disappear. This layer adds real-time email alerts, a dead-letter queue for failed async events, and an error alarm.

| | Component | Resource | Purpose |
| :-: | :--- | :--- | :--- |
| 📧 | **SNS Topic & Subscription** | `self-healing-security-alerts` | Emails structured JSON incident reports & CloudWatch alarm notifications |
| 📬 | **SQS Dead-Letter Queue** | `self-healing-lambda-dlq` | Captures failed async Lambda events with **14-day retention** & **SSE-SQS** encryption |
| 🚨 | **CloudWatch Alarm** | `self-healing-lambda-errors` | Alerts on `Errors >= 1` within 60s (`treat_missing_data = "notBreaching"`) |
| 🔐 | **SNS Topic Policy** | `security_alerts_policy` | Retains owner control & scopes `cloudwatch.amazonaws.com` via `aws:SourceArn` |
| 🙈 | **Sensitive Variable** | `alert_email` (`variables.tf`) | Masks recipient email in Terraform output; real value stays in gitignored `terraform.tfvars` |

### ✨ Highlights

- 🔒 **Zero email leaks in Git** — `alert_email` is marked `sensitive = true` and loaded from local `terraform.tfvars` (`*.tfvars` excluded via `.gitignore`)
- 🛡️ **Confused-deputy protection on SNS** — only our `self-healing-lambda-errors` alarm ARN can publish via `cloudwatch.amazonaws.com`
- 💸 **Free-Tier friendly encryption** — SQS uses free SSE-SQS (`sqs_managed_sse_enabled = true`), and SNS skips `alias/aws/sns` so CloudWatch Alarms can publish without paying for a KMS CMK
- 🟢 **No false `INSUFFICIENT_DATA` alarms** — `treat_missing_data = "notBreaching"` keeps the alarm `OK` during quiet periods

<details>
<summary><b>👨‍💻 Show full source code (<code>variables.tf</code>)</b></summary>

```hcl
variable "alert_email" {
  description = "Email address receiving SNS security remediation and Lambda error alerts"
  type        = string
  sensitive   = true
}
```

</details>

<details>
<summary><b>👨‍💻 Show full source code (<code>alerting.tf</code>)</b></summary>

```hcl
resource "aws_sns_topic" "security_alerts" {
  name = "self-healing-security-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sqs_queue" "lambda_dlq" {
  name                      = "self-healing-lambda-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  alarm_name          = "self-healing-lambda-errors"
  alarm_description   = "Triggers when self-healing-remediator Lambda encounters execution errors"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.remediator.function_name
  }

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}

resource "aws_sns_topic_policy" "security_alerts_policy" {
  arn = aws_sns_topic.security_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowAccountOwnerManagementAndPublish"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action = [
          "sns:GetTopicAttributes",
          "sns:SetTopicAttributes",
          "sns:AddPermission",
          "sns:RemovePermission",
          "sns:DeleteTopic",
          "sns:Subscribe",
          "sns:ListSubscriptionsByTopic",
          "sns:Publish"
        ]
        Resource = aws_sns_topic.security_alerts.arn
      },
      {
        Sid    = "AllowCloudWatchAlarmPublish"
        Effect = "Allow"
        Principal = {
          Service = "cloudwatch.amazonaws.com"
        }
        Action   = "sns:Publish"
        Resource = aws_sns_topic.security_alerts.arn
        Condition = {
          StringEquals = {
            "aws:SourceArn" = aws_cloudwatch_metric_alarm.lambda_errors.arn
          }
        }
      }
    ]
  })
}
```

</details>

---

## 🔐 Identity & Permissions (`iam.tf`)

The Lambda runs with its own dedicated role — every write, publish, and trail action is pinned to a single resource ARN.

| | Permission | Scope | Why |
| :-: | :--- | :--- | :--- |
| 📝 | `logs:CreateLogStream`, `logs:PutLogEvents` | Lambda log group only | Write incident logs |
| 🔎 | `ec2:DescribeSecurityGroups` | `*` *(AWS requires it)* | Read current rules |
| 🔥 | `ec2:RevokeSecurityGroupIngress` | **Target SG ARN only** | Roll back open ports |
| 🪣 | `s3:PutBucketPublicAccessBlock` | **Target bucket ARN only** | Restore S3 protection |
| 📧 | `sns:Publish` | **Target SNS topic ARN only** | Send incident alerts |
| 📬 | `sqs:SendMessage` | **Target SQS DLQ ARN only** | Forward failed async events |
| 🕵️ | `cloudtrail:StartLogging`, `cloudtrail:GetTrailStatus` | **Target trail ARN only** | Check health & restart stopped audit trail *(cannot delete or modify trail config)* |

### ✨ Highlights

- 🚫 **No wildcards on write actions** — every change, publish, enqueue, and trail permission is pinned to a single ARN
- 🛡️ **No over-privileged trail access** — Lambda can check status and restart logging, but cannot alter selectors or delete the trail
- 🔗 **No hardcoded ARNs** — resources are referenced directly in Terraform
- 🗑️ **7-day log retention** — keeps logs useful and storage costs near zero
- 🧩 **Role ARN injected into anti-loop check** — passed via `LAMBDA_ROLE_ARN` in `lambda.tf`, with no hardcoded role names in Python

<details>
<summary><b>👨‍💻 Show full source code (<code>iam.tf</code>)</b></summary>

```hcl
resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/self-healing-remediator"
  retention_in_days = 7
}

resource "aws_iam_role" "lambda_exec_role" {
  name = "self-healing-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowLambdaServiceAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_least_privilege" {
  name = "self-healing-least-privilege-policy"
  role = aws_iam_role.lambda_exec_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowCloudWatchLogging"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.lambda_logs.arn}:*"
      },
      {
        Sid      = "AllowDescribeSecurityGroups"
        Effect   = "Allow"
        Action   = ["ec2:DescribeSecurityGroups"]
        Resource = "*"
      },
      {
        Sid      = "AllowRevokeTargetSGIngress"
        Effect   = "Allow"
        Action   = ["ec2:RevokeSecurityGroupIngress"]
        Resource = aws_security_group.target_sg.arn
      },
      {
        Sid      = "AllowRestoreTargetS3PublicAccessBlock"
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock"]
        Resource = aws_s3_bucket.target_bucket.arn
      },
      {
        Sid      = "AllowPublishSecurityAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.security_alerts.arn
      },
      {
        Sid      = "AllowSendFailedEventsToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.lambda_dlq.arn
      },
      {
        Sid    = "AllowRestartAuditTrail"
        Effect = "Allow"
        Action = [
          "cloudtrail:StartLogging",
          "cloudtrail:GetTrailStatus"
        ]
        Resource = aws_cloudtrail.main_trail.arn
      }
    ]
  })
}
```

</details>

---

## 📦 Lambda Deployment (`lambda.tf`)

No manual zipping or console uploads — Terraform packages and deploys the function on every change.

| | Step | What happens |
| :-: | :--- | :--- |
| 🗜️ | **Package** | `archive` provider zips `remediation.py` automatically |
| 🔄 | **Redeploy on change** | `source_code_hash` triggers an update only when the code changes |
| 🔗 | **Wire-up** | SG ID, bucket name, role ARN, SNS topic ARN, trail name & trail ARN injected as environment variables |
| 📬 | **Failure handling** | `dead_letter_config` forwards exhausted async invocations to `self-healing-lambda-dlq` |
| ⏱️ | **Runtime** | Python 3.12 · handler `remediation.lambda_handler` · 15s timeout · **256 MB** memory |
| 🧱 | **Safe ordering** | `depends_on` creates the log group and IAM policy **before** the function |

<details>
<summary><b>👨‍💻 Show full source code (<code>lambda.tf</code>)</b></summary>

```hcl
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/remediation.py"
  output_path = "${path.module}/remediation.zip"
}

resource "aws_lambda_function" "remediator" {
  filename         = data.archive_file.lambda_zip.output_path
  function_name    = "self-healing-remediator"
  role             = aws_iam_role.lambda_exec_role.arn
  handler          = "remediation.lambda_handler"
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  runtime          = "python3.12"
  timeout          = 15
  memory_size      = 256

  dead_letter_config {
    target_arn = aws_sqs_queue.lambda_dlq.arn
  }

  environment {
    variables = {
      TARGET_SG_ID       = aws_security_group.target_sg.id
      TARGET_BUCKET_NAME = aws_s3_bucket.target_bucket.id
      LAMBDA_ROLE_ARN    = aws_iam_role.lambda_exec_role.arn
      SNS_TOPIC_ARN      = aws_sns_topic.security_alerts.arn
      TARGET_TRAIL_NAME  = aws_cloudtrail.main_trail.name
      TARGET_TRAIL_ARN   = aws_cloudtrail.main_trail.arn
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.lambda_logs,
    aws_iam_role_policy.lambda_least_privilege
  ]
}
```

</details>

---

## 🛠️ Quick Start

```powershell
aws configure                                                      # region: eu-north-1
'alert_email = "you@example.com"' | Set-Content terraform.tfvars   # gitignored
terraform init
terraform plan
terraform apply                                                    # then confirm the SNS subscription email!
terraform output
```

---

## 💥 Live Attack Simulation

Protected resources were deliberately misconfigured from the CLI (as the `terraform-admin` IAM user) to verify the whole chain: **CloudTrail ➜ EventBridge ➜ Lambda ➜ auto-fix ➜ SNS email alert** — plus the independent **`rate(5 minutes)` watchdog**.

> Scenarios 1 & 2 were measured on 2026-12-21 (before the exact-ARN anti-loop, selective SG, and SNS updates). CloudTrail `event_time` has one-second precision, so times are approximate.
>
> Re-verified S3 on 2026-12-22 after switching to exact `sessionIssuer.arn` matching (~6 s fix, `551.65 ms` runtime + `464.99 ms` cold start, self-action skipped in `1.74 ms`). Scenario 3 was recorded on 2026-12-22, Scenario 4 on 2026-12-23, and Scenarios 5 & 6 (plus `UpdateTrail` verification) on 2026-12-28.

### ⏱️ Results

| Scenario | API call (`event_time`, UTC) | Remediation logged / started (UTC) | Time to fix | Lambda duration |
| :--- | :---: | :---: | :---: | :---: |
| 🪣 S3 Public Access Block disabled | 13:11:38 | 13:11:46.677 | **~9 s** | 583 ms (+589 ms cold start) |
| 🔥 SSH (22) opened to `0.0.0.0/0` | 13:17:22 | 13:17:26.964 | **~5 s** | 749 ms (+600 ms cold start) |
| 🛡️ Selective SG: `443` kept, `22` revoked | 12:49:06 (`443`) / 12:49:32 (`22`) | 12:49:09.744 / 12:49:34.739 | **~4 s** (`443`) / **~3 s** (`22`) | 450 ms (+481 ms cold) / 540 ms (warm) |
| 📧 SSH (22) revoked + SNS email alert | 11:42:01 | 11:42 *(email 12:42 CET)* | **< 25 s** *(same minute)* | — *(SNS alert verified)* |
| ✏️ SG rule modified (`443` → `22`) | 11:31:36 (`443`) / 11:32:02 (`22`) | 11:31:39.907 / 11:32:04.794 | **~4 s** (`443`) / **~3 s** (`22`) | 321 ms (+598 ms cold) / 620 ms (warm) |
| 🚨 CloudTrail `UpdateTrail` (`T1562.008`, alert-only) | 11:53:19 | 11:53:28.295 | **~9 s** *(alert)* | 133 ms (+486 ms cold start) |
| 🕵️ CloudTrail `StopLogging` *(event-driven)* | 12:00:51.871 | 12:00:59.138 *(restarted)* | **7.3 s** | 261 ms (+623 ms cold start) |
| ⏱️ CloudTrail `StopLogging` *(watchdog demo)* | 12:09:58.064 | 12:10:32.128 *(detected 12:10:27Z)* | **34.1 s** | — *(watchdog SNS alert verified)* |

### ⚡ Lambda triggers

*(Initial Phase 2 snapshot showing the first two EventBridge rules; all **five** rules are now attached and `ENABLED`.)*

![Lambda function with EventBridge triggers](docs/demo-lambda-overview.png)

### 🪣 Scenario 1: disabling S3 Public Access Block

```powershell
aws s3api put-public-access-block --bucket self-healing-target-171b976b --public-access-block-configuration "BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"

aws s3api get-public-access-block --bucket self-healing-target-171b976b

Start-Sleep -Seconds 25

aws s3api get-public-access-block --bucket self-healing-target-171b976b
```

The first check shows all four protections set to `false`. After 25 seconds all four are back to `true`, with no manual action.

![S3 Public Access Block rollback in PowerShell](docs/demo-s3-rollback.png)

**CloudWatch Logs:** the first invocation restores the protections and records who made the change. The Lambda's own `PutBucketPublicAccessBlock` call then triggers a second invocation, which the anti-loop check skips (`Skipping self-action`).

![CloudWatch log of the S3 remediation and anti-loop skip](docs/demo-cloudwatch-s3.png)

### 🔥 Scenario 2: opening SSH to the world

```powershell
aws ec2 authorize-security-group-ingress --group-id sg-0464177fb261c8ccd --protocol tcp --port 22 --cidr 0.0.0.0/0

aws ec2 describe-security-groups --group-ids sg-0464177fb261c8ccd --query "SecurityGroups[0].IpPermissions"

Start-Sleep -Seconds 25

aws ec2 describe-security-groups --group-ids sg-0464177fb261c8ccd --query "SecurityGroups[0].IpPermissions"
```

AWS confirms the rule was created (`"Return": true`). Both checks return `[]`: the rule was already gone by the time of the first one. The CloudWatch log below shows the revoked rule.

![Security Group rollback in PowerShell](docs/demo-sg-rollback.png)

**CloudWatch Logs:** `revoked_rules` contains exactly the rule that was added (TCP 22 from `0.0.0.0/0`).

![CloudWatch log of the Security Group remediation](docs/demo-cloudwatch-sg.png)

### 🛡️ Scenario 3: selective SG rollback (HTTPS `443` kept, SSH `22` revoked)

```powershell
aws ec2 authorize-security-group-ingress --group-id sg-0464177fb261c8ccd --protocol tcp --port 443 --cidr 0.0.0.0/0 --query "{Return:Return,Port:SecurityGroupRules[0].FromPort,Cidr:SecurityGroupRules[0].CidrIpv4}"

Start-Sleep -Seconds 15

aws ec2 authorize-security-group-ingress --group-id sg-0464177fb261c8ccd --protocol tcp --port 22 --cidr 0.0.0.0/0 --query "{Return:Return,Port:SecurityGroupRules[0].FromPort,Cidr:SecurityGroupRules[0].CidrIpv4}"

Start-Sleep -Seconds 25

aws ec2 describe-security-groups --group-ids sg-0464177fb261c8ccd --query "SecurityGroups[0].IpPermissions"
```

The final check leaves only TCP `443` intact while TCP `22` is automatically removed.

![Selective Security Group rollback in PowerShell](docs/demo-sg-selective.png)

**CloudWatch Logs:** the `443` invocation logs `NO_RISKY_RULES_FOUND` (cold start, `449.56 ms` + `480.89 ms` init), while the `22` invocation reuses the warm container (`540.03 ms`, no cold start) and revokes only TCP `22` from `0.0.0.0/0`.

![CloudWatch log of selective Security Group remediation](docs/demo-cloudwatch-selective.png)

### 📧 Scenario 4: SSH remediation with real-time SNS email alert

```powershell
aws ec2 authorize-security-group-ingress --group-id sg-0464177fb261c8ccd --protocol tcp --port 22 --cidr 0.0.0.0/0

Start-Sleep -Seconds 25

aws ec2 describe-security-groups --group-ids sg-0464177fb261c8ccd --query "SecurityGroups[0].IpPermissions"
```

AWS confirms the rule was created (`"Return": true`), and after 25 seconds `describe-security-groups` returns `[]` — Default Deny is restored automatically.

![SSH rollback trigger in PowerShell for SNS alert test](docs/demo-sns-trigger.png)

**SNS Email Alert:** within the same minute (`12:42 CET` / `11:42 UTC`, triggered by `event_time: 2026-12-23T11:42:01Z`), `AWS Notifications` delivers the formatted JSON forensic report showing the actor, redacted IP, revoked TCP `22` rule, and remediation action.

![SNS email alert containing the JSON remediation report](docs/demo-sns-email.png)

### ✏️ Scenario 5: modifying an existing SG rule (`443` → `22`)

Even without adding a new rule, editing an allowed rule in place via `ModifySecurityGroupRules` bypasses `AuthorizeSecurityGroupIngress`. Our dedicated `detect-sg-rules-modify` rule parses the nested `ModifySecurityGroupRulesRequest.GroupId` field and revokes the modified rule automatically.

```powershell
$sgrId = aws ec2 authorize-security-group-ingress --group-id sg-0464177fb261c8ccd --protocol tcp --port 443 --cidr 0.0.0.0/0 --query "SecurityGroupRules[0].SecurityGroupRuleId" --output text
Write-Host "Created rule: $sgrId"

Start-Sleep -Seconds 15

aws ec2 modify-security-group-rules --group-id sg-0464177fb261c8ccd --security-group-rules "SecurityGroupRuleId=$sgrId,SecurityGroupRule={IpProtocol=tcp,FromPort=22,ToPort=22,CidrIpv4=0.0.0.0/0}"

Start-Sleep -Seconds 25

aws ec2 describe-security-groups --group-ids sg-0464177fb261c8ccd --query "SecurityGroups[0].IpPermissions"
```

`modify-security-group-rules` succeeds (`"Return": true`), the `443` setup logs `NO_RISKY_RULES_FOUND` (`~4 s`), and the modified TCP `22` rule is revoked in **~3 s** (`620.12 ms` warm), returning `[]`.

![ModifySecurityGroupRules rollback in PowerShell](docs/demo-sg-modify.png)

**SNS Email Alert:** reports `"trigger_event": "ModifySecurityGroupRules"` and the revoked TCP `22` (`0.0.0.0/0`) rule.

![SNS email alert for ModifySecurityGroupRules remediation](docs/alert-sg-modify.png)

### 🕵️ Scenario 6: CloudTrail `StopLogging` defense evasion (`T1562.008`)

```powershell
aws cloudtrail stop-logging --name self-healing-audit-trail
aws cloudtrail get-trail-status --name self-healing-audit-trail --query "IsLogging"
Start-Sleep -Seconds 25
aws cloudtrail get-trail-status --name self-healing-audit-trail --query "{IsLogging:IsLogging,Stopped:StopLoggingTime,Started:StartLoggingTime}"
```

Both defense layers were verified live on 2026-12-28:

- **Event-driven path (`detect-cloudtrail-tampering`):** restarted logging automatically in **7.3 s** (`12:00:51.871Z` → `12:00:59.138Z`, `261.23 ms` runtime + `623.33 ms` cold start). A separate `UpdateTrail` tampering test also triggered `CRITICAL_CLOUDTRAIL_TAMPERING` alert-only delivery in **~9 s** (`133.24 ms` + `485.60 ms` cold start).
- **Scheduled watchdog fallback (`check-cloudtrail-status`):** in the clean screenshot run below, the `rate(5 minutes)` watchdog detected `IsLogging: false` at `12:10:27Z` and restarted logging by `12:10:32Z` (**34.1 s** total outage, `13:09:58.064+01:00` → `13:10:32.128+01:00`).

![CloudTrail StopLogging auto-recovery in PowerShell](docs/demo-cloudtrail-stop.png)

**SNS Email Alert:** delivers the `CRITICAL` `MITRE T1562.008` report confirming `ScheduledWatchdog_IsLoggingFalse` detected the stopped trail and restored logging via `StartLogging`.

![CRITICAL SNS email alert confirming CloudTrail watchdog restart](docs/alert-cloudtrail-stop.png)

---

## 🔒 Security Practices

| | Practice | Why |
| :-: | :--- | :--- |
| 👤 | **No root usage** | Deployments via dedicated `terraform-admin` IAM identity |
| 🗄️ | **State & secret hygiene** | `*.tfstate`, `*.zip`, and `*.tfvars` excluded from Git; `alert_email` marked `sensitive = true` |
| 🔏 | **Log integrity & queue encryption** | CloudTrail SHA-256 digests detect tampering; SQS DLQ encrypted with SSE-SQS |
| 🔑 | **Least privilege** | Lambda role pinned to target SG, S3 bucket, SNS topic, SQS DLQ, and CloudTrail ARNs only |
| 🛡️ | **Confused-deputy protection** | `aws:SourceArn` on CloudTrail S3 & SNS policies + `source_arn` on all 5 Lambda permissions |
| ♻️ | **Exact anti-loop guard** | Verifies `AssumedRole` + exact `sessionIssuer.arn` instead of substring matching |
| 🕵️ | **Defense-in-depth audit recovery** | Event-driven `T1562.008` detection backed by an independent `rate(5m)` `GetTrailStatus` watchdog |

---

## 🚀 Roadmap

### ✅ Phase 1 — Hardened Baseline & Audit Layer

- [x] 🧱 **Protected resources & audit trail** (`provider.tf`, `target_infra.tf`, `cloudtrail.tf`) — *done*

### ✅ Phase 2 — Detection & Auto-Remediation

- [x] 🐍 **Lambda remediation engine** (`remediation.py`) — *done*
- [x] 📦 **Lambda deployment** — auto-packaged and deployed by Terraform (`lambda.tf`) — *done*
- [x] 🔀 **EventBridge rules → Lambda trigger** (`eventbridge.tf`) — *done*
- [x] 🔐 **Least-privilege IAM role** scoped to target SG & bucket ARNs (`iam.tf`) — *done*
- [x] 💥 **Live attack simulation** + recovery timing in CloudWatch ([results](#-live-attack-simulation)) — *done*

### 🚧 Phase 3 — Alerting, Resilience & Hardening

- [x] 📧 **Real-time SNS email alerting** (`alerting.tf`, `variables.tf`, `remediation.py`) — *done*
- [x] 📬 **SQS Dead-Letter Queue & CloudWatch error alarm** + `256 MB` Lambda memory — *done*
- [x] 🛡️ **Defense evasion protection** (`StopLogging` / `DeleteTrail` / `UpdateTrail` / `PutEventSelectors` + `rate(5m)` watchdog) & `ModifySecurityGroupRules` — *done*
- [ ] 🧪 **`pytest` unit tests & GitHub Actions CI** (`terraform fmt`, `validate`, `ruff`, Trivy/Checkov)

---

## 🧰 Tech Stack

`Terraform` · `AWS CloudTrail` · `Amazon EventBridge` · `AWS Lambda` · `Amazon SNS` · `Amazon SQS` · `CloudWatch Alarms` · `CloudWatch Logs` · `Python 3.12` · `boto3` · `IAM` · `S3` · `VPC` · `MITRE ATT&CK`

---

<div align="center">

⭐ *If you find this project useful, drop a star!* ⭐

</div>