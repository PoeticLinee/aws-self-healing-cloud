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