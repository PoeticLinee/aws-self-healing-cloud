import json
import os
import boto3

ec2_client = boto3.client("ec2")
s3_client = boto3.client("s3")

TARGET_SG_ID = os.environ["TARGET_SG_ID"]
TARGET_BUCKET_NAME = os.environ["TARGET_BUCKET_NAME"]
LAMBDA_ROLE_ARN = os.environ["LAMBDA_ROLE_ARN"]

def is_self_action(user_identity):
    if user_identity.get("type") != "AssumedRole":
        return False

    session_issuer = (user_identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    return session_issuer.get("arn") == LAMBDA_ROLE_ARN

def lambda_handler(event, context):
    detail = event.get("detail") or {}
    event_name = detail.get("eventName", "UnknownEvent")
    user_identity = detail.get("userIdentity") or {}
    actor_arn = user_identity.get("arn", "UnknownActor")
    source_ip = detail.get("sourceIPAddress", "UnknownIP")
    event_time = detail.get("eventTime", "UnknownTime")

    if is_self_action(user_identity):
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