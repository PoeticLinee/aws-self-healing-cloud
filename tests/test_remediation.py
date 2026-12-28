import json
from unittest.mock import MagicMock

import pytest

import remediation


def make_event(event_name, request_params=None, user_identity=None):
    return {
        "detail": {
            "eventName": event_name,
            "requestParameters": request_params or {},
            "userIdentity": user_identity
            if user_identity is not None
            else {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/attacker"},
            "sourceIPAddress": "203.0.113.10",
            "eventTime": "2026-12-28T12:00:00Z",
        }
    }


@pytest.fixture
def aws_mocks(monkeypatch):
    mocks = {
        "ec2": MagicMock(),
        "s3": MagicMock(),
        "sns": MagicMock(),
        "cloudtrail": MagicMock(),
    }
    monkeypatch.setattr(remediation, "ec2_client", mocks["ec2"])
    monkeypatch.setattr(remediation, "s3_client", mocks["s3"])
    monkeypatch.setattr(remediation, "sns_client", mocks["sns"])
    monkeypatch.setattr(remediation, "cloudtrail_client", mocks["cloudtrail"])
    return mocks


def test_is_self_action_matches_exact_role_arn():
    identity = {
        "type": "AssumedRole",
        "sessionContext": {"sessionIssuer": {"arn": remediation.LAMBDA_ROLE_ARN}},
    }
    assert remediation.is_self_action(identity) is True


@pytest.mark.parametrize(
    "identity",
    [
        {
            "type": "AssumedRole",
            "sessionContext": {"sessionIssuer": {"arn": f"{remediation.LAMBDA_ROLE_ARN}-evil"}},
        },
        {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::111122223333:assumed-role/other-role/self-healing-lambda-role",
            "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/other-role"}},
        },
        {
            "type": "IAMUser",
            "arn": remediation.LAMBDA_ROLE_ARN,
            "sessionContext": {"sessionIssuer": {"arn": remediation.LAMBDA_ROLE_ARN}},
        },
        {"type": "AssumedRole"},
        {"type": "AssumedRole", "sessionContext": None},
    ],
)
def test_is_self_action_rejects_spoofing_and_non_assumed_role(identity):
    assert remediation.is_self_action(identity) is False


def test_lambda_handler_skips_self_action(aws_mocks):
    identity = {
        "type": "AssumedRole",
        "arn": "arn:aws:sts::111122223333:assumed-role/self-healing-lambda-role/self-healing-remediator",
        "sessionContext": {"sessionIssuer": {"arn": remediation.LAMBDA_ROLE_ARN}},
    }
    event = make_event("AuthorizeSecurityGroupIngress", {"groupId": remediation.TARGET_SG_ID}, identity)

    result = remediation.lambda_handler(event, None)

    assert result == {"statusCode": 200, "body": "Ignored self-triggered event"}
    aws_mocks["ec2"].describe_security_groups.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


@pytest.mark.parametrize(
    ("rule", "expected"),
    [
        ({"IpProtocol": "-1"}, True),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}, True),
        ({"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389}, True),
        ({"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1024}, True),
        ({"IpProtocol": "udp", "FromPort": 3380, "ToPort": 3395}, True),
        ({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}, False),
        ({"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1}, False),
        ({"IpProtocol": "tcp"}, False),
    ],
)
def test_covers_risky_port(rule, expected):
    assert remediation.covers_risky_port(rule) is expected


def test_find_risky_permissions_selective_ipv4_and_ipv6():
    ip_permissions = [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
        },
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ]

    result = remediation.find_risky_permissions(ip_permissions)

    assert result == [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ]


def test_sg_authorize_revokes_risky_rule_and_alerts(aws_mocks):
    aws_mocks["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                ]
            }
        ]
    }
    event = make_event("AuthorizeSecurityGroupIngress", {"groupId": remediation.TARGET_SG_ID})

    result = remediation.lambda_handler(event, None)

    assert result["statusCode"] == 200
    expected_revoked = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    aws_mocks["ec2"].revoke_security_group_ingress.assert_called_once_with(
        GroupId=remediation.TARGET_SG_ID,
        IpPermissions=expected_revoked,
    )
    aws_mocks["sns"].publish.assert_called_once()
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["trigger_event"] == "AuthorizeSecurityGroupIngress"
    assert payload["revoked_rules"] == expected_revoked


def test_sg_authorize_safe_port_no_revoke_no_alert(aws_mocks):
    aws_mocks["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ]
            }
        ]
    }
    event = make_event("AuthorizeSecurityGroupIngress", {"groupId": remediation.TARGET_SG_ID})

    remediation.lambda_handler(event, None)

    aws_mocks["ec2"].revoke_security_group_ingress.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


def test_sg_modify_nested_group_id_remediates(aws_mocks):
    aws_mocks["ec2"].describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ]
            }
        ]
    }
    event = make_event(
        "ModifySecurityGroupRules",
        {"ModifySecurityGroupRulesRequest": {"GroupId": remediation.TARGET_SG_ID}},
    )

    remediation.lambda_handler(event, None)

    aws_mocks["ec2"].revoke_security_group_ingress.assert_called_once()
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["trigger_event"] == "ModifySecurityGroupRules"


@pytest.mark.parametrize(
    ("event_name", "params"),
    [
        ("AuthorizeSecurityGroupIngress", {"groupId": "sg-other"}),
        ("ModifySecurityGroupRules", {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-other"}}),
    ],
)
def test_sg_ignores_other_security_group(aws_mocks, event_name, params):
    remediation.lambda_handler(make_event(event_name, params), None)

    aws_mocks["ec2"].describe_security_groups.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


@pytest.mark.parametrize("event_name", ["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"])
def test_s3_restores_all_four_protections(aws_mocks, event_name):
    event = make_event(event_name, {"bucketName": remediation.TARGET_BUCKET_NAME})

    remediation.lambda_handler(event, None)

    aws_mocks["s3"].put_public_access_block.assert_called_once_with(
        Bucket=remediation.TARGET_BUCKET_NAME,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    aws_mocks["sns"].publish.assert_called_once()
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["trigger_event"] == event_name


def test_s3_ignores_other_bucket(aws_mocks):
    remediation.lambda_handler(make_event("PutBucketPublicAccessBlock", {"bucketName": "other-bucket"}), None)

    aws_mocks["s3"].put_public_access_block.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


@pytest.mark.parametrize("trail_ref", [None, "arn"])
def test_cloudtrail_stop_logging_restarts_by_name_and_arn(aws_mocks, trail_ref):
    ref = remediation.TARGET_TRAIL_ARN if trail_ref == "arn" else remediation.TARGET_TRAIL_NAME
    event = make_event("StopLogging", {"name": ref})

    remediation.lambda_handler(event, None)

    aws_mocks["cloudtrail"].start_logging.assert_called_once_with(Name=remediation.TARGET_TRAIL_NAME)
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["alert"] == "SECURITY_INCIDENT_REMEDIATED"
    assert payload["mitre_attack"] == "T1562.008"
    assert payload["trigger_event"] == "StopLogging"


@pytest.mark.parametrize(
    ("event_name", "param_key"),
    [
        ("UpdateTrail", "name"),
        ("DeleteTrail", "name"),
        ("PutEventSelectors", "trailName"),
    ],
)
def test_cloudtrail_alert_only_events(aws_mocks, event_name, param_key):
    event = make_event(event_name, {param_key: remediation.TARGET_TRAIL_NAME})

    remediation.lambda_handler(event, None)

    aws_mocks["cloudtrail"].start_logging.assert_not_called()
    aws_mocks["sns"].publish.assert_called_once()
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["alert"] == "CRITICAL_CLOUDTRAIL_TAMPERING"
    assert payload["mitre_attack"] == "T1562.008"
    assert payload["trigger_event"] == event_name


@pytest.mark.parametrize(
    ("event_name", "param_key"),
    [
        ("StopLogging", "name"),
        ("PutEventSelectors", "trailName"),
    ],
)
def test_cloudtrail_ignores_other_trail(aws_mocks, event_name, param_key):
    event = make_event(event_name, {param_key: "other-trail"})

    remediation.lambda_handler(event, None)

    aws_mocks["cloudtrail"].start_logging.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


def test_watchdog_skips_when_trail_logging(aws_mocks):
    aws_mocks["cloudtrail"].get_trail_status.return_value = {"IsLogging": True}
    event = {"source": "aws.events", "detail-type": "Scheduled Event", "time": "2026-12-28T12:10:00Z", "detail": {}}

    result = remediation.lambda_handler(event, None)

    assert result == {"statusCode": 200, "body": "Checked CloudTrail health"}
    aws_mocks["cloudtrail"].start_logging.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()


def test_watchdog_restarts_when_trail_stopped(aws_mocks):
    aws_mocks["cloudtrail"].get_trail_status.return_value = {"IsLogging": False}
    event = {"source": "aws.events", "detail-type": "Scheduled Event", "time": "2026-12-28T12:10:27Z", "detail": {}}

    result = remediation.lambda_handler(event, None)

    assert result == {"statusCode": 200, "body": "Checked CloudTrail health"}
    aws_mocks["cloudtrail"].start_logging.assert_called_once_with(Name=remediation.TARGET_TRAIL_NAME)
    payload = json.loads(aws_mocks["sns"].publish.call_args.kwargs["Message"])
    assert payload["trigger_event"] == "ScheduledWatchdog_IsLoggingFalse"
    assert payload["detected_at"] == "2026-12-28T12:10:27Z"
    assert payload["mitre_attack"] == "T1562.008"


def test_send_alert_truncates_subject_to_100_chars(aws_mocks):
    remediation.send_alert("A" * 150, {"alert": "TEST"})

    sent_subject = aws_mocks["sns"].publish.call_args.kwargs["Subject"]
    assert len(sent_subject) == 100


def test_sns_failure_raises_for_dlq_and_alarm(aws_mocks):
    aws_mocks["s3"].put_public_access_block.return_value = {}
    aws_mocks["sns"].publish.side_effect = RuntimeError("SNS unavailable")
    event = make_event("DeleteBucketPublicAccessBlock", {"bucketName": remediation.TARGET_BUCKET_NAME})

    with pytest.raises(RuntimeError, match="SNS unavailable"):
        remediation.lambda_handler(event, None)


def test_lambda_handler_unhandled_event(aws_mocks):
    result = remediation.lambda_handler(make_event("SomeOtherEvent"), None)

    assert result == {"statusCode": 200, "body": "Processed SomeOtherEvent"}
    aws_mocks["ec2"].describe_security_groups.assert_not_called()
    aws_mocks["s3"].put_public_access_block.assert_not_called()
    aws_mocks["cloudtrail"].start_logging.assert_not_called()
    aws_mocks["sns"].publish.assert_not_called()