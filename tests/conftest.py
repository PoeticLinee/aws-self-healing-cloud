import os

TEST_ENV = {
    "AWS_DEFAULT_REGION": "eu-north-1",
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SECURITY_TOKEN": "testing",
    "AWS_SESSION_TOKEN": "testing",
    "TARGET_SG_ID": "sg-test123",
    "TARGET_BUCKET_NAME": "test-target-bucket",
    "LAMBDA_ROLE_ARN": "arn:aws:iam::111122223333:role/self-healing-lambda-role",
    "SNS_TOPIC_ARN": "arn:aws:sns:eu-north-1:111122223333:self-healing-security-alerts",
    "TARGET_TRAIL_NAME": "self-healing-audit-trail",
    "TARGET_TRAIL_ARN": "arn:aws:cloudtrail:eu-north-1:111122223333:trail/self-healing-audit-trail",
}


def pytest_configure():
    for key, value in TEST_ENV.items():
        os.environ.setdefault(key, value)