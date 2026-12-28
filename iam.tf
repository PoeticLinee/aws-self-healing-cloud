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