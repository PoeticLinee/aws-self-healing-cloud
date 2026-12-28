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