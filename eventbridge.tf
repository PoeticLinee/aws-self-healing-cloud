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