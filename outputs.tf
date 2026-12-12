output "target_security_group_id" {
  value = aws_security_group.target_sg.id
}

output "target_s3_bucket_name" {
  value = aws_s3_bucket.target_bucket.id
}

output "cloudtrail_name" {
  value = aws_cloudtrail.main_trail.name
}