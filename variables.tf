variable "alert_email" {
  description = "Email address receiving SNS security remediation and Lambda error alerts"
  type        = string
  sensitive   = true
}