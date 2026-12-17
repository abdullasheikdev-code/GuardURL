output "public_ip" {
  description = "Elastic IP address of the GuardURL host"
  value       = aws_eip.app_host.public_ip
}

output "dashboard_url" {
  description = "GuardURL live web URL"
  value       = var.domain_name != "" ? "https://${var.domain_name}" : "http://${aws_eip.app_host.public_ip}"
}

output "artifacts_s3_uri" {
  description = "S3 base URI where ml/export and ml/models must be uploaded"
  value       = "s3://${aws_s3_bucket.artifacts.bucket}/guardurl"
}

output "ec2_instance_id" {
  description = "EC2 instance ID (connect via AWS SSM Session Manager)"
  value       = aws_instance.app_host.id
}
