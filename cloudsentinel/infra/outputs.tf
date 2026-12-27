output "victim_public_ip" {
  value = aws_instance.victim.public_ip
}

output "victim_instance_id" {
  value = aws_instance.victim.id
}

output "logs_bucket" {
  value = aws_s3_bucket.logs.id
}

output "decoy_bucket" {
  value = aws_s3_bucket.decoy.id
}

output "victim_role_name" {
  value = aws_iam_role.victim.name
}

output "admin_shell" {
  description = "Admin access without SSH keys (needs the Session Manager plugin)"
  value       = "aws ssm start-session --target ${aws_instance.victim.id} --region ${var.region}"
}

output "pull_logs" {
  value = "aws s3 sync s3://${aws_s3_bucket.logs.id} ./logs"
}
