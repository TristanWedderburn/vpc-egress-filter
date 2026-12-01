output "ecr_repository_url" {
  value = aws_ecr_repository.proxy.repository_url
}

output "proxy_url" {
  value = "http://${aws_lb.proxy.dns_name}:8080"
}

output "agent_subnet_ids" {
  value = aws_subnet.isolated[*].id
}

output "agent_security_group_id" {
  value = aws_security_group.client.id
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.proxy.name
}
