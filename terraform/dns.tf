# Security groups do not filter the VPC's built-in DNS resolver, so without this
# an agent can leak data in lookups such as <data>.attacker.example.
# Route 53 Resolver DNS Firewall allows the names below and blocks the rest. It
# applies to the whole VPC, so keep other workloads out of this VPC.

locals {
  # One source of truth: the same file the proxy loads.
  proxy_allowed_hosts = yamldecode(file("${path.module}/../allowlist.yaml")).allowed_hosts

  # What the proxy tasks need to start, log, and be found by agents.
  aws_dns_names = [
    "api.ecr.${var.region}.amazonaws.com",
    split("/", aws_ecr_repository.proxy.repository_url)[0], # <account>.dkr.ecr.<region>.amazonaws.com
    "s3.${var.region}.amazonaws.com",
    "*.s3.${var.region}.amazonaws.com", # image layers
    "logs.${var.region}.amazonaws.com",
    "*.elb.${var.region}.amazonaws.com", # the proxy NLB
  ]

  dns_allowed_names = distinct(concat(local.proxy_allowed_hosts, local.aws_dns_names))
}

resource "aws_route53_resolver_firewall_domain_list" "allowed" {
  name    = "${var.name}-allowed"
  domains = local.dns_allowed_names

  lifecycle {
    precondition {
      condition     = alltrue([for d in local.dns_allowed_names : can(regex("^(\\*\\.)?[A-Za-z0-9.-]+$", d))])
      error_message = "DNS Firewall accepts only letters, digits, hyphens and dots, with an optional leading *. Fix allowlist.yaml."
    }
  }
}

resource "aws_route53_resolver_firewall_domain_list" "everything" {
  name    = "${var.name}-everything"
  domains = ["*"]
}

resource "aws_route53_resolver_firewall_rule_group" "main" {
  name = var.name
}

# Rules run in priority order. The first match wins.
resource "aws_route53_resolver_firewall_rule" "allow" {
  name                    = "allow-listed-names"
  action                  = "ALLOW"
  priority                = 100
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.allowed.id

  # Some of these names answer with a CNAME to a name that is not listed.
  firewall_domain_redirection_action = "TRUST_REDIRECTION_DOMAIN"
}

resource "aws_route53_resolver_firewall_rule" "block_rest" {
  name                    = "block-everything-else"
  action                  = "BLOCK"
  block_response          = "NXDOMAIN"
  priority                = 1000
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.main.id
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything.id
}

resource "aws_route53_resolver_firewall_rule_group_association" "main" {
  name                   = var.name
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.main.id
  vpc_id                 = aws_vpc.main.id
  priority               = 101
}

# If DNS Firewall stops answering, fail closed and block lookups.
resource "aws_route53_resolver_firewall_config" "main" {
  resource_id        = aws_vpc.main.id
  firewall_fail_open = "DISABLED"
}
