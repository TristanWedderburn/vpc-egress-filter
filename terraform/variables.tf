variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "name" {
  description = "Name prefix for all resources."
  type        = string
  default     = "vpc-egress-filter"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "image_tag" {
  description = "Image tag in ECR to deploy. Tags are immutable, so use a new tag per build."
  type        = string
  default     = "v1"
}

variable "desired_count" {
  description = "Number of proxy tasks."
  type        = number
  default     = 2
}
