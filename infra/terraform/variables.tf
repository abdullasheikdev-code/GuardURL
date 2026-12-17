variable "aws_region" {
  description = "AWS region for GuardURL infrastructure"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Resource name prefix"
  type        = string
  default     = "guardurl"
}

variable "environment" {
  description = "Deployment environment label (e.g. staging, production)"
  type        = string
  default     = "production"
}

variable "github_repo_url" {
  description = "Git repository URL cloned onto the GuardURL EC2 host"
  type        = string
  default     = "https://github.com/abdullasheikdev-code/GuardURL.git"
}

variable "github_branch" {
  description = "Git branch to check out on bootstrap"
  type        = string
  default     = "main"
}

variable "instance_type" {
  description = "EC2 instance type sized for JVM + Python ONNX + Node + Kafka stack"
  type        = string
  default     = "t3.xlarge"
}

variable "root_volume_gb" {
  description = "Encrypted gp3 root EBS volume size (GiB)"
  type        = number
  default     = 50
}

variable "ssh_key_name" {
  description = "Optional EC2 key pair name (leave null to use AWS SSM Session Manager only)"
  type        = string
  default     = null
}

variable "allowed_ssh_cidr" {
  description = "CIDR allowed for SSH if ssh_key_name is set (restrict to your IP/32 in prod)"
  type        = string
  default     = "0.0.0.0/0"
}

variable "domain_name" {
  description = "Optional DNS domain name for automatic HTTPS via Caddy (leave empty for HTTP on Elastic IP)"
  type        = string
  default     = ""
}

variable "allow_demo_auth" {
  description = "Enable local demo persona quick-login (MUST stay false for public production)"
  type        = bool
  default     = false
}
