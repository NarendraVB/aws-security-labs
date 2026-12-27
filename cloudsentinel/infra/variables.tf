variable "region" {
  description = "AWS region for the lab"
  type        = string
  default     = "ap-southeast-2"
}

variable "my_ip_cidr" {
  description = "Your public IP as a /32 (e.g. 49.37.12.34/32). The ONLY address allowed to reach the victim."
  type        = string

  validation {
    condition     = can(regex("^\\d+\\.\\d+\\.\\d+\\.\\d+/32$", var.my_ip_cidr))
    error_message = "Use a single /32 address. Never open the vulnerable box to 0.0.0.0/0."
  }
}

variable "alert_email" {
  description = "Email for the budget alert"
  type        = string
}

variable "instance_type" {
  description = "Victim instance type. t3.micro is free-tier eligible; use t3.small if DVWA runs out of memory."
  type        = string
  default     = "t3.micro"
}

variable "lab_vulnerable" {
  description = "true = weak SSH password login + IMDSv1 (attack run). false = hardened (re-test run)."
  type        = bool
  default     = true
}

variable "weak_password" {
  description = "Password for the 'devops' lab user. Must appear in attack/wordlist.txt for the brute force to work."
  type        = string
  default     = "sunshine1"
  sensitive   = true
}

variable "create_trail" {
  description = "Create a CloudTrail trail. Set false if your account already has one (a second trail is billed)."
  type        = bool
  default     = true
}

variable "create_budget" {
  description = "Create a USD 5 monthly budget alert"
  type        = bool
  default     = true
}
