variable "name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "vmax"
}

variable "region" {
  description = "AWS region. Mumbai keeps data in India and is close to the team."
  type        = string
  default     = "ap-south-1"
}

variable "company_domain" {
  description = "Your company's email domain, e.g. yourcompany.com. Only addresses in it (plus admin_email's and extra_domains) can sign in."
  type        = string
}

variable "extra_domains" {
  description = "More email domains allowed to sign in, e.g. [\"gmail.com\"] for contractors. With signin = \"cognito\" only people you add can sign in anyway; this only checks their address."
  type        = list(string)
  default     = []
}

variable "admin_email" {
  description = "Your company email: made a V-max admin on first sign-in, and receives alarms and budget alerts."
  type        = string
}

variable "signin" {
  description = "How people sign in: \"cognito\" (accounts you add with `vmax-aws add-user`) or \"google\" (their Google Workspace accounts; needs google_client_id and google_client_secret)."
  type        = string
  default     = "cognito"
  validation {
    condition     = contains(["cognito", "google"], var.signin)
    error_message = "signin must be \"cognito\" or \"google\"."
  }
}

variable "mfa" {
  description = "Authenticator-app sign-in for Cognito accounts: \"ON\" (everyone), \"OPTIONAL\" or \"OFF\"."
  type        = string
  default     = "ON"
  validation {
    condition     = contains(["ON", "OPTIONAL", "OFF"], var.mfa)
    error_message = "mfa must be ON, OPTIONAL or OFF."
  }
}

variable "google_client_id" {
  description = "With signin = \"google\": OAuth client ID from Google Cloud (Web application, Internal). See docs/aws.md."
  type        = string
  default     = ""
}

variable "google_client_secret" {
  description = "With signin = \"google\": the OAuth client's secret."
  type        = string
  sensitive   = true
  default     = ""
}

variable "require_hd" {
  description = "Also require Google's hosted-domain claim. Leave false when the Google OAuth app is Internal (which already limits sign-in to your Workspace)."
  type        = bool
  default     = false
}

variable "vmax_version" {
  description = "V-max version to run (its release tag is vmax_release_tag_prefix + this, e.g. v0.13.0)."
  type        = string
  default     = "0.16.0"
}

variable "vmax_release_tag_prefix" {
  description = "Prefix of V-max release tags (v0.13.0). Old AWS-only pre-releases used \"cloud-v\"."
  type        = string
  default     = "v"
}

variable "vmax_release_repo" {
  description = "GitHub repository that publishes V-max releases."
  type        = string
  default     = "nemakir92/vmax"
}

variable "instance_type" {
  description = "Server size. Graviton (…g) types are cheapest; m7g.8xlarge = 32 vCPU / 128 GB, enough for about 100 people at once."
  type        = string
  default     = "m7g.8xlarge"
}

variable "data_volume_gb" {
  description = "Disk for everyone's workspaces and the database (GB)."
  type        = number
  default     = 500
}

variable "disk_per_person_gb" {
  description = "Disk limit per person (GB)."
  type        = number
  default     = 20
}

variable "memory_per_person_mb" {
  description = "Memory limit per person's sandbox (MiB)."
  type        = number
  default     = 4096
}

variable "idle_stop_minutes" {
  description = "Stop the server after this many minutes with nobody using it. 0 = never stop by itself."
  type        = number
  default     = 30
}

variable "monthly_budget_usd" {
  description = "Email alerts when this month's AWS bill reaches 80% (actual) or 100% (forecast) of this. Model API costs are separate."
  type        = number
  default     = 200
}

variable "backup_days" {
  description = "How many daily disk snapshots to keep."
  type        = number
  default     = 14
}

variable "enable_waf" {
  description = "Put an AWS web firewall (rate limit + known-bad IPs) in front. About $7/month."
  type        = bool
  default     = true
}

variable "extra_packages" {
  description = "Extra Ubuntu packages to install for people's sessions (e.g. [\"golang-go\", \"openjdk-21-jdk-headless\"])."
  type        = list(string)
  default     = []
}

variable "protect_instance" {
  description = "Refuse `terraform destroy` of the server and its data disk until set to false."
  type        = bool
  default     = true
}
