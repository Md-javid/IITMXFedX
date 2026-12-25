# Identity the platform uses to read Google Cloud. It holds viewer roles only, so that even a compromised platform has
# nothing to write with. Apply this yourself after review. The platform never applies it.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0"
    }
  }
}

variable "platform_project" {
  type        = string
  description = "Project that runs the platform and owns the service account"
}

variable "observed_projects" {
  type        = set(string)
  description = "Projects the platform may read"
}

locals {
  viewer_roles = toset([
    "roles/logging.viewer",
    "roles/monitoring.viewer",
    "roles/cloudasset.viewer",
    "roles/iam.securityReviewer",
  ])
}

resource "google_service_account" "reader" {
  project      = var.platform_project
  account_id   = "incident-reader"
  display_name = "Incident intelligence, read only"
}

resource "google_project_iam_member" "reader" {
  for_each = { for pair in setproduct(var.observed_projects, local.viewer_roles) : "${pair[0]} ${pair[1]}" => pair }

  project = each.value[0]
  role    = each.value[1]
  member  = "serviceAccount:${google_service_account.reader.email}"
}

output "service_account" {
  value       = google_service_account.reader.email
  description = "Attach this to the workload. Do not create a key for it."
}
