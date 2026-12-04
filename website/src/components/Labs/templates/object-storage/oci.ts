import type { ExampleSource } from "..";

function bucketExample(settings: string, variables = ""): string {
  return `terraform {
  required_providers {
    oci = { source = "oracle/oci" }
  }
}

variable "compartment_id" {
  type = string
}

variable "namespace" {
  type = string
}
${variables}
provider "oci" {
  region = "us-phoenix-1"
}

resource "oci_objectstorage_bucket" "data" {
  compartment_id = var.compartment_id
  namespace      = var.namespace
  name           = "ccc-labs-data"${settings}
}
`;
}

const versionedPrivateBucket = `
  access_type    = "NoPublicAccess"
  versioning     = "Enabled"`;

function loggingExample(category: "read" | "write"): string {
  return `
resource "oci_logging_log" "${category}" {
  display_name = "ccc-labs-data-${category}"
  log_group_id = oci_logging_log_group.data.id
  log_type     = "SERVICE"
  is_enabled   = true

  configuration {
    compartment_id = var.compartment_id

    source {
      source_type = "OCISERVICE"
      service     = "objectstorage"
      category    = "${category}"
      resource    = oci_objectstorage_bucket.data.name
    }
  }
}
`;
}

export const EXAMPLES: ExampleSource[] = [
  {
    example: "basic",
    description: "An OCI bucket using the service defaults for private access, encryption, and disabled versioning.",
    code: bucketExample(""),
  },
  {
    example: "intermediate",
    description: "An explicitly private bucket with object versioning enabled and Oracle-managed encryption.",
    code: bucketExample(versionedPrivateBucket),
  },
  {
    example: "hardened",
    description: "A private, versioned bucket with a customer-managed Vault key and Object Storage read and write logs. Supply the key OCID and grant Object Storage permission to use it before deploying.",
    code: bucketExample(
      `${versionedPrivateBucket}
  kms_key_id     = var.kms_key_id`,
      `
variable "kms_key_id" {
  type        = string
  description = "OCID of an existing customer-managed OCI Vault key."
}
`,
    ) + `
resource "oci_logging_log_group" "data" {
  compartment_id = var.compartment_id
  display_name   = "ccc-labs-object-storage"
}

` + loggingExample("read") + loggingExample("write"),
  },
];
