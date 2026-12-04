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
    description: "A private, versioned bucket configured to use a customer-managed Vault key. Supply the key OCID and grant Object Storage permission to use it before deploying.",
    code: bucketExample(
      `${versionedPrivateBucket}
  kms_key_id     = var.kms_key_id`,
      `
variable "kms_key_id" {
  type        = string
  description = "OCID of an existing customer-managed OCI Vault key."
}
`,
    ),
  },
];
