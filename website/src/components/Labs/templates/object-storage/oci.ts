import type { ExampleSource } from "..";

function configuration(variables = ""): string {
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
`;
}

function bucket(resource: string, name: string, settings = ""): string {
  return `
resource "oci_objectstorage_bucket" "${resource}" {
  compartment_id = var.compartment_id
  namespace      = var.namespace
  name           = "${name}"${settings}
}
`;
}

const privateBucket = `
  access_type    = "NoPublicAccess"`;
const versionedPrivateBucket = `${privateBucket}
  versioning     = "Enabled"`;
const keyVariable = `
variable "kms_key_id" {
  type        = string
  description = "OCID of an existing customer-managed OCI Vault key."
}
`;

const logGroup = `
resource "oci_logging_log_group" "data" {
  compartment_id = var.compartment_id
  display_name   = "ccc-labs-object-storage"
}
`;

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
    code: configuration() + bucket("data", "ccc-labs-data"),
  },
  {
    example: "intermediate",
    description: "An explicitly private bucket with object versioning enabled and Oracle-managed encryption.",
    code: configuration() + bucket("data", "ccc-labs-data", versionedPrivateBucket),
  },
  {
    example: "hardened",
    description: "A private, versioned bucket with a customer-managed Vault key and Object Storage read and write logs. Supply the key OCID and grant Object Storage permission to use it before deploying.",
    code: configuration(keyVariable) + bucket("data", "ccc-labs-data", `${versionedPrivateBucket}
  kms_key_id     = var.kms_key_id`) + logGroup + loggingExample("read") + loggingExample("write"),
  },
  {
    example: "public",
    description: "A deliberately public bucket serving a sample HTML object by its direct URL. Select a restricted data classification to see the public-access failures.",
    code: configuration() + bucket("site", "ccc-labs-public-site", `
  access_type    = "ObjectReadWithoutList"
  versioning     = "Disabled"`) + `
resource "oci_objectstorage_object" "index" {
  namespace    = var.namespace
  bucket       = oci_objectstorage_bucket.site.name
  object       = "index.html"
  content      = "<!doctype html><title>CCC lab</title><p>Public sample page</p>"
  content_type = "text/html"
}
`,
  },
  {
    example: "replicated",
    description: "Replicates new objects from Phoenix to a private Ashburn bucket. Compare the destination with the trusted-region list. Applying the example requires OCI replication permissions.",
    code: configuration() + `
provider "oci" {
  alias  = "replica"
  region = "us-ashburn-1"
}
` + bucket("source", "ccc-labs-source", versionedPrivateBucket)
      + bucket("destination", "ccc-labs-replica", `${privateBucket}
  provider       = oci.replica
  versioning     = "Disabled"`) + `
resource "oci_objectstorage_replication_policy" "copy" {
  namespace               = var.namespace
  bucket                  = oci_objectstorage_bucket.source.name
  name                    = "phoenix-to-ashburn"
  destination_bucket_name = oci_objectstorage_bucket.destination.name
  destination_region_name = "us-ashburn-1"
}
`,
  },
  {
    example: "datalake",
    description: "Three private buckets with different controls for raw, curated, and archive data. Use the bucket picker to compare versioning, Vault key evidence, and lifecycle policy.",
    code: configuration(keyVariable) + bucket("raw", "ccc-labs-raw", versionedPrivateBucket)
      + bucket("curated", "ccc-labs-curated", `${versionedPrivateBucket}
  kms_key_id     = var.kms_key_id`)
      + bucket("archive", "ccc-labs-archive", `${privateBucket}
  versioning     = "Disabled"`) + `
resource "oci_objectstorage_object_lifecycle_policy" "archive" {
  namespace = var.namespace
  bucket    = oci_objectstorage_bucket.archive.name

  rules {
    name        = "archive-after-90-days"
    action      = "ARCHIVE"
    is_enabled  = true
    target      = "objects"
    time_amount = 90
    time_unit   = "DAYS"
  }
}
`,
  },
  {
    example: "fixture",
    title: "OCI Terraform test fixture",
    description: "A private, versioned bucket with one sample object and read and write logs for sandbox testing. The playground evaluates its Terraform without running behavioural tests.",
    code: configuration() + bucket("data", "ccc-labs-fixture", versionedPrivateBucket) + `
resource "oci_objectstorage_object" "sample" {
  namespace    = var.namespace
  bucket       = oci_objectstorage_bucket.data.name
  object       = "ccc-fixture.txt"
  content      = "Disposable CCC Object Storage test data."
  content_type = "text/plain"
}

` + logGroup + loggingExample("read") + loggingExample("write"),
  },
];
