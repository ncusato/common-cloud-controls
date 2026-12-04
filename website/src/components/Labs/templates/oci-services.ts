import type { ServiceId } from "../types";
import type { ExampleSource } from "./index";

const setup = `terraform {
  required_providers {
    oci = { source = "oracle/oci" }
  }
}

provider "oci" {
  region = "us-phoenix-1"
}
`;

const variables = (...names: string[]) => names.map((name) => `
variable "${name}" {
  type = string
}
`).join("");

function examples(
  descriptions: [string, string, string],
  terraform: (level: number) => string,
): ExampleSource[] {
  return ["basic", "intermediate", "hardened"].map((example, level) => ({
    example,
    description: descriptions[level],
    code: setup + terraform(level),
  }));
}

const secrets = examples([
  "A Vault secret in an existing vault. Use a disposable value because Terraform can store secret content in state.",
  "A Vault secret with a version expiry rule that blocks retrieval after expiry.",
  "A Vault secret with scheduled rotation through an existing rotation function and a version expiry rule. Verify that consumers accept the rotated value.",
], (level) => variables("compartment_id", "vault_id", "key_id", ...(level === 2 ? ["rotation_function_id"] : [])) + `
variable "secret_content_base64" {
  type      = string
  sensitive = true
}

resource "oci_vault_secret" "workshop" {
  compartment_id = var.compartment_id
  vault_id       = var.vault_id
  key_id         = var.key_id
  secret_name    = "ccc-workshop-secret"

  secret_content {
    content_type = "BASE64"
    content      = var.secret_content_base64
  }
${level >= 1 ? `
  secret_rules {
    rule_type                                    = "SECRET_EXPIRY_RULE"
    secret_version_expiry_interval               = "P30D"
    is_secret_content_retrieval_blocked_on_expiry = true
  }
` : ""}${level >= 2 ? `
  rotation_config {
    is_scheduled_rotation_enabled = true
    rotation_interval             = "P30D"

    target_system_details {
      target_system_type = "FUNCTION"
      function_id        = var.rotation_function_id
    }
  }
` : ""}}
`);

const vcn = `
resource "oci_core_vcn" "workshop" {
  compartment_id = var.compartment_id
  display_name   = "ccc-workshop"
  cidr_blocks    = ["10.42.0.0/16"]
}
`;

const logGroup = `
resource "oci_logging_log_group" "workshop" {
  compartment_id = var.compartment_id
  display_name   = "ccc-workshop"
}
`;

function serviceLog(service: string, category: string, resource: string, retention?: number, parameters = "") {
  return `
resource "oci_logging_log" "workshop" {
  display_name = "ccc-workshop"
  log_group_id = oci_logging_log_group.workshop.id
  log_type     = "SERVICE"
  is_enabled   = true${retention ? `\n  retention_duration = ${retention}` : ""}

  configuration {
    compartment_id = var.compartment_id

    source {
      source_type = "OCISERVICE"
      service     = "${service}"
      category    = "${category}"
      resource    = ${resource}${parameters}
    }
  }
}
`;
}

const network = examples([
  "A VCN and subnet with default VNIC public IP assignment permitted.",
  "A VCN and private subnet that prohibit VNIC public IP assignment.",
  "A private VCN subnet with flow logs. Supply a capture filter and verify that its sampling and coverage meet the control.",
], (level) => variables("compartment_id", ...(level === 2 ? ["capture_filter_id"] : [])) + vcn + `
resource "oci_core_subnet" "workshop" {
  compartment_id           = var.compartment_id
  vcn_id                   = oci_core_vcn.workshop.id
  cidr_block               = "10.42.10.0/24"
  prohibit_public_ip_on_vnic = ${level > 0}
}
` + (level === 2 ? logGroup + serviceLog("flowlogs", "all", "oci_core_subnet.workshop.id", 180, `
      parameters = { capture_filter = var.capture_filter_id }`) : ""));

const logging = examples([
  "An Object Storage service log with 30-day searchable retention for an existing bucket.",
  "An Object Storage service log with 180-day searchable retention, the maximum configured on an OCI Logging log.",
  "A 180-day searchable log and a private, Vault-encrypted archive with a one-year retention rule. Supply Connector Hub permissions and verify ingestion and disposal.",
], (level) => variables("compartment_id", "source_bucket", ...(level === 2 ? ["namespace", "archive_key_id"] : []))
  + logGroup + serviceLog("objectstorage", "write", "var.source_bucket", level === 0 ? 30 : 180) + (level === 2 ? `
resource "oci_objectstorage_bucket" "archive" {
  compartment_id = var.compartment_id
  namespace      = var.namespace
  name           = "ccc-workshop-log-archive"
  access_type    = "NoPublicAccess"
  kms_key_id     = var.archive_key_id

  retention_rules {
    display_name = "one-year-archive"
    duration {
      time_amount = 365
      time_unit   = "DAYS"
    }
  }
}

resource "oci_sch_service_connector" "archive" {
  compartment_id = var.compartment_id
  display_name   = "ccc-workshop-archive"

  source {
    kind = "logging"

    log_sources {
      compartment_id = var.compartment_id
      log_group_id   = oci_logging_log_group.workshop.id
      log_id         = oci_logging_log.workshop.id
    }
  }

  target {
    kind      = "objectStorage"
    namespace = var.namespace
    bucket    = oci_objectstorage_bucket.archive.name
  }
}
` : ""));

const functions = examples([
  "An OCI Function in an existing subnet, with invocation governed by OCI IAM.",
  "An OCI Function behind a private API Gateway. Verify effective OCI IAM on the direct invoke endpoint separately.",
  "A private API Gateway route with a per-IP request limit. Verify rate-limit behavior and restrict direct invocation separately.",
], (level) => variables("compartment_id", "subnet_id", "function_image") + `
resource "oci_functions_application" "workshop" {
  compartment_id = var.compartment_id
  display_name   = "ccc-workshop"
  subnet_ids     = [var.subnet_id]
}

resource "oci_functions_function" "workshop" {
  application_id = oci_functions_application.workshop.id
  display_name   = "ccc-workshop"
  memory_in_mbs  = 128

  source_details {
    source_type = "CONTAINER_IMAGE"
    image       = var.function_image
  }
}
` + (level >= 1 ? `
resource "oci_apigateway_gateway" "workshop" {
  compartment_id = var.compartment_id
  display_name   = "ccc-workshop"
  endpoint_type  = "PRIVATE"
  subnet_id      = var.subnet_id
}

resource "oci_apigateway_deployment" "workshop" {
  compartment_id = var.compartment_id
  gateway_id     = oci_apigateway_gateway.workshop.id
  path_prefix    = "/workshop"

  specification {${level === 2 ? `
    request_policies {
      rate_limiting {
        rate_key                    = "CLIENT_IP"
        rate_in_requests_per_second = 10
      }
    }
` : ""}
    routes {
      path    = "/invoke"
      methods = ["POST"]

      backend {
        type        = "ORACLE_FUNCTIONS_BACKEND"
        function_id = oci_functions_function.workshop.id
      }
    }
  }
}
` : ""));

const instances = examples([
  "An OCI Compute instance with an image-backed, Oracle-encrypted boot volume. The subnet determines default public IP assignment.",
  "An OCI Compute instance with public IP assignment disabled and in-transit encryption requested for paravirtualized volume attachments.",
  "An OCI Compute instance with public IP assignment disabled, in-transit volume encryption and a customer-managed key for the boot volume.",
], (level) => variables("compartment_id", "subnet_id", "availability_domain", "image_id", ...(level === 2 ? ["boot_key_id"] : [])) + `
resource "oci_core_instance" "workshop" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  display_name        = "ccc-workshop"
  shape               = "VM.Standard.E4.Flex"${level >= 1 ? "\n  is_pv_encryption_in_transit_enabled = true" : ""}

  shape_config {
    ocpus         = 1
    memory_in_gbs = 8
  }

  create_vnic_details {
    subnet_id = var.subnet_id${level >= 1 ? "\n    assign_public_ip = false" : ""}
  }

  source_details {
    source_type = "image"
    source_id   = var.image_id${level === 2 ? "\n    kms_key_id  = var.boot_key_id" : ""}
  }
}
`);

export const OCI_SERVICE_EXAMPLES: Record<Exclude<ServiceId, "object-storage">, ExampleSource[]> = {
  secrets,
  vpc: network,
  logging,
  "serverless-computing": functions,
  "virtual-machines": instances,
};
