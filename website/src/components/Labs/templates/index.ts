import type { CloudId, LabsTemplate, ServiceId } from "../types";
import * as objectStorage from "./object-storage";
import * as secrets from "./secrets";
import * as vpc from "./vpc";
import * as logging from "./logging";
import * as serverless from "./serverless-computing";
import * as vms from "./virtual-machines";
import { OCI_SERVICE_EXAMPLES } from "./oci-services";

/** One cloud's variant of an example, before it's turned into a LabsTemplate. */
export interface ExampleSource {
  example: string;
  title?: string;
  description: string;
  code: string;
}

export const CLOUDS: { id: CloudId; label: string }[] = [
  { id: "aws", label: "AWS" },
  { id: "azure", label: "Azure" },
  { id: "gcp", label: "Google Cloud" },
  { id: "oci", label: "OCI" },
];

/** The services the playground covers, with the product that implements each on every cloud. */
type Products = Record<CloudId, string>;
export const SERVICES: { id: ServiceId; label: string; products: Products }[] = [
  { id: "object-storage", label: "Object Storage", products: { aws: "Amazon S3", azure: "Azure Blob Storage", gcp: "Cloud Storage", oci: "OCI Object Storage" } },
  { id: "secrets", label: "Secret Management", products: { aws: "AWS Secrets Manager", azure: "Azure Key Vault", gcp: "Secret Manager", oci: "OCI Vault" } },
  { id: "vpc", label: "Virtual Private Cloud", products: { aws: "Amazon VPC", azure: "Azure Virtual Network", gcp: "VPC network", oci: "OCI Virtual Cloud Network" } },
  { id: "logging", label: "Logging", products: { aws: "CloudTrail & CloudWatch Logs", azure: "Azure Monitor", gcp: "Cloud Logging", oci: "OCI Logging" } },
  { id: "serverless-computing", label: "Serverless Computing", products: { aws: "AWS Lambda", azure: "Azure Functions", gcp: "Cloud Run functions", oci: "OCI Functions" } },
  { id: "virtual-machines", label: "Virtual Machines", products: { aws: "Amazon EC2", azure: "Azure Virtual Machines", gcp: "Compute Engine", oci: "OCI Compute" } },
];

/**
 * Every supported service and cloud pair has the three hardening levels, so switching cloud or
 * service keeps the same level. Some services add scenarios; the CCC integration
 * fixtures ("fixture") are added at build time by src/plugin/labs.
 */
export const EXAMPLES: { id: string; title: string; group: "level" | "scenario" }[] = [
  { id: "basic", title: "Basic", group: "level" },
  { id: "intermediate", title: "Intermediate", group: "level" },
  { id: "hardened", title: "Hardened", group: "level" },
  { id: "public", title: "Public website (anti-pattern)", group: "scenario" },
  { id: "replicated", title: "Cross-region replication", group: "scenario" },
  { id: "datalake", title: "Data lake (several buckets)", group: "scenario" },
  { id: "fixture", title: "CCC integration fixture", group: "scenario" },
];

type CloudExamples = Record<CloudId, ExampleSource[]>;
const asCloud = (m: { EXAMPLES: ExampleSource[] }[], oci: ExampleSource[]): CloudExamples => ({
  aws: m[0].EXAMPLES, azure: m[1].EXAMPLES, gcp: m[2].EXAMPLES, oci,
});

const SOURCES: Record<ServiceId, CloudExamples> = {
  "object-storage": asCloud([objectStorage.aws, objectStorage.azure, objectStorage.gcp], objectStorage.oci.EXAMPLES),
  secrets: asCloud([secrets.aws, secrets.azure, secrets.gcp], OCI_SERVICE_EXAMPLES.secrets),
  vpc: asCloud([vpc.aws, vpc.azure, vpc.gcp], OCI_SERVICE_EXAMPLES.vpc),
  logging: asCloud([logging.aws, logging.azure, logging.gcp], OCI_SERVICE_EXAMPLES.logging),
  "serverless-computing": asCloud([serverless.aws, serverless.azure, serverless.gcp], OCI_SERVICE_EXAMPLES["serverless-computing"]),
  "virtual-machines": asCloud([vms.aws, vms.azure, vms.gcp], OCI_SERVICE_EXAMPLES["virtual-machines"]),
};

export const exampleTitle = (id: string) => EXAMPLES.find((e) => e.id === id)?.title ?? id;

export const BUILT_IN_TEMPLATES: LabsTemplate[] = SERVICES.flatMap(({ id: service }) =>
  CLOUDS.flatMap(({ id: cloud }) =>
    SOURCES[service][cloud].map((s) => ({
      id: `${service}/${cloud}-${s.example}`,
      service,
      cloud,
      example: s.example,
      title: s.title ?? exampleTitle(s.example),
      description: s.description,
      code: s.code,
    })),
  ),
);
