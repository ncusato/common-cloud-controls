import type { ServiceId } from "../types";
import type { ProviderRules } from "./common";
import * as objectStorage from "./object-storage";
import * as secrets from "./secrets";
import * as vpc from "./vpc";
import * as logging from "./logging";
import * as serverless from "./serverless-computing";
import * as vms from "./virtual-machines";
import { OCI_SERVICE_RULES } from "./oci-services";

type CloudRules = { aws: unknown; azure: unknown; gcp: unknown };
const all = (m: CloudRules) => [m.aws, m.azure, m.gcp] as ProviderRules[];

/**
 * Rule sets for every service, one per cloud. A template is checked by each of its
 * service's rule sets whose resources it declares.
 */
export const SERVICE_RULES: Record<ServiceId, ProviderRules[]> = {
  "object-storage": [...all(objectStorage), objectStorage.oci],
  secrets: [...all(secrets), OCI_SERVICE_RULES.secrets],
  vpc: [...all(vpc), OCI_SERVICE_RULES.vpc],
  logging: [...all(logging), OCI_SERVICE_RULES.logging],
  "serverless-computing": [...all(serverless), OCI_SERVICE_RULES["serverless-computing"]],
  "virtual-machines": [...all(vms), OCI_SERVICE_RULES["virtual-machines"]],
};
