import type { HclBlock, HclValue } from "../hcl/parser";
import { subBlocks, type TfModel, type TfResource } from "../terraform/model";
import type { Evidence } from "../types";
import { fail, isTrusted, ruleFactories, warn, type BaseBucket, type BaseView, type ProviderRules } from "./common";

export const ociRules = ruleFactories<BaseBucket, BaseView<BaseBucket>>();
export const review = (message: string, line?: number): Evidence => ({ status: "manual", message, line });
export const manual = (message: string) => ociRules.template(() => review(message));

export function ociProvider(
  noun: ProviderRules["noun"],
  primaryResourceTypes: string[],
  rules: ProviderRules["rules"],
): ProviderRules {
  return {
    id: "oci",
    label: "OCI",
    prefix: "oci_",
    primaryResourceTypes,
    noun,
    build: (model, settings) => ({
      model,
      settings,
      buckets: primaryResourceTypes.flatMap((type) => model.ofType(type).map((res) => ({ res }))),
    }),
    rules,
  };
}

export function linkedResource(model: TfModel, input: HclValue | undefined, type: string): TfResource | undefined {
  const value = model.resolve(input);
  if (value?.t !== "ref") return undefined;
  return model.ofType(type).find((resource) => value.path === `${resource.address}.id`);
}

export function serviceLog(model: TfModel, resource: TfResource, service: string, category: string): HclBlock | undefined {
  return model.ofType("oci_logging_log").find(({ block }) =>
    model.bool(block.attrs.is_enabled?.value) === true && model.str(block.attrs.log_type?.value) === "SERVICE"
    && subBlocks(block, "configuration").some((configuration) => subBlocks(configuration, "source").some((source) =>
      model.str(source.attrs.source_type?.value) === "OCISERVICE"
      && model.str(source.attrs.service?.value) === service
      && model.str(source.attrs.category?.value) === category
      && linkedResource(model, source.attrs.resource?.value, resource.type) === resource,
    )),
  )?.block;
}

const location = ociRules.bucket(({ res }, { model, settings }) => {
  const reference = model.resolve(res.block.attrs.provider?.value);
  const alias = reference?.t === "ref" ? /^oci\.([\w-]+)$/.exec(reference.path)?.[1] : undefined;
  const provider = !res.block.attrs.provider || alias
    ? model.providers.find((block) => block.labels[0] === "oci" && (alias ? model.str(block.attrs.alias?.value) === alias : !block.attrs.alias))
    : undefined;
  const region = model.str(provider?.attrs.region?.value);
  const line = provider?.attrs.region?.line ?? res.block.line;
  if (!region) return warn(`The OCI provider region for ${res.address} is unresolved.`, line);
  if (!isTrusted(region, settings)) return fail(`The OCI provider region ${region} is outside the trusted regions.`, line);
  return warn(`The OCI provider region ${region} is trusted. Verify the effective deployed region and any applicable availability-domain restrictions.`, line);
});

/** Standard Core evidence paths. Each service can refine what its Terraform can show. */
export const ociCoreRules: ProviderRules["rules"] = {
  "CCC.Core.CN01.AR01": manual("Inspect TLS versions and handshakes at the OCI service, gateway and customer-managed endpoints in scope."),
  "CCC.Core.CN01.AR02": manual("Identify any exposed SSH listener and verify SSHv2 on the deployed endpoint."),
  "CCC.Core.CN01.AR03": manual("Verify that each deployed endpoint rejects cleartext requests or redirects them to the secure endpoint."),
  "CCC.Core.CN01.AR07": manual("Inspect effective OCI listener rules and verify the service and protocol actually used on exposed ports."),
  "CCC.Core.CN01.AR08": manual("Verify client and server certificate authentication on every connection path requiring mTLS."),
  "CCC.Core.CN02.AR01": manual("Review encryption at rest for the configured OCI storage and data destinations, including any customer-managed components."),
  "CCC.Core.CN03.AR01": manual("Review OCI identity-domain policies and verify MFA on console changes."),
  "CCC.Core.CN03.AR02": manual("Review OCI IAM credentials and network sources and verify the API rejects changes from outside the trust perimeter."),
  "CCC.Core.CN03.AR03": manual("Review OCI identity-domain policies and verify MFA on console reads."),
  "CCC.Core.CN03.AR04": manual("Review OCI IAM credentials and network sources and verify the API rejects reads from outside the trust perimeter."),
  "CCC.Core.CN04.AR01": manual("Inspect OCI Audit records for administration attempts and confirm that identity, time and outcome are captured."),
  "CCC.Core.CN04.AR02": manual("Verify deployed service or workload logs record data changes with identity, time and outcome."),
  "CCC.Core.CN04.AR03": manual("Verify deployed service or workload logs record reads with identity, time and outcome."),
  "CCC.Core.CN05.AR01": manual("Verify that effective OCI IAM and workload policies deny unauthorized data changes."),
  "CCC.Core.CN05.AR02": manual("Verify that effective OCI IAM and workload policies deny unauthorized administration."),
  "CCC.Core.CN05.AR03": manual("Review effective OCI cross-tenancy policies and confirm that only approved external origins can administer the resource."),
  "CCC.Core.CN05.AR04": manual("Verify unauthorized data reads are refused from outside the defined OCI trust perimeter."),
  "CCC.Core.CN05.AR05": manual("Verify whether responses at the deployed endpoint reveal that the resource exists to callers outside the trust perimeter."),
  "CCC.Core.CN05.AR06": manual("Review effective OCI policies and verify unauthorized requests are refused across the available access paths."),
  "CCC.Core.CN06.AR01": location,
  "CCC.Core.CN06.AR02": manual("Inspect deployed child resources and compare their regions and availability domains with the organization’s allowlist."),
  "CCC.Core.CN07.AR01": manual("Verify that OCI or workload enumeration detections notify a monitored destination with actor, time and activity."),
  "CCC.Core.CN07.AR02": manual("Verify that OCI or workload enumeration detections log actor, time and activity."),
  "CCC.Core.CN08.AR01": manual("Verify that OCI copies are physically separate, complete and recoverable, including through a recovery exercise."),
  "CCC.Core.CN08.AR02": manual("Review the deployed service’s replica locations, health and synchronization status."),
  "CCC.Core.CN09.AR01": manual("Review the effective IAM access boundary between OCI Audit or Logging records and the resources they describe."),
  "CCC.Core.CN09.AR02": manual("Verify the runtime effect of attempting to disable logging while leaving the OCI resource active."),
  "CCC.Core.CN09.AR03": manual("Verify the runtime effect and monitored event when log routing is changed."),
  "CCC.Core.CN10.AR01": manual("Inspect effective OCI replication, export and copy destinations and verify that unapproved destinations are refused."),
  "CCC.Core.CN11.AR01": manual("Verify OCI Vault key algorithms against approved cryptographic standards."),
  "CCC.Core.CN11.AR02": manual("Compare OCI Vault issuance and rotation history against the 180-day limit."),
  "CCC.Core.CN11.AR03": manual("Verify the actual encryption key for each data store and copy is customer-managed."),
  "CCC.Core.CN11.AR04": manual("Review effective OCI Vault key permissions for authorized personnel and services."),
  "CCC.Core.CN11.AR05": manual("Compare OCI Vault issuance and rotation history against the 365-day limit."),
  "CCC.Core.CN11.AR06": manual("Compare OCI Vault issuance and rotation history against the 90-day limit."),
};
