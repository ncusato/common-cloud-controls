import { subBlocks, type TfResource } from "../terraform/model";
import type { ServiceId } from "../types";
import { fail, isTrusted, warn, type BaseBucket, type BaseView, type ProviderRules } from "./common";
import { linkedResource, manual, ociCoreRules, ociProvider, ociRules, review, serviceLog } from "./oci-common";

const { bucket } = ociRules;
type View = BaseView<BaseBucket>;

const secretRotation = bucket(({ res }, { model, settings }) => {
  const rotation = subBlocks(res.block, "rotation_config")[0];
  const enabled = model.bool(rotation?.attrs.is_scheduled_rotation_enabled?.value);
  const duration = model.str(rotation?.attrs.rotation_interval?.value);
  const days = /^P([1-9]\d*)D$/.exec(duration ?? "");
  if (enabled === false) return fail("Scheduled OCI Vault rotation is explicitly disabled.", rotation.line);
  if (enabled && days && Number(days[1]) > settings.maxSecretRotationDays) {
    return fail(`The declared Vault rotation interval exceeds the ${settings.maxSecretRotationDays}-day limit.`, rotation.line);
  }
  const expiry = subBlocks(res.block, "secret_rules").find((rule) =>
    model.str(rule.attrs.rule_type?.value) === "SECRET_EXPIRY_RULE"
    && model.bool(rule.attrs.is_secret_content_retrieval_blocked_on_expiry?.value) === true,
  );
  if (enabled) return warn("Scheduled Vault rotation is declared. Verify the effective interval and that an outdated version is refused.", rotation.line);
  if (expiry) return warn("A secret expiry rule blocks expired content. Verify scheduled rotation and denial of outdated versions.", expiry.line);
  return review("Verify the effective rotation schedule and denial of outdated versions in OCI Vault.");
});

const secretReplication = bucket(({ res }, { model, settings }) => {
  const replicas = subBlocks(res.block, "replication_config").flatMap((config) => subBlocks(config, "replication_targets"));
  for (const replica of replicas) {
    const region = model.str(replica.attrs.target_region?.value);
    if (region && !isTrusted(region, settings)) return fail(`The Vault replica region ${region} is outside the trusted regions.`, replica.line);
  }
  return replicas.length
    ? warn("Verify the declared replica regions and denial of secret retrieval from unapproved regions.", replicas[0].line)
    : review("Inspect effective OCI Vault replication and IAM network sources, then verify denial from an unapproved region.");
});

function subnetsOf(vcn: TfResource, { model }: View) {
  return model.ofType("oci_core_subnet").filter(({ block }) => linkedResource(model, block.attrs.vcn_id?.value, "oci_core_vcn") === vcn);
}

const vnicDefaults = bucket(({ res }, t) => {
  const subnets = subnetsOf(res, t);
  if (!subnets.length) return review("Inspect the VCN’s deployed subnets and the effective public VNIC IP defaults.");
  const publicSubnet = subnets.find(({ block }) => {
    const flag = block.attrs.prohibit_public_ip_on_vnic;
    return !flag || t.model.resolve(flag.value)?.t === "null" || t.model.bool(flag.value) === false;
  });
  if (publicSubnet) return fail(`${publicSubnet.address} permits public IP assignment; OCI defaults to a public IP for a primary VNIC in a public subnet unless overridden.`, publicSubnet.block.line);
  const unknown = subnets.find(({ block }) => t.model.bool(block.attrs.prohibit_public_ip_on_vnic?.value) !== true);
  if (unknown) return warn(`Public VNIC IP assignment is unresolved for ${unknown.address}.`, unknown.block.line);
  return warn("The declared subnets prohibit public VNIC IPs. Verify defaults in any public subnet outside the template.", res.block.line);
});

const flowLogs = bucket(({ res }, t) => {
  const networkLog = serviceLog(t.model, res, "flowlogs", "all");
  const subnets = subnetsOf(res, t);
  const loggedSubnets = subnets.filter((subnet) => serviceLog(t.model, subnet, "flowlogs", "all"));
  if (networkLog || loggedSubnets.length) {
    const coverage = networkLog ? "An enabled flow log targets this VCN." : `${loggedSubnets.length}/${subnets.length} declared subnets have a linked, enabled flow log.`;
    return warn(`${coverage} Verify interface coverage, capture filters, sampling and event delivery.`, networkLog?.line ?? loggedSubnets[0].block.line);
  }
  return review("Check the deployed VCN, subnets, capture filter and flow log delivery. No enabled linked flow log is visible here.");
});

function archiveFor(log: TfResource, { model }: View) {
  for (const { block } of model.ofType("oci_sch_service_connector")) {
    if (model.str(block.attrs.state?.value) === "INACTIVE") continue;
    const source = subBlocks(block, "source")[0];
    if (!source || model.str(source.attrs.kind?.value) !== "logging") continue;
    const group = linkedResource(model, log.block.attrs.log_group_id?.value, "oci_logging_log_group");
    const selected = subBlocks(source, "log_sources").some((entry) =>
      linkedResource(model, entry.attrs.log_id?.value, "oci_logging_log") === log
      || (!entry.attrs.log_id && group && linkedResource(model, entry.attrs.log_group_id?.value, "oci_logging_log_group") === group),
    );
    const target = subBlocks(block, "target")[0];
    if (!selected || !target || model.str(target.attrs.kind?.value) !== "objectStorage") continue;
    const destination = model.resolve(target.attrs.bucket?.value);
    const archive = model.ofType("oci_objectstorage_bucket").find((candidate) =>
      destination?.t === "ref" && destination.path === `${candidate.address}.name`,
    );
    if (archive) return archive;
  }
  return undefined;
}

const logRetention = bucket(({ res }, t) => {
  const attr = res.block.attrs.retention_duration;
  const searchableDays = t.model.num(attr?.value);
  const minimum = t.settings.minLogRetentionDays;
  if (searchableDays !== undefined && searchableDays >= minimum) {
    return warn(`OCI Logging declares ${searchableDays} days of searchable retention. Verify actual retention and disposal against policy.`, attr.line);
  }
  const archive = archiveFor(res, t);
  const retention = archive && subBlocks(archive.block, "retention_rules").flatMap((rule) => subBlocks(rule, "duration")).find((duration) => {
    const count = t.model.num(duration.attrs.time_amount?.value);
    const unit = t.model.str(duration.attrs.time_unit?.value);
    return count !== undefined && (unit === "DAYS" ? count >= minimum : unit === "YEARS" && count * 365 >= minimum);
  });
  if (retention) return warn(`The linked archive declares at least ${minimum} days of object retention. Verify ingestion and disposal separately; archived objects do not extend the OCI Logging search window.`, retention.line);
  if (searchableDays !== undefined) return fail(`The declared ${searchableDays}-day search window is below the configured ${minimum}-day minimum, with no linked archive meeting it.`, attr.line);
  return warn("Searchable log retention is omitted or unresolved. Verify the effective value and any archive.", attr?.line ?? res.block.line);
});

const logBucketAccess = bucket(({ res }, t) => {
  const archive = archiveFor(res, t);
  if (!archive) return review("Identify the deployed log archive bucket and verify that its effective policies deny public access.");
  const access = archive.block.attrs.access_type;
  const mode = t.model.str(access?.value);
  if (mode === "ObjectRead" || mode === "ObjectReadWithoutList") return fail("The linked log archive allows anonymous reads.", access.line);
  return warn(
    mode === "NoPublicAccess" ? "The linked archive explicitly declares NoPublicAccess. Verify effective IAM and delegated access." : "The archive does not explicitly establish private access in this template. Verify its bucket access type and policies.",
    access?.line ?? archive.block.line,
  );
});

const logLock = bucket(({ res }, t) => {
  const archive = archiveFor(res, t);
  const retention = archive && subBlocks(archive.block, "retention_rules")[0];
  return retention
    ? warn("The linked log archive declares retention. Confirm that the rule is active and that premature changes are denied.", retention.line)
    : review("Locate the deployed archive and verify that its retention policy prevents premature modification or deletion.");
});

function functionDeployments(fn: TfResource, { model }: View) {
  return model.ofType("oci_apigateway_deployment").flatMap(({ block }) => subBlocks(block, "specification").flatMap((spec) => {
    const usesFunction = subBlocks(spec, "routes").some((route) => subBlocks(route, "backend").some((backend) =>
      model.str(backend.attrs.type?.value) === "ORACLE_FUNCTIONS_BACKEND"
      && linkedResource(model, backend.attrs.function_id?.value, "oci_functions_function") === fn,
    ));
    return usesFunction ? [{ block, spec }] : [];
  }));
}

const privateInvocation = bucket(({ res }, t) => {
  const routes = functionDeployments(res, t);
  const gateways = routes.map(({ block }) => linkedResource(t.model, block.attrs.gateway_id?.value, "oci_apigateway_gateway"));
  const publicGateway = gateways.find((gateway) => t.model.str(gateway?.block.attrs.endpoint_type?.value) === "PUBLIC");
  if (publicGateway) return warn("A public gateway exposes a route to the function. Verify its effective authorization and network-source restrictions.", publicGateway.block.line);
  if (gateways.length && gateways.every((gateway) => t.model.str(gateway?.block.attrs.endpoint_type?.value) === "PRIVATE")) {
    return warn("The matched API Gateway routes are private. Verify that effective IAM also restricts the direct Functions invoke endpoint.", gateways[0]?.block.line);
  }
  return review("Verify invocation through OCI IAM and every gateway. A private application subnet alone does not make the direct invoke endpoint private.");
});

const invocationLimit = bucket(({ res }, t) => {
  const routes = functionDeployments(res, t);
  for (const { spec } of routes) {
    const policy = subBlocks(spec, "request_policies")[0];
    const limit = policy && subBlocks(policy, "rate_limiting")[0];
    const rate = t.model.num(limit?.attrs.rate_in_requests_per_second?.value);
    if (limit && rate && t.model.str(limit.attrs.rate_key?.value) === "CLIENT_IP") {
      return warn(`A matching gateway declares ${rate} requests per second per client IP. Verify all invocation routes and identity behavior under the approved limit.`, limit.line);
    }
  }
  return review("Verify invocation limits for the same caller on all routes, including any direct invocation path. No matching per-client IP gateway limit was found.");
});

const bootEncryption = bucket(({ res }, { model }) => {
  const source = subBlocks(res.block, "source_details")[0];
  if (model.str(source?.attrs.source_type?.value) !== "image") return review("Verify boot and attached volumes in OCI Block Volume and review any other data stores on the deployed instance.");
  return warn("OCI encrypts the managed boot volume at rest. Verify separately that all attached storage and application data are encrypted.", source.line);
});

const bootCustomerKey = bucket(({ res }, { model }) => {
  const source = subBlocks(res.block, "source_details")[0];
  if (!source || model.str(source.attrs.source_type?.value) !== "image") return review("Inspect the customer-managed keys assigned to the deployed boot and attached volumes.");
  const key = source.attrs.kms_key_id;
  const value = model.resolve(key?.value);
  if (!key || value?.t === "null" || model.str(value) === "") return fail("The image-backed boot volume does not select a customer-managed key and uses Oracle-managed encryption by default.", source.line);
  return warn("The boot volume declares a Vault key expression. Verify the resolved key and keys for all attached storage.", key.line);
});

const instancePublicPath = bucket(({ res }, { model }) => {
  const vnic = subBlocks(res.block, "create_vnic_details")[0];
  const publicIp = model.bool(vnic?.attrs.assign_public_ip?.value);
  const subnet = linkedResource(model, vnic?.attrs.subnet_id?.value, "oci_core_subnet");
  if (publicIp === false || model.bool(subnet?.block.attrs.prohibit_public_ip_on_vnic?.value) === true) {
    return warn("The primary VNIC is configured without a public IP. Verify all access paths, including secondary VNICs and public load balancers.", vnic?.line ?? res.block.line);
  }
  if (publicIp === true) return warn("A public IP is explicitly requested. Verify whether any listener responds to callers outside the trust perimeter.", vnic.line);
  return review("Verify effective public IP assignment, network rules, front ends and deployed listeners.");
});

export const OCI_SERVICE_RULES: Record<Exclude<ServiceId, "object-storage">, ProviderRules> = {
  secrets: ociProvider({ one: "secret", many: "secrets" }, ["oci_vault_secret"], {
    "CCC.SecMgmt.CN01.AR01": secretRotation,
    "CCC.SecMgmt.CN02.AR01": secretReplication,
  }),
  vpc: ociProvider({ one: "VCN", many: "VCNs" }, ["oci_core_vcn"], {
    ...ociCoreRules,
    "CCC.VPC.CN01.AR01": manual("Review the OCI tenancy or compartment bootstrap process and inventory a newly provisioned environment. A declared VCN does not establish what OCI creates automatically."),
    "CCC.VPC.CN02.AR01": vnicDefaults,
    "CCC.VPC.CN03.AR01": manual("Review the deployed peering inventory, approved peer identities and OCI IAM policies, then verify the effective denial of unapproved peers."),
    "CCC.VPC.CN04.AR01": flowLogs,
  }),
  logging: ociProvider({ one: "log", many: "logs" }, ["oci_logging_log"], {
    ...ociCoreRules,
    "CCC.Logging.CN01.AR01": manual("Verify account bootstrap enables OCI Audit and VCN flow log export to a central destination."),
    "CCC.Logging.CN01.AR02": manual("Verify OCI Compute agent and application log sources and confirm that their events reach the configured central sink."),
    "CCC.Logging.CN02.AR01": logRetention,
    "CCC.Logging.CN02.AR02": manual("Query the deployed log source and its archives at the policy boundary and verify that older events are unavailable."),
    "CCC.Logging.CN03.AR01": logLock,
    "CCC.Logging.CN04.AR01": manual("Verify masking of restricted fields using effective OCI Logging or downstream permissions and a restricted identity."),
    "CCC.Logging.CN05.AR01": logBucketAccess,
    "CCC.Logging.CN05.AR02": logBucketAccess,
    "CCC.Logging.CN06.AR01": manual("Verify that unusual log query activity generates an alert in the configured monitoring destination."),
    "CCC.Logging.CN07.AR01": manual("Verify that OCI Audit events for log configuration changes produce the expected alert."),
  }),
  "serverless-computing": ociProvider({ one: "function", many: "functions" }, ["oci_functions_function"], {
    ...ociCoreRules,
    "CCC.SvlsComp.CN01.AR01": privateInvocation,
    "CCC.SvlsComp.CN02.AR01": invocationLimit,
  }),
  "virtual-machines": ociProvider({ one: "instance", many: "instances" }, ["oci_core_instance"], {
    ...ociCoreRules,
    "CCC.Core.CN02.AR01": bootEncryption,
    "CCC.Core.CN05.AR05": instancePublicPath,
    "CCC.Core.CN11.AR03": bootCustomerKey,
  }),
};
