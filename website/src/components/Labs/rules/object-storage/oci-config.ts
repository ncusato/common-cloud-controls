import type { HclBlock, HclValue } from "../../hcl/parser";
import { subBlocks, type TfResource } from "../../terraform/model";
import { fail, isApprovedClass, isTrusted, pass, ruleFactories, warn, type BaseBucket, type BaseView } from "../common";
import type { Evidence } from "../../types";

type View = BaseView<BaseBucket>;
const { bucket, template } = ruleFactories<BaseBucket, View>();

export const verify = (message: string, line?: number): Evidence => ({ status: "manual", message, line });
export const manual = (message: string) => template(() => verify(message));

function namesBucket(value: HclValue | undefined, res: TfResource, { model }: View) {
  const resolved = model.resolve(value);
  const name = model.str(res.block.attrs.name?.value);
  return (resolved?.t === "ref" && resolved.path === `${res.address}.name`)
    || (name !== undefined && model.str(resolved) === name);
}

function related(type: string, res: TfResource, t: View) {
  const namespace = t.model.str(res.block.attrs.namespace?.value);
  return t.model.ofType(type).filter(({ block }) => {
    const resourceNamespace = t.model.str(block.attrs.namespace?.value);
    return (!namespace || !resourceNamespace || namespace === resourceNamespace) && namesBucket(block.attrs.bucket?.value, res, t);
  });
}

function location(res: TfResource, { model, settings }: View): Evidence {
  const provider = model.resolve(res.block.attrs.provider?.value);
  const alias = provider?.t === "ref" ? /^oci\.(\w[\w-]*)$/.exec(provider.path)?.[1] : undefined;
  const configured = !res.block.attrs.provider || alias
    ? model.providers.find((p) => p.labels[0] === "oci" && (alias ? model.str(p.attrs.alias?.value) === alias : !p.attrs.alias))
    : undefined;
  const regionAttr = configured?.attrs.region;
  const region = model.str(regionAttr?.value);
  const line = regionAttr?.line ?? res.block.line;
  if (!region) return warn(`The OCI region for ${res.address} is unresolved.`, line);
  if (!isTrusted(region, settings)) return fail(`${res.address} is configured for ${region}, outside the trusted regions.`, line);
  return warn(`${res.address} declares trusted region ${region}. Confirm the deployed location; Object Storage does not expose an availability-zone setting here.`, line);
}

export const bucketLocation = bucket(({ res }, t) => location(res, t));
export const childLocation = bucket(({ res }, t) => {
  const children = related("oci_objectstorage_object", res, t);
  const results = children.map((child) => location(child, t));
  return results.find((e) => e.status === "fail") ?? results[0]
    ?? verify("No objects are declared for this bucket. Verify the location of deployed child resources.");
});

export const replication = bucket(({ res }, t) => {
  const policies = related("oci_objectstorage_replication_policy", res, t);
  if (!policies.length) return verify("No linked replication policy is declared. Check the deployed bucket and any external replication mechanisms.");
  for (const { block } of policies) {
    const destination = block.attrs.destination_region_name;
    const region = t.model.str(destination?.value);
    if (region && !isTrusted(region, t.settings)) {
      return fail(`The replication destination ${region} is outside the trusted regions.`, destination.line);
    }
  }
  const unknown = policies.find(({ block }) => !t.model.str(block.attrs.destination_region_name?.value));
  if (unknown) return warn("A replication destination region is unresolved.", unknown.block.line);
  return warn("Declared replication destinations are in trusted regions. Verify the effective policies and destination buckets.", policies[0].block.line);
});

function objectLog(category: "read" | "write") {
  return bucket(({ res }, t) => {
    const logs = t.model.ofType("oci_logging_log");
    const log = logs.find(({ block }) =>
      t.model.str(block.attrs.log_type?.value) === "SERVICE"
      && t.model.bool(block.attrs.is_enabled?.value) === true
      && subBlocks(block, "configuration").some((configuration) => subBlocks(configuration, "source").some(
        (source) => t.model.str(source.attrs.source_type?.value) === "OCISERVICE"
          && t.model.str(source.attrs.service?.value) === "objectstorage"
          && t.model.str(source.attrs.category?.value) === category
          && namesBucket(source.attrs.resource?.value, res, t),
      )),
    );
    return log
      ? warn(`An enabled Object Storage ${category} log targets this bucket. Verify that actual events contain client identity, time, and outcome.`, log.block.line)
      : verify(`No enabled Object Storage ${category} log was found for this bucket in the template. Check deployed logging and captured events.`);
  });
}

export const readLog = objectLog("read");
export const writeLog = objectLog("write");

export const retainedObjects = bucket(({ res }, { model }) => {
  const rules = subBlocks(res.block, "retention_rules");
  if (!rules.length) return verify("No inline retention rule is declared. Verify the active bucket retention policy and its scope.");
  const version = model.str(res.block.attrs.versioning?.value);
  if (version === "Enabled") return fail("OCI does not allow active retention rules and enabled versioning on the same bucket.", res.block.attrs.versioning.line);
  return warn("An OCI retention rule is declared. Verify that it is active and that covered objects cannot be deleted or overwritten prematurely.", rules[0].line);
});

export const immutableRetention = bucket(({ res }, { model }) => {
  const rules = subBlocks(res.block, "retention_rules");
  const lock = rules.map((r) => r.attrs.time_rule_locked).find((a) => a && model.resolve(a.value)?.t !== "null");
  if (lock) return warn("A retention rule declares a lock time. Verify the lock has taken effect and policy changes are refused.", lock.line);
  if (rules.length) return warn("Retention rules are declared without a lock time. Verify whether the rules can be modified.", rules[0].line);
  return verify("Review the deployed bucket retention policy and verify that modification is prevented.");
});

// Limit duration parsing to literal Terraform timeadd(timestamp(), ...) expressions.
function expirySeconds(value: HclValue | undefined, { model }: View) {
  const expression = model.resolve(value);
  if (expression?.t !== "call" || expression.name !== "timeadd" || expression.args.length !== 2) return undefined;
  const issued = model.resolve(expression.args[0]);
  const duration = model.str(expression.args[1]);
  if (issued?.t !== "call" || issued.name !== "timestamp" || issued.args.length || !duration || !/^(?:\d+(?:\.\d+)?(?:h|m|s))+$/.test(duration)) return undefined;
  const secondsPerUnit: Record<string, number> = { h: 3600, m: 60, s: 1 };
  return [...duration.matchAll(/(\d+(?:\.\d+)?)(h|m|s)/g)].reduce((seconds, [, amount, unit]) => seconds + Number(amount) * secondsPerUnit[unit], 0);
}

export const linkExpiry = bucket(({ res }, t) => {
  const links = related("oci_objectstorage_preauthrequest", res, t);
  for (const { block } of links) {
    const expires = block.attrs.time_expires;
    const ttl = expirySeconds(expires?.value, t);
    if (ttl !== undefined && (ttl <= 0 || ttl > t.settings.maxPresignedUrlSeconds)) {
      return fail(`A declared link lifetime of ${ttl} seconds is outside the allowed range of 1–${t.settings.maxPresignedUrlSeconds} seconds.`, expires.line);
    }
  }
  return links.length
    ? warn("OCI requires an expiry for each pre-authenticated request. Verify all link lifetimes and enforcement of the organizational maximum across creation paths.", links[0].block.line)
    : verify("Check pre-authenticated request and S3-compatible presigned URL creation paths for enforcement of the organizational expiry limit.");
});

export const linkScope = bucket(({ res }, t) => {
  const links = related("oci_objectstorage_preauthrequest", res, t);
  for (const { block } of links) {
    const access = t.model.str(block.attrs.access_type?.value);
    if (access === "AnyObjectRead" || access === "AnyObjectReadWrite" || access === "ObjectReadWrite") {
      return fail(`The declared pre-authenticated request uses ${access}, exceeding single-object, single-operation scope.`, block.attrs.access_type.line);
    }
  }
  return links.length
    ? warn("Check that each declared link names exactly one object and grants one operation. Effective scoping across all link creation paths still needs verification.", links[0].block.line)
    : verify("Inspect the effective operations and object scope for each deployed link and verify that broader requests are rejected.");
});

function lifecycleTransitions(block: HclBlock, t: View) {
  return subBlocks(block, "rules").filter((rule) => {
    const action = t.model.str(rule.attrs.action?.value);
    return t.model.bool(rule.attrs.is_enabled?.value) !== false && action !== "DELETE" && action !== "ABORT";
  });
}

export const approvedTiers = bucket(({ res }, t) => {
  const policies = related("oci_objectstorage_object_lifecycle_policy", res, t);
  const transitions = policies.flatMap(({ block }) => lifecycleTransitions(block, t));
  for (const rule of transitions) {
    const action = t.model.str(rule.attrs.action?.value);
    if ((action === "ARCHIVE" || action === "INFREQUENT_ACCESS") && !isApprovedClass(action, t.settings)) {
      return fail(`A lifecycle rule transitions objects to ${action}, which is outside the approved storage classes.`, rule.attrs.action.line);
    }
  }
  return transitions.length
    ? warn("Review the declared lifecycle rules and verify that OCI rejects transitions to unapproved tiers.", transitions[0].line)
    : verify("No matching lifecycle transitions were found in the template. Verify the deployed policy and the guardrail for unapproved tiers.");
});

export const noSsh = template(() => ({
  status: "na",
  message: "The managed OCI Object Storage API has no SSH endpoint. Separately managed front ends are outside this check.",
}));
