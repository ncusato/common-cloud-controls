import type { BaseBucket, BaseView, ProviderRules } from "../common";
import { fail, pass, ruleFactories, warn } from "../common";
import {
  approvedTiers, bucketLocation, childLocation, immutableRetention, linkExpiry, linkScope,
  manual, noSsh, readLog, replication, retainedObjects, writeLog,
} from "./oci-config";

const { bucket } = ruleFactories<BaseBucket, BaseView<BaseBucket>>();

// A private bucket is evidence about its current configuration. It does not
// establish enforcement of the catalog's public-access guardrail.
const publicAccess = bucket(({ res }, { model }) => {
  const access = res.block.attrs.access_type;
  const value = model.resolve(access?.value);
  const mode = model.str(value);
  if (mode === "ObjectRead" || mode === "ObjectReadWithoutList") {
    return fail(`The bucket declares ${mode}, which permits anonymous reads.`, access?.line);
  }
  if (mode === "NoPublicAccess" || !access || value?.t === "null") {
    const configuration = mode === "NoPublicAccess" ? "The bucket explicitly declares NoPublicAccess." : "OCI defaults new buckets to NoPublicAccess.";
    return warn(`${configuration} Enforcement against a later change to public access still needs verification.`, access?.line ?? res.block.line);
  }
  return warn("The bucket access type cannot be verified from this template.", access.line);
});

const unauthorizedRead = bucket(({ res }, { model }) => {
  const access = res.block.attrs.access_type;
  const mode = model.str(access?.value);
  if (mode === "ObjectRead" || mode === "ObjectReadWithoutList") {
    return fail(`The bucket declares ${mode}, which permits anonymous reads.`, access?.line);
  }
  return warn("Review the effective bucket access type, IAM policies, access paths and delegated links. Test that unauthorized requests are refused.", access?.line ?? res.block.line);
});

const versioning = bucket(({ res }, { model }) => {
  const attribute = res.block.attrs.versioning;
  const value = model.resolve(attribute?.value);
  const mode = model.str(value);
  if (mode === "Enabled") return pass("The bucket declares versioning Enabled.", attribute?.line);
  if (mode === "Disabled" || mode === "Suspended") return fail(`Bucket versioning is ${mode}.`, attribute?.line);
  if (!attribute || value?.t === "null") return fail("Versioning is omitted. OCI disables it by default on new buckets.", attribute?.line ?? res.block.line);
  return warn("The versioning setting cannot be verified from this template.", attribute.line);
});

const encryptionAtRest = bucket(({ res }) =>
  pass("OCI Object Storage always encrypts objects at rest with AES-256.", res.block.line),
);

const trustedKey = bucket(({ res }, { model }) => {
  const key = res.block.attrs.kms_key_id;
  const value = model.resolve(key?.value);
  if (!key || value?.t === "null" || model.str(value) === "") {
    return { status: "manual", message: "The template does not select a Vault key. Verify the effective encryption key and untrusted-key enforcement on the deployed bucket.", line: key?.line ?? res.block.line };
  }
  return warn("The bucket specifies a Vault key expression. Verify the resolved key is trusted and that operations using untrusted keys are refused.", key.line);
});

export const oci: ProviderRules = {
  id: "oci",
  label: "OCI",
  prefix: "oci_objectstorage_",
  noun: { one: "bucket", many: "buckets" },
  unmappedMessage: "This requirement has no OCI playground check. Verify it independently with configuration or runtime evidence.",
  build: (model, settings) => ({ model, settings, buckets: model.ofType("oci_objectstorage_bucket").map((res) => ({ res })) }),
  rules: {
    "CCC.Core.CN01.AR01": manual("Verify the supported TLS versions at each Object Storage endpoint, including any private, S3-compatible or custom endpoints in scope."),
    "CCC.Core.CN01.AR02": noSsh,
    "CCC.Core.CN01.AR03": manual("Verify that all deployed Object Storage endpoints reject unencrypted requests or redirect them to HTTPS."),
    "CCC.Core.CN01.AR07": manual("Verify the exposed ports and protocols at the actual endpoints, including any customer-managed front ends."),
    "CCC.Core.CN01.AR08": manual("Verify whether each connection path can enforce client and server certificate authentication. The bucket template cannot establish mTLS."),
    "CCC.Core.CN02.AR01": encryptionAtRest,
    "CCC.Core.CN03.AR01": manual("Inspect OCI identity-domain MFA policies and verify enforcement during console changes."),
    "CCC.Core.CN03.AR02": manual("Verify that API modifications require valid OCI credentials and are denied outside the trust perimeter."),
    "CCC.Core.CN03.AR03": manual("Inspect OCI identity-domain MFA policies and verify enforcement during console reads."),
    "CCC.Core.CN03.AR04": manual("Verify the credential and source restrictions for API reads, including public and delegated access paths."),
    "CCC.Core.CN04.AR01": manual("Review OCI Audit records for bucket administration and verify that they capture client identity, timestamp and outcome."),
    "CCC.Core.CN04.AR02": writeLog,
    "CCC.Core.CN04.AR03": readLog,
    "CCC.Core.CN05.AR01": manual("Review OCI IAM and delegated write permissions, then verify that unauthorized writes are denied."),
    "CCC.Core.CN05.AR02": manual("Review effective OCI IAM grants and verify denial of unauthorized bucket administration."),
    "CCC.Core.CN05.AR03": manual("Review cross-tenancy IAM statements and compare authorized origins with the approved list."),
    "CCC.Core.CN05.AR04": unauthorizedRead,
    "CCC.Core.CN05.AR05": manual("Verify whether responses to an unauthorized request can reveal that the resource exists."),
    "CCC.Core.CN05.AR06": unauthorizedRead,
    "CCC.Core.CN06.AR01": bucketLocation,
    "CCC.Core.CN06.AR02": childLocation,
    "CCC.Core.CN07.AR01": manual("Verify that enumeration detections send client identity, time and activity to a monitored destination."),
    "CCC.Core.CN07.AR02": manual("Verify that enumeration detections generate records with client identity, time and activity."),
    "CCC.Core.CN09.AR01": manual("Verify access separation between the storage resource and its OCI Audit and Logging records."),
    "CCC.Core.CN09.AR02": manual("Verify the effect of disabling service logs on a deployed bucket and the controls that govern that change."),
    "CCC.Core.CN09.AR03": manual("Verify whether log redirection halts the resource and emits a monitored event. An OCI Logging or Connector Hub declaration does not prove this."),
    "CCC.Core.CN10.AR01": replication,
    "CCC.ObjStor.CN01.AR01": trustedKey,
    "CCC.ObjStor.CN01.AR02": trustedKey,
    "CCC.ObjStor.CN01.AR03": trustedKey,
    "CCC.ObjStor.CN01.AR04": trustedKey,
    "CCC.ObjStor.CN02.AR01": manual("Review effective object permissions for uniformity. Object-name IAM conditions and scoped delegated links can affect object access within a bucket."),
    "CCC.ObjStor.CN02.AR02": manual("Verify consistent denial across objects using effective IAM and delegated access policies."),
    "CCC.ObjStor.CN03.AR01": manual("Verify the recovery behavior for a deleted bucket. Object versioning and object retention do not establish bucket recovery."),
    "CCC.ObjStor.CN03.AR02": immutableRetention,
    "CCC.ObjStor.CN04.AR01": retainedObjects,
    "CCC.ObjStor.CN04.AR02": retainedObjects,
    "CCC.ObjStor.CN05.AR01": versioning,
    "CCC.ObjStor.CN05.AR02": versioning,
    "CCC.ObjStor.CN05.AR03": versioning,
    "CCC.ObjStor.CN05.AR04": versioning,
    "CCC.ObjStor.CN07.AR01": manual("Verify which OCI interfaces can require fresh MFA before object deletion. Console MFA alone does not cover all interfaces."),
    "CCC.ObjStor.CN07.AR02": manual("Verify denial of deletion when the identity has not met the required MFA condition."),
    "CCC.ObjStor.CN07.AR03": manual("Review OCI Object Storage deletion log records for the required MFA decision fields."),
    "CCC.ObjStor.CN08.AR01": linkExpiry,
    "CCC.ObjStor.CN08.AR02": linkScope,
    "CCC.ObjStor.CN08.AR03": manual("Review OCI Audit records for pre-authenticated request creation, and check signing logs for any S3-compatible presigned URLs."),
    "CCC.ObjStor.CN08.AR04": manual("Review effective IAM for PAR_MANAGE and the underlying object permissions. Check authorization for S3-compatible presigned URLs separately."),
    "CCC.ObjStor.CN09.AR01": publicAccess,
    "CCC.ObjStor.CN09.AR02": manual("Inspect the applicable OCI Security Zone recipe and verify enforcement when a public grant or bucket access change is attempted."),
    "CCC.ObjStor.CN09.AR03": manual("Verify approval and monitoring for changes that permit public access, including effective OCI IAM and Security Zone controls."),
    "CCC.ObjStor.CN09.AR04": publicAccess,
    "CCC.ObjStor.CN10.AR01": approvedTiers,
    "CCC.ObjStor.CN10.AR02": manual("Verify that manual tier changes require approval and elevated privileges under the effective OCI IAM policy."),
    "CCC.ObjStor.CN10.AR03": manual("Verify that tier transitions produce audit records with the initiating identity, source tier, destination tier and affected objects."),
  },
};
