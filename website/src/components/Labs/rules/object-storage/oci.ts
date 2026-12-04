import type { BaseBucket, BaseView, ProviderRules } from "../common";
import { fail, pass, ruleFactories, warn } from "../common";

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

const trustedKeyOnWrite = bucket(({ res }, { model }) => {
  const key = res.block.attrs.kms_key_id;
  const value = model.resolve(key?.value);
  if (!key || value?.t === "null" || model.str(value) === "") {
    return { status: "manual", message: "The template does not select a Vault key. Verify the effective encryption key and untrusted-key enforcement on the deployed bucket.", line: key?.line ?? res.block.line };
  }
  return warn("The bucket specifies a Vault key expression. Verify the resolved key is trusted and that writes using untrusted keys are refused.", key.line);
});

export const oci: ProviderRules = {
  id: "oci",
  label: "OCI",
  prefix: "oci_objectstorage_",
  noun: { one: "bucket", many: "buckets" },
  unmappedMessage: "This requirement has no OCI playground check. Verify it independently with configuration or runtime evidence.",
  build: (model, settings) => ({ model, settings, buckets: model.ofType("oci_objectstorage_bucket").map((res) => ({ res })) }),
  rules: {
    "CCC.Core.CN02.AR01": encryptionAtRest,
    "CCC.ObjStor.CN01.AR04": trustedKeyOnWrite,
    "CCC.ObjStor.CN05.AR01": versioning,
    "CCC.ObjStor.CN05.AR02": versioning,
    "CCC.ObjStor.CN05.AR03": versioning,
    "CCC.ObjStor.CN05.AR04": versioning,
    "CCC.ObjStor.CN09.AR01": publicAccess,
  },
};
