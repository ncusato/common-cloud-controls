const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const yaml = require("js-yaml");

require("ts-node").register({ compilerOptions: { module: "CommonJS" } });

const { evaluate } = require("../src/components/Labs/engine");
const { oci } = require("../src/components/Labs/rules/object-storage");
const { EXAMPLES } = require("../src/components/Labs/templates/object-storage/oci");
const { OCI_SERVICE_RULES } = require("../src/components/Labs/rules/oci-services");
const { OCI_SERVICE_EXAMPLES } = require("../src/components/Labs/templates/oci-services");
const { BUILT_IN_TEMPLATES } = require("../src/components/Labs/templates");

function readCatalog(directory) {
  return yaml.load(readFileSync(path.resolve(__dirname, "../../catalogs", directory, "controls.yaml"), "utf8"));
}

function loadControls(directory) {
  const catalog = readCatalog(directory);
  const importedIds = new Set((catalog.imports ?? []).flatMap(({ entries }) => entries.map((entry) => entry["reference-id"])));
  return [
    ...readCatalog("core/core").controls.filter(({ id }) => importedIds.has(id)),
    ...(catalog.controls ?? []),
  ].map((control) => ({ ...control, requirements: control["assessment-requirements"] }));
}

const controls = loadControls("storage/object");
const options = {
  tlps: ["tlp-clear", "tlp-green", "tlp-amber", "tlp-red"],
  settings: {
    trustedRegions: ["us-phoenix-1"],
    approvedStorageClasses: ["ARCHIVE"],
    maxPresignedUrlSeconds: 3600,
    minLogRetentionDays: 365,
    maxSecretRotationDays: 90,
  },
};

function requirements(code, selectedControls = controls, provider = oci, evaluationOptions = options) {
  const result = evaluate(code, selectedControls, [provider], evaluationOptions);
  assert.equal(result.ok, true, result.error);
  return new Map(result.summary.results.flatMap(({ requirements }) => requirements.map((row) => [row.requirement.id, row])));
}

function expectStatus(results, id, status, evidence) {
  const row = results.get(id);
  assert.equal(row?.status, status, id);
  if (evidence) assert.match(row.evidence[0].message, evidence);
}

const basic = EXAMPLES.find((entry) => entry.example === "basic").code;
const hardened = EXAMPLES.find((entry) => entry.example === "hardened").code;

test("the OCI registry maps every displayed requirement exactly", () => {
  const ids = new Set(controls.flatMap((control) => control.requirements.map(({ id }) => id)));
  assert.deepEqual(new Set(Object.keys(oci.rules)), ids);
  for (const example of EXAMPLES) {
    assert.deepEqual(new Set(requirements(example.code).keys()), ids, example.example);
  }
});

test("browser evidence distinguishes private buckets, versioning, encryption, logging and live checks", () => {
  const baseline = requirements(basic);
  expectStatus(baseline, "CCC.Core.CN01.AR02", "na");
  expectStatus(baseline, "CCC.Core.CN01.AR08", "manual", /mTLS/);
  expectStatus(baseline, "CCC.ObjStor.CN05.AR01", "fail", /disables it by default/);
  expectStatus(baseline, "CCC.Core.CN04.AR02", "manual");
  const hard = requirements(hardened);
  expectStatus(hard, "CCC.Core.CN02.AR01", "pass", /AES-256/);
  expectStatus(hard, "CCC.Core.CN04.AR02", "warn", /enabled Object Storage write log/);
  expectStatus(hard, "CCC.Core.CN04.AR03", "warn", /enabled Object Storage read log/);
  expectStatus(hard, "CCC.ObjStor.CN01.AR04", "warn", /Vault key expression/);
  expectStatus(hard, "CCC.ObjStor.CN05.AR04", "pass", /versioning Enabled/);
  expectStatus(hard, "CCC.ObjStor.CN09.AR04", "warn", /NoPublicAccess/);
  expectStatus(requirements(hardened.replace("NoPublicAccess", "ObjectReadWithoutList")), "CCC.ObjStor.CN09.AR04", "fail");
});

test("detects out-of-perimeter regions and replication targets, with unknowns left to verification", () => {
  const providerAlias = basic.replace('region = "us-phoenix-1"', 'alias = "backup"\n  region = "us-ashburn-1"')
    .replace('name           = "ccc-labs-data"', 'name           = "ccc-labs-data"\n  provider       = oci.backup');
  expectStatus(requirements(providerAlias), "CCC.Core.CN06.AR01", "fail", /us-ashburn-1/);
  expectStatus(requirements(basic.replace('"us-phoenix-1"', "var.region")), "CCC.Core.CN06.AR01", "warn", /unresolved/);
  const replication = `
resource "oci_objectstorage_replication_policy" "copy" {
  bucket = oci_objectstorage_bucket.data.name
  namespace = var.namespace
  destination_region_name = "us-ashburn-1"
  destination_bucket_name = "backup"
}
`;
  expectStatus(requirements(basic + replication), "CCC.Core.CN10.AR01", "fail", /us-ashburn-1/);
  expectStatus(requirements(basic + replication.replace("us-ashburn-1", "us-phoenix-1")), "CCC.Core.CN10.AR01", "warn", /declared replication destinations/i);
  expectStatus(requirements(basic + replication.replace("oci_objectstorage_bucket.data.name", '"unrelated"')), "CCC.Core.CN10.AR01", "manual");
});

test("detects wide or long-lived links and unapproved lifecycle actions", () => {
  const configuration = `
resource "oci_objectstorage_preauthrequest" "link" {
  bucket = oci_objectstorage_bucket.data.name
  namespace = var.namespace
  access_type = "AnyObjectRead"
  time_expires = timeadd(timestamp(), "1h30m")
}
resource "oci_objectstorage_object_lifecycle_policy" "transition" {
  bucket = oci_objectstorage_bucket.data.name
  namespace = var.namespace
  rules {
    action = "INFREQUENT_ACCESS"
    is_enabled = true
  }
}
`;
  const results = requirements(basic + configuration);
  expectStatus(results, "CCC.ObjStor.CN08.AR01", "fail", /5400 seconds/);
  expectStatus(results, "CCC.ObjStor.CN08.AR02", "fail", /AnyObjectRead/);
  expectStatus(results, "CCC.ObjStor.CN10.AR01", "fail", /INFREQUENT_ACCESS/);
  const restricted = requirements(basic + configuration.replace("AnyObjectRead", "ObjectRead").replace("1h30m", "30m").replace("INFREQUENT_ACCESS", "ARCHIVE"));
  expectStatus(restricted, "CCC.ObjStor.CN08.AR01", "warn");
  expectStatus(restricted, "CCC.ObjStor.CN08.AR02", "warn");
  expectStatus(restricted, "CCC.ObjStor.CN10.AR01", "warn");
});

test("retention declares configuration evidence without claiming bucket recovery", () => {
  const retention = (code) => code.replace('name           = "ccc-labs-data"', `name           = "ccc-labs-data"
  retention_rules {
    display_name = "retention"
    time_rule_locked = var.retention_lock_time
    duration {
      time_amount = 365
      time_unit = "DAYS"
    }
  }`);
  const results = requirements(retention(basic));
  expectStatus(results, "CCC.ObjStor.CN03.AR01", "manual", /bucket recovery/);
  expectStatus(results, "CCC.ObjStor.CN03.AR02", "warn", /lock time/);
  expectStatus(results, "CCC.ObjStor.CN04.AR01", "warn", /retention rule/);
  expectStatus(requirements(retention(hardened)), "CCC.ObjStor.CN04.AR01", "fail", /enabled versioning/);
});

const otherCatalogs = {
  secrets: "crypto/secrets",
  vpc: "networking/vpc",
  logging: "management/logging",
  "serverless-computing": "compute/serverless-computing",
  "virtual-machines": "compute/virtual-machines",
};

function serviceRequirements(service, level, edit = (code) => code) {
  const example = OCI_SERVICE_EXAMPLES[service].find((entry) => entry.example === level);
  return requirements(edit(example.code), loadControls(otherCatalogs[service]), OCI_SERVICE_RULES[service]);
}

test("all six services expose three OCI templates and cover every current assessment requirement", () => {
  const hardeningLevels = ["basic", "intermediate", "hardened"];
  assert.equal(BUILT_IN_TEMPLATES.filter(({ cloud, example }) => cloud === "oci" && hardeningLevels.includes(example)).length, 18);
  let count = controls.flatMap((control) => control.requirements).length;
  for (const [service, directory] of Object.entries(otherCatalogs)) {
    const ids = new Set(loadControls(directory).flatMap((control) => control.requirements.map(({ id }) => id)));
    count += ids.size;
    const provider = OCI_SERVICE_RULES[service];
    for (const id of ids) assert.ok(provider.rules[id], `${service} is missing ${id}`);
    assert.deepEqual(OCI_SERVICE_EXAMPLES[service].map(({ example }) => example), ["basic", "intermediate", "hardened"]);
    for (const { example } of OCI_SERVICE_EXAMPLES[service]) {
      const rows = serviceRequirements(service, example);
      assert.deepEqual(new Set(rows.keys()), ids, service);
      assert.ok([...rows.values()].some((row) => row.status !== "na"), service);
    }
  }
  assert.equal(count, 187);
});

test("OCI Object Storage includes the same scenario choices and identifies its Terraform fixture", () => {
  const templates = BUILT_IN_TEMPLATES.filter(({ cloud, service }) => cloud === "oci" && service === "object-storage");
  assert.deepEqual(templates.map(({ example }) => example), ["basic", "intermediate", "hardened", "public", "replicated", "datalake", "fixture"]);
  assert.equal(templates.find(({ example }) => example === "fixture").title, "OCI Terraform test fixture");
});

function scenario(id) {
  return EXAMPLES.find(({ example }) => example === id).code;
}

test("the OCI public website scenario exposes the sample object and flags public access", () => {
  const code = scenario("public");
  assert.match(code, /object\s*= "index.html"/);
  expectStatus(requirements(code), "CCC.ObjStor.CN09.AR01", "fail", /anonymous reads/);
});

test("the OCI replication scenario responds to the trusted-region setting", () => {
  const code = scenario("replicated");
  expectStatus(requirements(code), "CCC.Core.CN10.AR01", "fail", /us-ashburn-1/);
  const bothRegions = { ...options, settings: { ...options.settings, trustedRegions: ["us-phoenix-1", "us-ashburn-1"] } };
  expectStatus(requirements(code, controls, oci, bothRegions), "CCC.Core.CN10.AR01", "warn", /declared replication destinations/i);
});

test("the OCI data lake supports independent bucket evidence", () => {
  const code = scenario("datalake");
  const subject = (name) => ({ ...options, subject: `oci_objectstorage_bucket.${name}` });
  expectStatus(requirements(code, controls, oci, subject("raw")), "CCC.ObjStor.CN05.AR01", "pass");
  expectStatus(requirements(code, controls, oci, subject("curated")), "CCC.ObjStor.CN01.AR04", "warn", /Vault key expression/);
  expectStatus(requirements(code, controls, oci, subject("archive")), "CCC.ObjStor.CN05.AR01", "fail", /Disabled/);
  expectStatus(requirements(code, controls, oci, subject("archive")), "CCC.ObjStor.CN10.AR01", "warn", /declared lifecycle rules/);
});

test("the OCI Terraform fixture declares a private versioned bucket and linked read and write logs", () => {
  const results = requirements(scenario("fixture"));
  expectStatus(results, "CCC.ObjStor.CN05.AR01", "pass");
  expectStatus(results, "CCC.ObjStor.CN09.AR01", "warn", /explicitly declares NoPublicAccess/);
  expectStatus(results, "CCC.Core.CN04.AR02", "warn", /enabled Object Storage write log/);
  expectStatus(results, "CCC.Core.CN04.AR03", "warn", /enabled Object Storage read log/);
});

test("Vault checks declared rotation and replica location without certifying retrieval controls", () => {
  expectStatus(serviceRequirements("secrets", "basic"), "CCC.SecMgmt.CN01.AR01", "manual");
  expectStatus(serviceRequirements("secrets", "hardened"), "CCC.SecMgmt.CN01.AR01", "warn", /Scheduled Vault rotation/);
  expectStatus(serviceRequirements("secrets", "hardened", (code) => code.replace(/(rotation_interval\s*=\s*)"(P30D)"/, '$1"P180D"')), "CCC.SecMgmt.CN01.AR01", "fail", /90-day limit/);
  const replica = (code) => code.replace('secret_name    = "ccc-workshop-secret"', `secret_name = "ccc-workshop-secret"
  replication_config {
    replication_targets {
      target_region = "us-ashburn-1"
      target_key_id = var.key_id
      target_vault_id = var.vault_id
    }
  }`);
  expectStatus(serviceRequirements("secrets", "basic", replica), "CCC.SecMgmt.CN02.AR01", "fail", /us-ashburn-1/);
});

test("VCN checks public VNIC defaults and distinguishes flow log configuration from delivery", () => {
  expectStatus(serviceRequirements("vpc", "basic"), "CCC.VPC.CN02.AR01", "fail", /permits public IP/);
  expectStatus(serviceRequirements("vpc", "intermediate"), "CCC.VPC.CN02.AR01", "warn", /prohibit public VNIC/);
  expectStatus(serviceRequirements("vpc", "hardened"), "CCC.VPC.CN04.AR01", "warn", /1\/1 declared subnets/);
  expectStatus(serviceRequirements("vpc", "hardened", (code) => code.replace(/(is_enabled\s*=) true/, "$1 false")), "CCC.VPC.CN04.AR01", "manual");
});

test("Logging only credits retention coverage for a linked archive", () => {
  expectStatus(serviceRequirements("logging", "intermediate"), "CCC.Logging.CN02.AR01", "fail", /180-day search window/);
  expectStatus(serviceRequirements("logging", "hardened"), "CCC.Logging.CN02.AR01", "warn", /linked archive declares/);
  expectStatus(serviceRequirements("logging", "hardened", (code) => code.replace("log_id         = oci_logging_log.workshop.id", 'log_id = "unrelated"')), "CCC.Logging.CN02.AR01", "fail");
  expectStatus(serviceRequirements("logging", "hardened", (code) => code.replace("NoPublicAccess", "ObjectRead")), "CCC.Logging.CN05.AR01", "fail", /anonymous reads/);
});

test("Functions identifies the private route and per-IP limit for the specific function", () => {
  expectStatus(serviceRequirements("serverless-computing", "basic"), "CCC.SvlsComp.CN01.AR01", "manual");
  expectStatus(serviceRequirements("serverless-computing", "intermediate"), "CCC.SvlsComp.CN01.AR01", "warn", /direct Functions invoke endpoint/);
  expectStatus(serviceRequirements("serverless-computing", "hardened"), "CCC.SvlsComp.CN02.AR01", "warn", /10 requests per second per client IP/);
  expectStatus(serviceRequirements("serverless-computing", "hardened", (code) => code.replace("CLIENT_IP", "TOTAL")), "CCC.SvlsComp.CN02.AR01", "manual");
});

test("Compute distinguishes OCI-managed boot encryption from a declared customer-managed key", () => {
  expectStatus(serviceRequirements("virtual-machines", "basic"), "CCC.Core.CN11.AR03", "fail", /Oracle-managed/);
  expectStatus(serviceRequirements("virtual-machines", "hardened"), "CCC.Core.CN11.AR03", "warn", /Vault key expression/);
  expectStatus(serviceRequirements("virtual-machines", "intermediate"), "CCC.Core.CN05.AR05", "warn", /without a public IP/);
});
