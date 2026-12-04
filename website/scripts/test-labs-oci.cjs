const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const yaml = require("js-yaml");

require("ts-node").register({ compilerOptions: { module: "CommonJS" } });

const { evaluate } = require("../src/components/Labs/engine");
const { oci } = require("../src/components/Labs/rules/object-storage");
const { EXAMPLES } = require("../src/components/Labs/templates/object-storage/oci");

function readCatalog(directory) {
  return yaml.load(readFileSync(path.resolve(__dirname, "../../catalogs", directory, "controls.yaml"), "utf8"));
}

const objectStorage = readCatalog("storage/object");
const importedIds = new Set(objectStorage.imports.flatMap(({ entries }) => entries.map((entry) => entry["reference-id"])));
const controls = [
  ...readCatalog("core/core").controls.filter(({ id }) => importedIds.has(id)),
  ...objectStorage.controls,
].map((control) => ({
  ...control,
  requirements: control["assessment-requirements"],
}));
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

function requirements(code) {
  const result = evaluate(code, controls, [oci], options);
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
