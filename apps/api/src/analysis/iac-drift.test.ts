import { test } from "node:test";
import assert from "node:assert/strict";
import { parseTerraform, terraformResources } from "./terraform.js";
import { computeDrift, declaredResources, extraResources } from "./iac-drift.js";
import { evaluateResource, type CloudResource } from "./cloud-posture.js";

const MAIN_TF = `
# Logs bucket, private and versioned
resource "aws_s3_bucket" "logs" {
  bucket = "acme-logs"
  tags = {
    Team = "platform"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket" "dynamic" {
  bucket = "\${var.prefix}-data"
}

resource "aws_db_instance" "app" {
  identifier        = "app-db"
  engine            = "postgres"
  storage_encrypted = true
}

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }
}

resource "aws_security_group" "api" {
  name = "api"
}

resource "aws_security_group_rule" "api_https" {
  type              = "ingress"
  security_group_id = aws_security_group.api.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
}

resource "aws_iam_role_policy" "x" {
  policy = <<EOF
{ "Statement": [] }
EOF
}

resource "aws_s3_bucket" "gone" {
  bucket = "acme-old-reports"
}
`;

test("terraform: resources, nested blocks, references and heredocs", () => {
  const rs = parseTerraform("infra/main.tf", MAIN_TF);
  assert.deepEqual(rs.map((r) => `${r.type}.${r.name}`), [
    "aws_s3_bucket.logs",
    "aws_s3_bucket_public_access_block.logs",
    "aws_s3_bucket_versioning.logs",
    "aws_s3_bucket.dynamic",
    "aws_db_instance.app",
    "aws_security_group.web",
    "aws_security_group.api",
    "aws_security_group_rule.api_https",
    "aws_iam_role_policy.x",
    "aws_s3_bucket.gone",
  ]);
  const logs = rs[0]!;
  assert.equal(logs.line, 3);
  assert.equal(logs.attrs.bucket, "acme-logs");
  assert.deepEqual(logs.attrs.tags, { Team: "platform" });
  assert.deepEqual(rs[1]!.attrs.bucket, { ref: "aws_s3_bucket.logs.id" });
  assert.ok("ref" in (rs[3]!.attrs.bucket as object), "an interpolated string is computed, not literal");
  assert.equal(rs[5]!.blocks.ingress!.length, 2);
  assert.equal(rs[9]!.line, 70, "line numbers survive the heredoc");
  assert.equal(terraformResources([{ path: "README.md", content: MAIN_TF }]).length, 0, "only .tf files");
  assert.deepEqual(parseTerraform("x.tf", 'resource "a" {{{ broken'), []);
});

test("drift: declared attributes come from the resource and its auxiliary resources", () => {
  const d = declaredResources(parseTerraform("infra/main.tf", MAIN_TF));
  const by = new Map(d.map((x) => [x.address, x]));
  assert.deepEqual(by.get("aws_s3_bucket.logs")!.attributes, { public: false, versioning: true });
  assert.equal(by.get("aws_s3_bucket.dynamic")!.name, null);
  assert.deepEqual(by.get("aws_db_instance.app")!.attributes, { public: false, encrypted: true });
  assert.equal(by.get("aws_security_group.web")!.attributes.worldOpen, null, "a computed CIDR makes the rule set unknown");
  assert.deepEqual(by.get("aws_security_group.api")!.attributes.worldOpen, [{ protocol: "tcp", fromPort: 443, toPort: 443 }]);
});

const res = (over: Partial<CloudResource> & Pick<CloudResource, "kind" | "name">): CloudResource => ({ provider: "aws", uid: `uid:${over.name}`, region: "eu-west-3", resourceType: "x", attributes: {}, ...over });

test("drift: missing, extra, changed (worse and stricter), unresolved", () => {
  const declared = declaredResources(parseTerraform("infra/main.tf", MAIN_TF));
  const inventory: CloudResource[] = [
    res({ kind: "bucket", name: "acme-logs", attributes: { public: true, encrypted: true, versioning: true } }),
    res({ kind: "database", name: "app-db", attributes: { public: false, encrypted: true } }),
    res({ kind: "firewall", name: "web", attributes: { worldOpen: [{ protocol: "tcp", fromPort: 22, toPort: 22 }] } }),
    res({ kind: "firewall", name: "api", attributes: { worldOpen: [{ protocol: "tcp", fromPort: 22, toPort: 22 }] } }),
    res({ kind: "bucket", name: "shadow-export", attributes: { public: true } }),
    res({ provider: "aws", kind: "iam_user", name: "alice" }),
  ];
  const report = computeDrift(declared, inventory, "aws");
  assert.equal(report.matched, 4);
  assert.deepEqual(report.missing.map((m) => m.address), ["aws_s3_bucket.gone"]);
  assert.deepEqual(report.unresolved.map((m) => m.address), ["aws_s3_bucket.dynamic"]);
  const changed = new Map(report.changed.map((c) => [c.address, c.changes]));
  assert.equal(changed.size, 2);
  const bucket = changed.get("aws_s3_bucket.logs")!;
  assert.equal(bucket.length, 1);
  assert.equal(bucket[0]!.field, "public");
  assert.equal(bucket[0]!.severity, "high");
  assert.match(bucket[0]!.message, /moins sûr/);
  const api = changed.get("aws_security_group.api")!;
  assert.deepEqual(api.map((c) => [c.field, c.severity]), [["worldOpen", "high"], ["worldOpen", "low"]]);
  assert.match(api[0]!.message, /tcp\/22/);
  assert.ok(!changed.has("aws_security_group.web"), "unknown declared rules are not compared");
  assert.deepEqual(extraResources(declared, inventory).map((r) => r.name), ["shadow-export", "alice"]);
  assert.equal(computeDrift(declared, inventory, "gcp").matched, 0, "other providers' declarations are ignored");
});

test("drift: Azure and GCP declarations", () => {
  const tf = `
resource "azurerm_storage_account" "data" {
  name                            = "acmedata"
  allow_nested_items_to_be_public = false
  blob_properties {
    versioning_enabled = true
  }
}
resource "azurerm_network_security_group" "app" {
  name = "nsg-app"
  security_rule {
    name                       = "https"
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "*"
    destination_port_range     = "443"
  }
}
resource "google_compute_firewall" "ssh" {
  name          = "allow-ssh"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
resource "google_sql_database_instance" "main" {
  name = "pg-main"
  settings {
    ip_configuration {
      ipv4_enabled = false
    }
  }
}
`;
  const d = new Map(declaredResources(parseTerraform("cloud.tf", tf)).map((x) => [x.address, x]));
  assert.deepEqual(d.get("azurerm_storage_account.data")!.attributes, { public: false, versioning: true });
  assert.deepEqual(d.get("azurerm_network_security_group.app")!.attributes.worldOpen, [{ protocol: "tcp", fromPort: 443, toPort: 443 }]);
  assert.deepEqual(d.get("google_compute_firewall.ssh")!.attributes.worldOpen, [{ protocol: "tcp", fromPort: 22, toPort: 22 }]);
  assert.equal(d.get("google_sql_database_instance.main")!.attributes.public, false);
  const az = computeDrift([...d.values()], [res({ provider: "azure", kind: "firewall", name: "NSG-APP", attributes: { worldOpen: [{ protocol: "tcp", fromPort: 443, toPort: 443 }, { protocol: "tcp", fromPort: 3389, toPort: 3389 }] } })], "azure");
  assert.equal(az.matched, 1, "names compare case-insensitively");
  assert.equal(az.changed[0]!.changes[0]!.severity, "high");
});

test("posture: web ports alone are not findings; unknown facts never are", () => {
  assert.deepEqual(evaluateResource(res({ kind: "firewall", name: "lb", attributes: { worldOpen: [{ protocol: "tcp", fromPort: 443, toPort: 443 }, { protocol: "tcp", fromPort: 80, toPort: 80 }] } }), "1"), []);
  assert.deepEqual(evaluateResource(res({ kind: "bucket", name: "b", attributes: { public: null, encrypted: null, versioning: null } }), "1"), []);
  const all = evaluateResource(res({ kind: "firewall", name: "any", attributes: { worldOpen: [{ protocol: "all", fromPort: 0, toPort: 65535 }] } }), "1");
  assert.equal(all[0]!.severity, "critical");
  assert.equal(all[0]!.proof, "observed");
  assert.equal(all[0]!.category, "cloud");
});
