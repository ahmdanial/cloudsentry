// Illustrative sample scan for the landing page. NOT real scan data.
//
// The checks, titles, severities, remediation and framework mappings come from the
// real catalogue (catalogue.js). The account, resources and results below are made
// up to show what a scan of a small, partly misconfigured account looks like.
// The score uses the same formula as backend/cloudsentry/scoring.py.
(function () {
  // Lanes are the four check areas. y is a fraction of the map height.
  var lanes = [
    { id: "IAM", label: "IAM", y: 0.2 },
    { id: "Storage", label: "Storage", y: 0.42 },
    { id: "Network", label: "Network", y: 0.64 },
    { id: "Logging", label: "Logging", y: 0.86 },
  ];

  // One node per resource. x is a fraction of the map width, so the beam reads
  // nodes from left to right. Results: [checkId, status, severityOverride?, reason?]
  var nodes = [
    { id: "root", lane: "IAM", x: 0.1, short: "root", name: "root account", type: "AWS::::Account",
      results: [["CS-IAM-002", "FAIL"], ["CS-IAM-001", "PASS"]] },
    { id: "pwpolicy", lane: "IAM", x: 0.27, short: "password policy", name: "account password policy", type: "AWS::::Account",
      results: [["CS-IAM-004", "FAIL"]] },
    { id: "ops-admin", lane: "IAM", x: 0.43, short: "ops-admin", name: "user/ops-admin", type: "AWS::IAM::User",
      results: [["CS-IAM-006", "FAIL"]] },
    { id: "legacy-policy", lane: "IAM", x: 0.58, short: "LegacyFullAccess", name: "policy/LegacyFullAccess", type: "AWS::IAM::Policy",
      results: [["CS-IAM-011", "FAIL"]] },
    { id: "finance-ro", lane: "IAM", x: 0.74, short: "finance-readonly", name: "user/finance-readonly", type: "AWS::IAM::User",
      results: [["CS-IAM-009", "FAIL"]] },
    { id: "ci-deploy", lane: "IAM", x: 0.9, short: "ci-deploy", name: "user/ci-deploy", type: "AWS::IAM::User",
      results: [["CS-IAM-010", "FAIL"]] },

    { id: "s3-account", lane: "Storage", x: 0.16, short: "S3 settings", name: "S3 account settings", type: "AWS::::Account",
      results: [["CS-S3-001", "PASS"]] },
    { id: "invoices", lane: "Storage", x: 0.35, short: "sample-invoices", name: "s3://sample-invoices", type: "AWS::S3::Bucket",
      results: [["CS-S3-003", "FAIL"],
        ["CS-S3-002", "FAIL", "Critical", "Escalated from Medium: the same bucket also fails CS-S3-003 (public ACL)."]] },
    { id: "site-assets", lane: "Storage", x: 0.52, short: "site-assets", name: "s3://sample-site-assets", type: "AWS::S3::Bucket",
      results: [["CS-S3-005", "FAIL"]] },
    { id: "ebs", lane: "Storage", x: 0.68, short: "EBS defaults", name: "EBS defaults · ap-southeast-1", type: "AWS::::Account",
      results: [["CS-EBS-001", "FAIL"]] },
    { id: "orders-db", lane: "Storage", x: 0.85, short: "orders-db", name: "rds/sample-orders-db", type: "AWS::RDS::DBInstance",
      results: [["CS-RDS-001", "PASS"], ["CS-RDS-002", "PASS"]] },

    { id: "web-sg", lane: "Network", x: 0.13, short: "web-sg", name: "sg/web-sg", type: "AWS::EC2::SecurityGroup",
      results: [["CS-NET-001", "FAIL"]] },
    { id: "default-sg", lane: "Network", x: 0.3, short: "default sg", name: "sg/default", type: "AWS::EC2::SecurityGroup",
      results: [["CS-NET-004", "FAIL"]] },
    { id: "app-server", lane: "Network", x: 0.47, short: "app-server", name: "ec2/app-server", type: "AWS::EC2::Instance",
      results: [["CS-NET-007", "FAIL"]] },
    { id: "db-sg", lane: "Network", x: 0.62, short: "db-sg", name: "sg/db-sg", type: "AWS::EC2::SecurityGroup",
      results: [["CS-NET-006", "PASS"]] },
    { id: "vpc", lane: "Network", x: 0.78, short: "vpc/main", name: "vpc/main", type: "AWS::EC2::VPC",
      results: [["CS-NET-008", "ERROR", null, "ec2:DescribeFlowLogs returned AccessDenied. The check could not be evaluated, so it is reported as ERROR, not PASS, and left out of the score."]] },
    { id: "nacl", lane: "Network", x: 0.92, short: "nacl/main", name: "nacl/main", type: "AWS::EC2::NetworkAcl",
      results: [["CS-NET-003", "PASS"]] },

    { id: "trail-account", lane: "Logging", x: 0.24, short: "trail (account)", name: "CloudTrail · account", type: "AWS::::Account",
      results: [["CS-LOG-001", "FAIL"]] },
    { id: "mgmt-trail", lane: "Logging", x: 0.6, short: "mgmt-events", name: "trail/mgmt-events", type: "AWS::CloudTrail::Trail",
      results: [["CS-LOG-002", "FAIL"]] },
  ];

  // Relationships drawn as hairlines between lanes.
  var links = [["ops-admin", "legacy-policy"], ["app-server", "web-sg"], ["orders-db", "db-sg"],
    ["app-server", "vpc"], ["trail-account", "mgmt-trail"], ["invoices", "mgmt-trail"]];

  var WEIGHTS = { Critical: 10, High: 5, Medium: 2, Low: 1 };
  var SEV_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };

  function catalogue() { return window.CS_CATALOGUE; }
  function checkById(id) {
    var list = catalogue().checks;
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }

  // Flatten to one row per result, each linked to its node and catalogue check.
  function results() {
    var out = [];
    nodes.forEach(function (n) {
      n.results.forEach(function (r, i) {
        var check = checkById(r[0]);
        out.push({
          key: n.id + ":" + i, node: n, check: check, status: r[1],
          severity: r[2] || check.severity, catalogueSeverity: check.severity, reason: r[3] || null,
        });
      });
    });
    return out;
  }

  // score = 100 × (1 − Σ weight × FAIL / Σ weight × (PASS + FAIL)); ERROR excluded.
  // Uses catalogue severity, as scoring.py does. Returns null if nothing evaluated.
  function score(rows) {
    var evaluated = 0, failed = 0;
    rows.forEach(function (r) {
      if (r.status !== "PASS" && r.status !== "FAIL") return;
      var w = WEIGHTS[r.catalogueSeverity];
      evaluated += w;
      if (r.status === "FAIL") failed += w;
    });
    return evaluated ? Math.round(1000 * (1 - failed / evaluated)) / 10 : null;
  }

  // Worst state of a node, for drawing: a severity name, "PASS" or "ERROR".
  function nodeState(n, rows) {
    var mine = rows.filter(function (r) { return r.node === n; });
    var fails = mine.filter(function (r) { return r.status === "FAIL"; })
      .sort(function (a, b) { return SEV_ORDER[a.severity] - SEV_ORDER[b.severity]; });
    if (fails.length) return fails[0].severity;
    if (mine.some(function (r) { return r.status === "ERROR"; })) return "ERROR";
    return "PASS";
  }

  window.CS_SAMPLE = {
    account: "sample-sme (illustrative)", regions: ["ap-southeast-1"],
    lanes: lanes, nodes: nodes, links: links,
    results: results, score: score, nodeState: nodeState, SEV_ORDER: SEV_ORDER,
  };
})();
