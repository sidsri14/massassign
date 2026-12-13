import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const allowed = pick(req.body, ["name", "email"]);
await User.create(allowed);`;

test("an allowlisted create produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("A001 flags body creates", () => {
  assert.equal(hit(`await User.create(req.body);`, "A001"), 1);
  assert.equal(hit(clean(), "A001"), 0);
});

test("A002 flags body updates", () => {
  assert.equal(hit(`await user.update(req.body);`, "A002"), 1);
  assert.equal(hit(clean(), "A002"), 0);
});

test("A003 flags privilege fields", () => {
  assert.equal(hit(`user.role = req.body.role;`, "A003"), 1);
  assert.equal(hit(clean(), "A003"), 0);
});

test("A004 flags body construction", () => {
  assert.equal(hit(`const u = new User(req.body);`, "A004"), 1);
  assert.equal(hit(clean(), "A004"), 0);
});

test("A005 flags assign from body", () => {
  assert.equal(hit(`Object.assign(user, req.body);`, "A005"), 1);
  assert.equal(hit(clean(), "A005"), 0);
});

test("A006 flags body spreads in saves", () => {
  assert.equal(hit(`await User.create({ ...req.body });`, "A006"), 1);
  assert.equal(hit(clean(), "A006"), 0);
});

test("A007 flags wholesale aliases", () => {
  assert.equal(hit(`const data = req.body;`, "A007"), 1);
  assert.equal(hit(clean(), "A007"), 0);
});

test("A008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "A008"), 1);
  assert.equal(hit(clean(), "A008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`// await User.create(req.body);`, "A001"), 0);
  assert.equal(hit(`// Object.assign(user, req.body);`, "A005"), 0);
});

test("one file can raise several findings", () => {
  const bad = `await User.create(req.body);\nuser.role = req.body.role;\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("A001"));
  assert.ok(rules.includes("A003"));
  assert.ok(rules.includes("A008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`await User.create(req.body);`));
  assert.match(text, /A001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["A001", "A002", "A003", "A004", "A005", "A006", "A007", "A008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
