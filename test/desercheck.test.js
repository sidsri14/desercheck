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

const clean = () => `const payload = { user: "siddharth", role: "reader" };
const text = JSON.stringify(payload);
const obj = JSON.parse(text);`;

test("plain JSON round-trip produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("U001 flags pickle.load / loads", () => {
  assert.equal(hit(`const obj = pickle.loads(data)`, "U001"), 1);
  assert.equal(hit(clean(), "U001"), 0);
});

test("U002 flags PHP unserialize", () => {
  assert.equal(hit(`$obj = unserialize($input);`, "U002"), 1);
  assert.equal(hit(clean(), "U002"), 0);
});

test("U003 flags Java ObjectInputStream / readObject", () => {
  assert.equal(hit(`ObjectInputStream in = new ObjectInputStream(req.getInputStream());`, "U003"), 1);
  assert.equal(hit(clean(), "U003"), 0);
});

test("U004 flags marshal / dill / jsonpickle loads", () => {
  assert.equal(hit(`obj = marshal.loads(blob)`, "U004"), 1);
  assert.equal(hit(clean(), "U004"), 0);
});

test("U005 flags node-serialize unserialize", () => {
  assert.equal(hit(`const o = serialize.unserialize(input)`, "U005"), 1);
  assert.equal(hit(clean(), "U005"), 0);
});

test("U006 flags shelve.open", () => {
  assert.equal(hit(`db = shelve.open(path)`, "U006"), 1);
  assert.equal(hit(clean(), "U006"), 0);
});

test("U007 flags pickle protocol magic", () => {
  assert.equal(hit(`const magic = "\\x80\\x04";`, "U007"), 1);
  assert.equal(hit(clean(), "U007"), 0);
});

test("U008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "U008"), 1);
  assert.equal(hit(clean(), "U008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# obj = pickle.loads(data)`, "U001"), 0);
  assert.equal(hit(`// in.readObject();`, "U003"), 0);
});

test("one file can raise several findings", () => {
  const bad = `const obj = pickle.loads(data)
const magic = "\\x80\\x04"
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("U001"));
  assert.ok(rules.includes("U007"));
  assert.ok(rules.includes("U008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`const obj = pickle.loads(data)`));
  assert.match(text, /U001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["U001", "U002", "U003", "U004", "U005", "U006", "U007", "U008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
