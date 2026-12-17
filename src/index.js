// Audit code text — handlers, workers, scripts — for the shapes behind
// insecure deserialization: Python pickle/marshal/dill/jsonpickle loads,
// PHP unserialize(), Java ObjectInputStream/readObject, Node-serialize
// unserialize, shelve.open, and pickle magic bytes.
//
// It reads text with line-scoped regexes — nothing is deserialized, no
// object is constructed, no code is executed. A comment marker or an
// exempt tag suppresses the finding. The README says so plainly: a clean
// report means "no obvious insecure-deserialization shape", not "data is
// safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/|\/\*|\*)/.test(line) || /desercheck:ignore|intentional|exempt/i.test(line);

const filteredLines = (text, re) => linesWith(text, re).filter((n) => !commentLine(textLine(text, n)));

export const RULES = [
  {
    id: "U001",
    severity: "high",
    title: "Python pickle.load / pickle.loads",
    test(ctx) {
      const hits = filteredLines(ctx.text, /pickle\.loads?\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not unpickle data you did not sign; pickle executes arbitrary code on load. Use JSON or a signed/HMAC-verified format.",
  },
  {
    id: "U002",
    severity: "high",
    title: "PHP unserialize()",
    test(ctx) {
      const hits = filteredLines(ctx.text, /(?<!\.)unserialize\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Never unserialize() request data; use json_decode and validate the shape. unserialize() with allowed_classes false is still risky.",
  },
  {
    id: "U003",
    severity: "high",
    title: "Java ObjectInputStream / readObject()",
    test(ctx) {
      const hits = filteredLines(ctx.text, /ObjectInputStream|\.readObject\s*\(|readUnshared\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Avoid native Java serialization on untrusted streams (use ObjectInputFilter if unavoidable); gadget chains turn readObject into RCE.",
  },
  {
    id: "U004",
    severity: "high",
    title: "Python marshal / dill / jsonpickle loads",
    test(ctx) {
      const hits = filteredLines(ctx.text, /marshal\.loads\s*\(|dill\.loads?\s*\(|jsonpickle\.(decode|loads)\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Treat these like pickle: they reconstruct arbitrary objects. Use JSON for interchange and reject unknown payloads.",
  },
  {
    id: "U005",
    severity: "medium",
    title: "Node-serialize unserialize()",
    test(ctx) {
      const hits = filteredLines(ctx.text, /\.unserialize\s*\(|node-serialize/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not use node-serialize's unserialize on input; its function deserialization runs code. Parse JSON instead.",
  },
  {
    id: "U006",
    severity: "medium",
    title: "shelve.open() (pickle-backed store)",
    test(ctx) {
      const hits = filteredLines(ctx.text, /shelve\.open\s*\(/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Shelve databases are pickle files; do not open one whose path or bytes come from untrusted input. Use SQLite/JSON instead.",
  },
  {
    id: "U007",
    severity: "low",
    title: "Pickle protocol magic bytes in file",
    test(ctx) {
      const hits = filteredLines(ctx.text, /\\x80\\x0[45]/);
      return hits.length ? `line(s) ${hits.slice(0, 6).join(", ")}` : null;
    },
    fix: "Keep pickle payload bytes out of source and fixtures; \\x80\\x04 at the start of a blob marks a protocol-4 pickle.",
  },
  {
    id: "U008",
    severity: "low",
    title: "Example marker suggests fixture, not live parsing",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (PICKLE|PAYLOAD)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "desercheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `desercheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
