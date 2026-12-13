// Audit model code text — controllers, services, seed scripts — for the
// shapes behind mass assignment: raw request bodies bound straight
// into creates, updates, and field copies with no allowlist, including
// client-settable role flags.
//
// It reads text with line-scoped regexes — no model boots, no database
// is touched, no request is sent. A comment marker, an exempt tag, or
// an allowlist vocabulary (pick/allowlist/fillable/only) suppresses the
// finding. The README says so plainly: a clean report means "no obvious
// mass-assignment shape", not "binding is safe".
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
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /massassign:ignore|intentional|exempt/i.test(line);
const allowlisted = (text) => /pick\s*\(|allowlist|whitelist|fillable|guarded|only\s*:\s*\[|permit\s*\(/i.test(text);

export const RULES = [
  {
    id: "A001",
    severity: "high",
    title: "Create bound directly to request body",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /create\s*\(\s*req\.body/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Bind an allowlisted subset (pick/permit/fillable); create(req.body) lets the caller set every column, including role and balance.",
  },
  {
    id: "A002",
    severity: "high",
    title: "Update bound directly to request body",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /update\w*\s*\([^)]*req\.body/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Update field-by-field from an allowlist; update-anything-from-body turns every caller into an admin.",
  },
  {
    id: "A003",
    severity: "high",
    title: "Privilege field taken from request",
    test(ctx) {
      const lines = linesWith(ctx.text, /(role|isAdmin|is_admin|admin|permissions)\s*[:=]\s*req\.body|req\.body\.(role|isAdmin|is_admin|admin|permissions)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Never read privilege from the request; roles come from the session and server-side grants, never from the body.",
  },
  {
    id: "A004",
    severity: "medium",
    title: "Model constructed from request body",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /new\s+[A-Z]\w*\s*\(\s*req\.body/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Construct from a validated DTO; new Model(req.body) carries every attacker key into the constructor.",
  },
  {
    id: "A005",
    severity: "medium",
    title: "Object.assign from request body",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /Object\.assign\s*\([^,]+,\s*req\.body/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Assign named fields only; Object.assign(target, req.body) copies attacker keys onto a live record.",
  },
  {
    id: "A006",
    severity: "medium",
    title: "Body spread into persistence call",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /\{\s*\.\.\.\s*req\.body/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && /create|update|save|insert/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Spread an allowlisted object, not the body; {...req.body} in a save call is mass assignment with nicer syntax.",
  },
  {
    id: "A007",
    severity: "low",
    title: "Request body aliased wholesale",
    test(ctx) {
      if (allowlisted(ctx.text)) return null;
      const lines = linesWith(ctx.text, /=\s*req\.body\s*;?\s*$/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Name the fields you need at the alias point; data = req.body travels unreviewed into every later call.",
  },
  {
    id: "A008",
    severity: "low",
    title: "Example marker suggests fixture, not live binding",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (MODEL|BINDING)/i.test(ctx.text)) return "file declares itself an example";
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
    schema: "massassign/report/v1",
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
    `massassign ${report.schema} lines=${report.lines}`,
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
