// Builds index.html and the README tables from the .kql and .spl files. Run: node build.mjs
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";

// Matrix columns, in kill chain order
const ORDER = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
  "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"];
const STATUSES = ["untested", "tested"];

const TACTICS = {
  "T1059.001": "Execution", "T1059.003": "Execution", "T1204.004": "Execution", "T1190": "Initial Access",
  "T1071.001": "Command and Control", "T1102": "Command and Control",
};

function read(path) {
  const lines = readFileSync(path, "utf8").split("\n");
  const meta = {};
  let i = 0;
  for (; i < lines.length; i++) {
    const m = lines[i].match(path.endsWith(".kql") ? /^\/\/ ([^:]+): (.*)$/ : /^``` ([^:]+): (.*) ```$/);
    if (!m) break;
    meta[m[1]] = m[2];
  }
  return { meta, query: lines.slice(i).join("\n").trim() };
}

const titles = new Set();
const rules = ["detections", "hunting"].flatMap(folder =>
  [...new Set(readdirSync(folder).filter(f => /\.(kql|spl)$/.test(f)).map(f => f.slice(0, -4)))].sort().map(name => {
    const file = `${name}.kql`;
    for (const ext of ["kql", "spl"])
      if (!existsSync(`${folder}/${name}.${ext}`)) throw new Error(`${folder}/${name}.${ext} is missing`);
    const kql = read(`${folder}/${file}`);
    const spl = read(`${folder}/${name}.spl`);
    const m = kql.meta;
    for (const key of ["Title", "ATT&CK", "Status", "Data", "False positives", "Blind spots", "Source"])
      if (!m[key]) throw new Error(`${folder}/${file}: header "${key}" is missing`);
    for (const key of ["Title", "ATT&CK", "Status"])
      if (spl.meta[key] !== m[key]) throw new Error(`${folder}/${name}: header "${key}" differs between .kql and .spl`);
    for (const key of ["Data", "Note"])
      if (!spl.meta[key]) throw new Error(`${folder}/${name}.spl: header "${key}" is missing`);
    if (!STATUSES.includes(m.Status)) throw new Error(`${folder}/${file}: Status must be ${STATUSES.join(" or ")}`);
    if (!kql.query || !spl.query) throw new Error(`${folder}/${name}: a query is empty`);
    if (titles.has(m.Title)) throw new Error(`${folder}/${file}: title "${m.Title}" is used twice`);
    titles.add(m.Title);
    const techniques = m["ATT&CK"].split(",").map(t => t.trim());
    const tactics = [...new Set(techniques.map(t => {
      if (!TACTICS[t]) throw new Error(`Add ${t} to TACTICS in build.mjs`);
      return TACTICS[t];
    }))];
    return {
      name, folder, title: m.Title, techniques, tactics, status: m.Status,
      data: m.Data, splData: spl.meta.Data, splNote: spl.meta.Note,
      fp: m["False positives"], blind: m["Blind spots"], source: m.Source,
      kql: kql.query, spl: spl.query,
    };
  }));

// ATT&CK coverage: the matrix on the page and a layer file for ATT&CK Navigator
const count = {};
for (const r of rules) for (const t of r.techniques) count[t] = (count[t] || 0) + 1;
const coverage = ORDER.map(tactic => ({
  tactic,
  techniques: Object.keys(count).filter(t => TACTICS[t] === tactic).sort().map(id => ({ id, rules: count[id] })),
})).filter(column => column.techniques.length);
const unlisted = Object.values(TACTICS).find(t => !ORDER.includes(t));
if (unlisted) throw new Error(`Add "${unlisted}" to ORDER in build.mjs`);
writeFileSync("navigator.json", JSON.stringify({
  name: "shenanigo detections", domain: "enterprise-attack", versions: { layer: "4.5" },
  description: "Number of rules per technique. Coverage says nothing about whether a rule is tested.",
  techniques: Object.entries(count).map(([techniqueID, score]) => ({ techniqueID, score })),
  gradient: { colors: ["#99f6e4", "#0d9488"], minValue: 0, maxValue: Math.max(...Object.values(count)) },
}, null, 2) + "\n");

// "<" is escaped so that no query can close the script tag
const json = JSON.stringify(rules).replace(/</g, "\\u003c");
writeFileSync("index.html", readFileSync("template.html", "utf8")
  .replace("__RULES__", () => json).replace("__COVERAGE__", () => JSON.stringify(coverage)));
console.log(`index.html: ${rules.length} rules`);

// README tables live between <!-- name --> and <!-- /name -->
const cell = text => text.replaceAll("|", "\\|");
let readme = readFileSync("README.md", "utf8");
for (const folder of ["detections", "hunting"]) {
  const marked = new RegExp(`<!-- ${folder} -->[\\s\\S]*<!-- /${folder} -->`);
  if (!marked.test(readme)) throw new Error(`README.md: markers for "${folder}" are missing`);
  const rows = rules.filter(r => r.folder === folder).map(r =>
    `| ${cell(r.title)} | ${r.techniques.join(", ")} | [KQL](${folder}/${r.name}.kql) · [SPL](${folder}/${r.name}.spl) | ${cell(r.status)} |`);
  const table = ["| Rule | ATT&CK | Query | Status |", "| --- | --- | --- | --- |", ...rows].join("\n");
  readme = readme.replace(marked, () => `<!-- ${folder} -->\n${table}\n<!-- /${folder} -->`);
}
writeFileSync("README.md", readme);
