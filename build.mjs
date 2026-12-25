// Builds index.html and the README tables from the .kql and .spl files. Run: node build.mjs
import { readFileSync, readdirSync, writeFileSync } from "node:fs";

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

const rules = ["detections", "hunting"].flatMap(folder =>
  readdirSync(folder).filter(f => f.endsWith(".kql")).sort().map(file => {
    const name = file.slice(0, -4);
    const kql = read(`${folder}/${file}`);
    const spl = read(`${folder}/${name}.spl`);
    const m = kql.meta;
    for (const key of ["Title", "ATT&CK", "Status", "Data", "False positives", "Blind spots", "Source"])
      if (!m[key]) throw new Error(`${folder}/${file}: header "${key}" is missing`);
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

// "<" is escaped so that no query can close the script tag
const json = JSON.stringify(rules).replace(/</g, "\\u003c");
writeFileSync("index.html", readFileSync("template.html", "utf8").replace("__RULES__", () => json));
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
