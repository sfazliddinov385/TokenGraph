// Check the unmodified KQL against the table schemas used by the native fixtures.
const fs = require("node:fs");
const path = require("node:path");
const pkg = path.dirname(require.resolve("@kusto/language-service-next/package.json"));
require(path.join(pkg, "bridge.min.js"));
require(path.join(pkg, "Kusto.Language.Bridge.min.js"));

const { schemas, queries } = JSON.parse(fs.readFileSync(0, "utf8"));
const symbols = Kusto.Language.Symbols;
const tables = Object.entries(schemas).map(([name, fields]) => {
  const columns = Object.entries(fields).map(([column, type]) => column + ":" + type);
  return new symbols.TableSymbol.$ctor7(name, "(" + columns.join(", ") + ")", null);
});
const db = new symbols.DatabaseSymbol.ctor("TokenGraphFixtures", tables);
const state = Kusto.Language.GlobalState.Default.WithDatabase(db);
for (const [name, query] of Object.entries(queries)) {
  const diagnostics = Kusto.Language.KustoCode.ParseAndAnalyze(query, state).GetDiagnostics();
  let errors = 0;
  for (let i = 0; i < diagnostics.Count; i++) {
    const d = diagnostics.getItem(i);
    if (String(d.Severity).toLowerCase() === "error") {
      const line = query.slice(0, d.Start).split("\n").length;
      console.error(name + ":" + line + " " + d.Message);
      errors++;
    }
  }
  if (errors) process.exitCode = 1;
  else console.log(name + " schema check passed");
}
