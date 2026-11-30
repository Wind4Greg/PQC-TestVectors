/*
    Run the test vector generation pipeline.

    Usage:
      node tools/generate.js [--suite <s>]... [--family <f>]... [--verify-only] [--check]

    Steps: commonAlgs.js, create.js, verify.js, then (when no suite or family
    filter is given) the ECDSA P-256 cross-check and the export to the spec
    layout.

      --verify-only  only verify the committed test vectors; changes nothing
      --check        regenerate, then fail if any file under output/ changed
                     (all signatures are deterministic, so regenerating must
                     give byte-identical files)

    Exits non-zero if any step fails.
*/
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import { repoPath } from "../lib/paths.js";

const { values } = parseArgs({
  options: {
    suite: { type: "string", short: "s", multiple: true },
    family: { type: "string", short: "f", multiple: true },
    "verify-only": { type: "boolean", default: false },
    check: { type: "boolean", default: false },
  },
});
const filterArgs = [
  ...(values.suite ?? []).flatMap((s) => ["--suite", s]),
  ...(values.family ?? []).flatMap((f) => ["--family", f]),
];
const filtered = filterArgs.length > 0;

const steps = values["verify-only"]
  ? [["verify.js", ...filterArgs], ...(filtered ? [] : [["tools/ecdsaP256Check.js", "--verify-only"]])]
  : [
      ["commonAlgs.js", ...filterArgs],
      ["create.js", ...filterArgs],
      ["verify.js", ...filterArgs],
      ...(filtered ? [] : [["tools/ecdsaP256Check.js"], ["tools/exportQRSpec.js"]]),
    ];

// sha256 of every file under output/, keyed by relative path
async function snapshot() {
  const root = repoPath("output");
  const result = {};
  for (const entry of await readdir(root, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const file = path.join(entry.parentPath, entry.name);
    result[path.relative(root, file)] = createHash("sha256").update(await readFile(file)).digest("hex");
  }
  return result;
}

const before = values.check ? await snapshot() : null;

for (const [script, ...args] of steps) {
  console.log(`=== ${script} ${args.join(" ")}`);
  const { status } = spawnSync(process.execPath, [repoPath(script), ...args], {
    stdio: "inherit",
  });
  if (status !== 0) {
    console.error(`${script} failed (exit ${status})`);
    process.exit(1);
  }
}

if (before) {
  const after = await snapshot();
  const changed = [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter((f) => before[f] !== after[f])
    .sort();
  if (changed.length > 0) {
    console.error(`=== check: ${changed.length} output file(s) changed:`);
    for (const f of changed) console.error(`  ${f}`);
    process.exit(1);
  }
  console.log(`=== check: all ${Object.keys(after).length} output files unchanged`);
}
