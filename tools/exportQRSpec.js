/*
    Export the non-SD test vectors in the layout used by the VC-DI-Quantum-
    Resistant specification (https://github.com/w3c/vc-di-quantum-resistant)
    testVectors/ directory.

    Usage:
      node tools/exportQRSpec.js [--out <dir>]

    Writes (default out: output/qr-spec):
      inputs/employmentAuth.json, inputs/proofOptions-general.json,
      inputs/proofOptions-slhdsa128-rdfc-2024.json, inputs/Keys<family>.json
      commonAlgs/transform-*.txt, commonAlgs/proofConfig-<suite>.txt,
      commonAlgs/hashing-combined.json
      <suite>/signed-<suite>.json

    The spec shows the security category 1/2 suites and ML-DSA-65 (category
    3, which also has a selective disclosure suite, mldsa65-sd-2024), so only
    those are exported, and each key file only has those parameter sets'
    keys.

    SQIsign is NOT exported: its test vectors in the spec are maintained
    separately (they come from the SQIsign reference implementation). Shared
    files are merged rather than overwritten: if <out>/commonAlgs/
    hashing-combined.json already exists, entries for suites this script
    doesn't export (e.g. SQIsign) are kept. So update the spec by exporting
    straight into it:
      node tools/exportQRSpec.js --out <spec repo>/testVectors

    NOTE: inputs/Keys*.json in the spec are shared with the selective
    disclosure (pqc-sd) test vectors, which must use the same keys.
*/
import { mkdir, readFile, writeFile, copyFile } from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";
import { repoPath } from "../lib/paths.js";
import { proofOptionsFile, unsignedDocFile } from "../lib/inputs.js";
import { signedDocPath, suites } from "../lib/suites.js";

// SQIsign is maintained separately in the spec, see above
const SPEC_PARAMETER_SETS = ["mldsa44", "mldsa65", "slhdsa128", "falcon512"];
// Suite whose filled in proof options the spec shows as an example
const PROOF_OPTIONS_EXAMPLE = "slhdsa128-rdfc-2024";
// Transformation outputs the spec shows (for JCS the hash doesn't matter)
const SPEC_TRANSFORMS = ["jcs-sha256", "rdfc-sha256", "rdfc-sha384", "rdfc-sha512"];

const { values } = parseArgs({
  options: { out: { type: "string", short: "o", default: "output/qr-spec" } },
});
const outDir = path.resolve(repoPath(), values.out);

const specSuites = suites.filter((s) => SPEC_PARAMETER_SETS.includes(s.name));
const readJSON = async (file) => JSON.parse(await readFile(file, "utf8"));
const written = [];

async function write(rel, data) {
  const file = path.join(outDir, rel);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, typeof data === "string" ? data : JSON.stringify(data, null, 2));
  written.push(rel);
}
async function copy(fromFile, toRel) {
  const file = path.join(outDir, toRel);
  await mkdir(path.dirname(file), { recursive: true });
  await copyFile(fromFile, file);
  written.push(toRel);
}

// Inputs
await copy(repoPath(unsignedDocFile), "inputs/employmentAuth.json");
await copy(repoPath(proofOptionsFile), "inputs/proofOptions-general.json");
const example = specSuites.find((s) => s.cryptosuite === PROOF_OPTIONS_EXAMPLE);
const { proofValue, ...exampleOptions } = (await readJSON(signedDocPath(example))).proof;
await write(`inputs/proofOptions-${PROOF_OPTIONS_EXAMPLE}.json`, exampleOptions);
for (const keyFile of [...new Set(specSuites.map((s) => s.keyFile))]) {
  const allKeys = await readJSON(repoPath(keyFile));
  const keys = {};
  for (const s of specSuites.filter((x) => x.keyFile === keyFile)) {
    keys[s.keyName] = allKeys[s.keyName];
  }
  await write(`inputs/${path.basename(keyFile)}`, keys);
}

// Common algorithms
const commonDir = repoPath("output/commonAlgs/");
for (const t of SPEC_TRANSFORMS) {
  await copy(commonDir + `transform-${t}.txt`, `commonAlgs/transform-${t}.txt`);
}
const allHashes = await readJSON(commonDir + "hashing-combined.json");
// Merge into an existing file, keeping entries for suites not exported here
let hashes = {};
try {
  hashes = await readJSON(path.join(outDir, "commonAlgs/hashing-combined.json"));
} catch {
  // no existing file
}
for (const s of specSuites) {
  await copy(commonDir + `proofConfig-${s.cryptosuite}.txt`, `commonAlgs/proofConfig-${s.cryptosuite}.txt`);
  hashes[s.cryptosuite] = allHashes[s.cryptosuite];
}
const kept = Object.keys(hashes).filter((k) => !specSuites.some((s) => s.cryptosuite === k));
if (kept.length > 0) console.log(`hashing-combined.json: kept existing entries for ${kept.join(", ")}`);
await write("commonAlgs/hashing-combined.json", hashes);

// Signed documents
for (const s of specSuites) {
  await copy(signedDocPath(s), `${s.cryptosuite}/signed-${s.cryptosuite}.json`);
}

console.log(`Wrote ${written.length} files to ${outDir}`);
