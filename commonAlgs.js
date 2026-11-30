/*
    Test vectors for the common algorithms: Transformation, Proof
    Configuration and Hashing.

    Usage:
      node commonAlgs.js [--suite <cryptosuite>]... [--family <family>]...

    Writes to output/commonAlgs/:
      transform-<canonScheme>-<hash>.txt   one per canonicalization/hash pair
      proofConfig-<cryptosuite>.txt        one per suite; the proof options
                                           contain the cryptosuite name and
                                           the issuer's key
      hashing-combined.json                hash data (hex) for every suite

    hashing-combined.json is updated in place, so running a subset of suites
    leaves the other entries alone.
*/
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { bytesToHex } from "@noble/hashes/utils.js";
import { hashDocument } from "./lib/diCommon.js";
import { loadUnsignedDocument, proofOptionsFor } from "./lib/inputs.js";
import { repoPath } from "./lib/paths.js";
import { loadKeys, selectSuites, suites } from "./lib/suites.js";

const outDir = repoPath("output/commonAlgs/");
const hashingFile = outDir + "hashing-combined.json";

const { selected } = selectSuites();
const document = await loadUnsignedDocument();
await mkdir(outDir, { recursive: true });

let allHashes = {};
try {
  allHashes = JSON.parse(await readFile(hashingFile, "utf8"));
} catch {
  // no existing file
}

for (const suite of selected) {
  const { publicKeyMultibase } = await loadKeys(suite);
  const proofOptions = await proofOptionsFor(suite, publicKeyMultibase);
  const { docCanon, proofCanon, hashData } = await hashDocument(
    document,
    proofOptions,
    suite,
  );
  await writeFile(outDir + `transform-${suite.canonScheme}-${suite.hash}.txt`, docCanon);
  await writeFile(outDir + `proofConfig-${suite.cryptosuite}.txt`, proofCanon);
  allHashes[suite.cryptosuite] = bytesToHex(hashData);
  console.log(`${suite.cryptosuite}: ${bytesToHex(hashData)}`);
}

// Keep the registry order
const ordered = {};
for (const { cryptosuite } of suites) {
  if (cryptosuite in allHashes) ordered[cryptosuite] = allHashes[cryptosuite];
}
await writeFile(hashingFile, JSON.stringify(ordered, null, 2));
