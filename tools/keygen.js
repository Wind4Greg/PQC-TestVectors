/*
    Generate new key pairs for the non-SD test vectors, or check the
    committed ones.

    Usage:
      node tools/keygen.js [--family MLDSA|SLHDSA|FALCON]...   generate
      node tools/keygen.js --check                              check input/

    Generating writes temp/Keys<family>.json with fresh random keys. The keys
    in input/ are the ones the test vectors use; copy a generated file there
    by hand only if you really want new keys (every test vector, and the
    selective disclosure test vectors in the spec, will change).

    --check confirms that every key in input/Keys{MLDSA,SLHDSA,FALCON}.json
    is self-consistent: the multibase values encode the hex values with the
    right multicodec prefix, and ML-DSA keys regenerate from their seed.

    SQIsign keys were generated externally (see lib/sqisign.js) and are not
    handled here.
*/
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256s,
} from "@noble/post-quantum/slh-dsa.js";
import { falcon512padded, falcon1024padded } from "@noble/post-quantum/falcon.js";
import { randomBytes } from "@noble/post-quantum/utils.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { encodeMultikey } from "../lib/multikey.js";
import { repoPath } from "../lib/paths.js";

// Field order matches the committed key files.
const families = {
  MLDSA: {
    seedLength: 32,
    params: [
      { keyName: "mldsa44", alg: ml_dsa44, pub: "mldsa-44-pub", priv: "mldsa-44-priv", seed: "mldsa-44-priv-seed" },
      { keyName: "mldsa65", alg: ml_dsa65, pub: "mldsa-65-pub", priv: "mldsa-65-priv", seed: "mldsa-65-priv-seed" },
      { keyName: "mldsa87", alg: ml_dsa87, pub: "mldsa-87-pub", priv: "mldsa-87-priv", seed: "mldsa-87-priv-seed" },
    ],
  },
  SLHDSA: {
    params: [
      { keyName: "slh128s", alg: slh_dsa_sha2_128s, pub: "slhdsa-sha2-128s-pub", priv: "slhdsa-sha2-128s-priv" },
      { keyName: "slh192s", alg: slh_dsa_sha2_192s, pub: "slhdsa-sha2-192s-pub", priv: "slhdsa-sha2-192s-priv" },
      { keyName: "slh256s", alg: slh_dsa_sha2_256s, pub: "slhdsa-sha2-256s-pub", priv: "slhdsa-sha2-256s-priv" },
    ],
  },
  FALCON: {
    seedLength: 48,
    params: [
      { keyName: "falcon512", alg: falcon512padded, pub: "falcon-512-pub" },
      { keyName: "falcon1024", alg: falcon1024padded, pub: "falcon-1024-pub" },
    ],
  },
};

// The key file entry for a key pair (and the seed when the format has one).
function keyEntry(p, { publicKey, secretKey }, seed) {
  const entry = { publicKeyHex: bytesToHex(publicKey) };
  if (p.seed) entry.secretSeedHex = bytesToHex(seed);
  entry.secretKeyHex = bytesToHex(secretKey);
  entry.publicKeyMultibase = encodeMultikey(p.pub, publicKey);
  if (p.priv) entry.secretKeyMultibase = encodeMultikey(p.priv, secretKey);
  if (p.seed) entry.secretSeedMultibase = encodeMultikey(p.seed, seed);
  return entry;
}

const { values } = parseArgs({
  options: {
    family: { type: "string", short: "f", multiple: true },
    check: { type: "boolean", default: false },
  },
});
const selected = values.family?.flatMap((f) => f.split(",")) ?? Object.keys(families);
for (const f of selected) {
  if (!families[f]) {
    console.error(`Unknown family ${f}; use one of ${Object.keys(families).join(", ")}`);
    process.exit(2);
  }
}

let failures = 0;
for (const family of selected) {
  const { seedLength, params } = families[family];
  const file = `Keys${family}.json`;
  if (values.check) {
    const committed = JSON.parse(await readFile(repoPath(`input/${file}`), "utf8"));
    for (const p of params) {
      const c = committed[p.keyName];
      const keys = c.secretSeedHex
        ? p.alg.keygen(hexToBytes(c.secretSeedHex))
        : { publicKey: hexToBytes(c.publicKeyHex), secretKey: hexToBytes(c.secretKeyHex) };
      const expected = keyEntry(p, keys, c.secretSeedHex && hexToBytes(c.secretSeedHex));
      // Only compare the fields the committed entry has
      const bad = Object.keys(c).filter((k) => c[k] !== expected[k]);
      console.log(`input/${file} ${p.keyName}: ${bad.length === 0 ? "consistent" : "MISMATCH in " + bad.join(", ")}`);
      if (bad.length > 0) failures++;
    }
  } else {
    const seed = seedLength ? randomBytes(seedLength) : undefined;
    const allKeys = {};
    for (const p of params) {
      allKeys[p.keyName] = keyEntry(p, p.alg.keygen(seed), seed);
    }
    await mkdir(repoPath("temp/"), { recursive: true });
    await writeFile(repoPath(`temp/${file}`), JSON.stringify(allKeys, null, 2));
    console.log(`Wrote temp/${file}`);
  }
}
if (failures > 0) process.exit(1);
