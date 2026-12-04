/*
    Cross-check of the common algorithms in lib/diCommon.js against the
    VC-DI-ECDSA cryptosuites "ecdsa-rdfc-2019" and "ecdsa-jcs-2019" (P-256),
    using the key pair from the VC-DI-ECDSA test vectors.

    Usage:
      node tools/ecdsaP256Check.js [--verify-only]

    Signs input/unsigned.json (the "alumni" credential) with both suites,
    writes the intermediate values and the signed document to
    output/ecdsa-<canon>-2019-p256/alumni/, then verifies the signed document
    using only the public key from its verification method. ECDSA signing in
    @noble/curves is deterministic (RFC 6979). Exits non-zero on failure.
*/
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { base58btc } from "multiformats/bases/base58";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { createProof, verifyProof } from "../lib/diCommon.js";
import { publicKeyFromDidKey } from "../lib/multikey.js";
import { repoPath } from "../lib/paths.js";

const { values } = parseArgs({
  options: { "verify-only": { type: "boolean", default: false } },
});

const publicKeyMultibase = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP";
const privateKey = hexToBytes(
  "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
);
const hash = "sha256";
// @noble/curves hashes outside the algorithm here, hence prehash: false
const sigOpts = { prehash: false, lowS: false };

const tests = [
  { cryptosuite: "ecdsa-rdfc-2019", canonScheme: "rdfc", outputDir: "output/ecdsa-rdfc-2019-p256/alumni/" },
  { cryptosuite: "ecdsa-jcs-2019", canonScheme: "jcs", outputDir: "output/ecdsa-jcs-2019-p256/alumni/" },
];

let failures = 0;
for (const test of tests) {
  const baseDir = repoPath(test.outputDir);
  const signedFile = baseDir + "signedECDSAP256.json";

  if (!values["verify-only"]) {
    await mkdir(baseDir, { recursive: true });
    const document = JSON.parse(await readFile(repoPath("input/unsigned.json"), "utf8"));
    const proofOptions = {
      ...JSON.parse(await readFile(repoPath("input/proofOptions.json"), "utf8")),
      cryptosuite: test.cryptosuite,
      verificationMethod: `did:key:${publicKeyMultibase}#${publicKeyMultibase}`,
    };
    const { docCanon, proofCanon, hashData, signature, signedDocument } =
      await createProof(document, proofOptions, {
        canonScheme: test.canonScheme,
        hash,
        injectContext: test.canonScheme === "jcs",
        sign: (msg) => p256.sign(sha256(msg), privateKey, sigOpts),
        encode: (bytes) => base58btc.encode(bytes),
      });
    await writeFile(baseDir + "transformDocECDSAP256.txt", docCanon);
    await writeFile(baseDir + "proofCanonECDSAP256.txt", proofCanon);
    await writeFile(baseDir + "combinedHashECDSAP256.txt", bytesToHex(hashData));
    await writeFile(baseDir + "sigHexECDSAP256.txt", bytesToHex(signature));
    await writeFile(baseDir + "sigBTC58ECDSAP256.txt", base58btc.encode(signature));
    await writeFile(signedFile, JSON.stringify(signedDocument, null, 2));
  }

  const signedDocument = JSON.parse(await readFile(signedFile, "utf8"));
  const publicKey = publicKeyFromDidKey(signedDocument.proof.verificationMethod, "p256-pub");
  const { verified } = await verifyProof(signedDocument, {
    canonScheme: test.canonScheme,
    hash,
    hoistContext: test.canonScheme === "jcs",
    decode: (str) => base58btc.decode(str),
    verify: (sig, msg) => p256.verify(sig, sha256(msg), publicKey, sigOpts),
  });
  console.log(`${test.cryptosuite} (P-256): verified: ${verified}`);
  if (!verified) failures++;
}
if (failures > 0) process.exit(1);
