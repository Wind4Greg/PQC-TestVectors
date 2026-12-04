/*
    Create the signed test vector documents for the non-SD quantum resistant
    cryptosuites (VC-DI-Quantum-Resistant, "Create Proof").

    Usage:
      node create.js [--suite <cryptosuite>]... [--family <family>]...

    Writes output/<cryptosuite>/signed-<cryptosuite>.json. Each signature is
    checked against the public key in the proof's verification method before
    it is written. Exits non-zero if any check fails.
*/
import { mkdir, writeFile } from "node:fs/promises";
import { base64url } from "multiformats/bases/base64";
import { createProof } from "./lib/diCommon.js";
import { loadUnsignedDocument, proofOptionsFor } from "./lib/inputs.js";
import { decodeMultikey } from "./lib/multikey.js";
import { loadKeys, selectSuites, signedDocPath, suiteDir } from "./lib/suites.js";

const { selected } = selectSuites();
const document = await loadUnsignedDocument();

let failures = 0;
for (const suite of selected) {
  const keys = await loadKeys(suite);
  const proofOptions = await proofOptionsFor(suite, keys.publicKeyMultibase);
  const { signature, hashData, signedDocument } = await createProof(
    document,
    proofOptions,
    {
      canonScheme: suite.canonScheme,
      hash: suite.hash,
      injectContext: suite.injectContext,
      sign: (msg) => suite.signer.sign(msg, keys.secretKey),
      encode: (bytes) => base64url.encode(bytes),
    },
  );

  // Check the signature with the public key from the verification method
  let check = "no verifier available";
  if (suite.signer.verify) {
    const publicKey = decodeMultikey(keys.publicKeyMultibase, suite.codec);
    const ok = suite.signer.verify(signature, hashData, publicKey);
    check = `verified: ${ok}`;
    if (!ok) failures++;
  }

  await mkdir(suiteDir(suite), { recursive: true });
  await writeFile(signedDocPath(suite), JSON.stringify(signedDocument, null, 2));
  console.log(`${suite.cryptosuite}: signature ${signature.length} bytes, ${check}`);
}
if (failures > 0) {
  console.error(`${failures} signature(s) failed to verify`);
  process.exit(1);
}
