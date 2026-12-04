/*
    Verify the signed test vector documents for the non-SD quantum resistant
    cryptosuites (VC-DI-Quantum-Resistant, "Verify Proof").

    Usage:
      node verify.js [--suite <cryptosuite>]... [--family <family>]...

    Reads output/<cryptosuite>/signed-<cryptosuite>.json and verifies it
    using only the document itself: the public key comes from the proof's
    did:key verification method.

    There is no SQIsign verifier, so for SQIsign the check is that the
    recomputed hash data maps to the externally generated signature that is
    in the proof (see lib/sqisign.js).

    Exits non-zero if any document fails.
*/
import { readFile } from "node:fs/promises";
import { base64url } from "multiformats/bases/base64";
import { verifyProof } from "./lib/diCommon.js";
import { publicKeyFromDidKey } from "./lib/multikey.js";
import { selectSuites, signedDocPath } from "./lib/suites.js";
import { bytesToHex } from "@noble/hashes/utils.js";

const { selected } = selectSuites();

let failures = 0;
for (const suite of selected) {
  const file = signedDocPath(suite);
  const signedDocument = JSON.parse(await readFile(file, "utf8"));
  if (signedDocument.proof.cryptosuite !== suite.cryptosuite) {
    throw new Error(`${file}: proof cryptosuite is ${signedDocument.proof.cryptosuite}`);
  }
  const publicKey = publicKeyFromDidKey(
    signedDocument.proof.verificationMethod,
    suite.codec,
  );
  const verify = suite.signer.verify
    ? (sig, msg) => suite.signer.verify(sig, msg, publicKey)
    : (sig, msg) => bytesToHex(suite.signer.sign(msg)) === bytesToHex(sig);
  let verified;
  try {
    ({ verified } = await verifyProof(signedDocument, {
      canonScheme: suite.canonScheme,
      hash: suite.hash,
      hoistContext: suite.hoistContext,
      decode: (str) => base64url.decode(str),
      verify,
    }));
  } catch (err) {
    console.error(`${suite.cryptosuite}: ${err.message}`);
    verified = false;
  }
  const note = suite.signer.verify ? "" : " (no verifier: checked against the external signature)";
  console.log(`${suite.cryptosuite}: verified: ${verified}${note}`);
  if (!verified) failures++;
}
if (failures > 0) {
  console.error(`${failures} document(s) failed to verify`);
  process.exit(1);
}
