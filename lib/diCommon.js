/*
    VC Data Integrity common algorithms for the non-selective disclosure case:
    Proof Configuration, Transformation, and Hashing, plus the Create Proof and
    Verify Proof procedures built from them.

    See VC-Data-Integrity "Common Algorithms" and the VC-DI-Quantum-Resistant
    "Algorithms" section. A suite is parameterized by `canonScheme` ("rdfc" or
    "jcs"), `hash` ("sha256", "sha384" or "sha512"), and a signature algorithm.
*/
import jsonld from "jsonld"; // For RDFC
import canonicalize from "canonicalize"; // For JCS
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { localLoader } from "./documentLoader.js";

jsonld.documentLoader = localLoader; // Local loader for JSON-LD

const hashFunctions = { sha256, sha384, sha512 };

function hashFunction(hash) {
  const func = hashFunctions[hash];
  if (!func) {
    throw new Error(`Unsupported hash function: ${hash}`);
  }
  return func;
}

/**
 * Canonicalize a JSON or JSON-LD document.
 * @param {object} document
 * @param {"rdfc"|"jcs"} canonScheme
 * @param {string} hash - message digest used by RDFC-1.0 (ignored for JCS)
 * @returns {Promise<string>}
 */
async function canonize(document, canonScheme, hash) {
  switch (canonScheme) {
    case "rdfc":
      hashFunction(hash); // validate
      return jsonld.canonize(document, {
        canonizeOptions: {
          algorithm: "RDFC-1.0",
          messageDigestAlgorithm: hash,
          maxWorkFactor: 1,
          maxDeepIterations: -1,
          signal: null,
        },
      });
    case "jcs":
      return canonicalize(document);
    default:
      throw new Error(`Bad canonicalization option: ${canonScheme}`);
  }
}

/** Proof Configuration: canonicalize the proof options. */
export async function proofConfig(
  proofOptions,
  canonScheme = "rdfc",
  hash = "sha256",
) {
  return canonize(proofOptions, canonScheme, hash);
}

/** Transformation: canonicalize the unsecured document. */
export async function transform(document, canonScheme = "rdfc", hash = "sha256") {
  return canonize(document, canonScheme, hash);
}

/**
 * Hashing: hash the canonical proof configuration and the transformed
 * document with the suite's hash function and concatenate the results
 * (proof config hash first).
 * @returns {Uint8Array}
 */
export function hashing(transformedDocument, canonicalProofConfig, hash = "sha256") {
  const encoder = new TextEncoder();
  const hashFunc = hashFunction(hash);
  const docHash = hashFunc(encoder.encode(transformedDocument));
  const proofHash = hashFunc(encoder.encode(canonicalProofConfig));
  return concatBytes(proofHash, docHash);
}

/**
 * Run Transformation, Proof Configuration and Hashing for a document and a
 * set of proof options (which must not contain `proofValue`). The proof
 * options get the document's `@context` for RDFC canonicalization.
 * @returns {Promise<{docCanon: string, proofCanon: string, hashData: Uint8Array}>}
 */
export async function hashDocument(document, proofOptions, { canonScheme, hash }) {
  const docCanon = await transform(document, canonScheme, hash);
  const proofCanon = await proofConfig(
    { ...proofOptions, "@context": document["@context"] },
    canonScheme,
    hash,
  );
  const hashData = hashing(docCanon, proofCanon, hash);
  return { docCanon, proofCanon, hashData };
}

/**
 * Create Proof: returns the signed document plus the intermediate values.
 * With `injectContext` (set by the jcs suites), the proof gets the
 * document's `@context`. This doesn't change the proof value, since Proof
 * Configuration hashes the document's `@context` either way.
 * @param {object} document - unsecured document
 * @param {object} proofOptions - proof options without `proofValue`
 * @param {object} params - { canonScheme, hash, sign(hashData) => bytes,
 *   encode(bytes) => string, injectContext (default false) }
 */
export async function createProof(document, proofOptions, params) {
  const { docCanon, proofCanon, hashData } = await hashDocument(
    document,
    proofOptions,
    params,
  );
  const signature = params.sign(hashData);
  const proof = { ...proofOptions };
  if (params.injectContext && document["@context"] !== undefined) {
    proof["@context"] = document["@context"];
  }
  proof.proofValue = params.encode(signature);
  const signedDocument = { ...document, proof };
  return { docCanon, proofCanon, hashData, signature, signedDocument };
}

/** A JSON-LD `@context` value as an array. */
const contextArray = (ctx) => (Array.isArray(ctx) ? ctx : [ctx]);

/**
 * True if the `@context` value `ctx` starts with all the values of `prefix`,
 * in the same order.
 */
export function contextStartsWith(ctx, prefix) {
  const a = contextArray(ctx);
  const p = contextArray(prefix);
  return p.length <= a.length &&
    p.every((v, i) => JSON.stringify(v) === JSON.stringify(a[i]));
}

/**
 * Verify Proof: recompute the hash data for a signed document and check the
 * signature with `params.verify(signature, hashData)`. With `hoistContext`
 * (set by the jcs suites) and a proof `@context`, the document's `@context`
 * must start with the proof's, and the document is then verified with the
 * proof's `@context`.
 * @returns {Promise<{verified: boolean, hashData: Uint8Array|null}>}
 */
export async function verifyProof(signedDocument, params) {
  let { proof, ...document } = signedDocument;
  const { proofValue, ...proofOptions } = proof;
  if (params.hoistContext && proofOptions["@context"] !== undefined) {
    if (document["@context"] === undefined ||
      !contextStartsWith(document["@context"], proofOptions["@context"])) {
      return { verified: false, hashData: null };
    }
    document = { ...document, "@context": proofOptions["@context"] };
  }
  const { hashData } = await hashDocument(document, proofOptions, params);
  const signature = params.decode(proofValue);
  return { verified: params.verify(signature, hashData), hashData };
}
