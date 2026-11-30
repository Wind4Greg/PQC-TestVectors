/*
    Shared inputs for the non-SD test vectors: the unsigned document and the
    proof options template, and building a suite's proof options.
*/
import { readFile } from "node:fs/promises";
import { repoPath } from "./paths.js";

export const unsignedDocFile = "input/employmentAuth.json";
export const proofOptionsFile = "input/proofOptions.json";

export async function readJSON(rel) {
  return JSON.parse(await readFile(repoPath(rel), "utf8"));
}

/** The unsigned input document. */
export const loadUnsignedDocument = () => readJSON(unsignedDocFile);

/**
 * Proof options for a suite: the template with the cryptosuite name and the
 * issuer's did:key verification method filled in.
 */
export async function proofOptionsFor(suite, publicKeyMultibase) {
  const template = await readJSON(proofOptionsFile);
  return {
    ...template,
    cryptosuite: suite.cryptosuite,
    verificationMethod: "did:key:" + publicKeyMultibase,
  };
}
