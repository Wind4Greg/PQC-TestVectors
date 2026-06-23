/*

Signature checking for SLH-DSA with @noble and how to control randomness.

*/

import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256s,
} from "@noble/post-quantum/slh-dsa.js";
import { randomBytes } from "@noble/post-quantum/utils.js";
import * as utils from "@noble/hashes/utils.js";
const { bytesToHex, concatBytes, equalBytes, hexToBytes } = utils;

const keys128 = slh_dsa_sha2_128s.keygen();
const keys192 = slh_dsa_sha2_192s.keygen();
const keys256 = slh_dsa_sha2_256s.keygen();

// Example Signature and verification.
const msg = new TextEncoder().encode('hello noble');
let startTime = new Date();
const signOpts = {extraEntropy: false};
const sig = slh_dsa_sha2_128s.sign(msg, keys128.secretKey, signOpts);
const sig2 = slh_dsa_sha2_128s.sign(msg, keys128.secretKey, signOpts);
let endTime = new Date();
console.log(`Time to generate two signatures: ${endTime - startTime}`);
console.log("Example signature 1:");
console.log(bytesToHex(sig).slice(0, 128));
console.log("Example signature 2:");
console.log(bytesToHex(sig2).slice(0, 128));
// startTime = new Date();
// const isValid = slh_dsa_sha2_128s.verify(sig, msg, keys128.publicKey);
// endTime = new Date();
// console.log(`Signature validation time: ${endTime - startTime}`);
// console.log(`Signature valid: ${isValid}`);
