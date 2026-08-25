/*

Checking signatures and seeing how in include
specific randomness for ML-DSA from @noble.

*/

import { mkdir, readFile, writeFile } from "fs/promises";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes } from "@noble/post-quantum/utils.js";
import * as utils from "@noble/hashes/utils.js";
const { bytesToHex, concatBytes, equalBytes, hexToBytes } = utils;



// const seed = randomBytes(32); // seed is optional
const seed = hexToBytes("5a8aab750c4d288974ec3f846f224db0acd40a56b87a7bf66893a2758a628996");
console.log(`seed: ${bytesToHex(seed)}`);
const keys44 = ml_dsa44.keygen(seed);
const keys65 = ml_dsa65.keygen(seed);
const keys87 = ml_dsa87.keygen(seed);

const msg = new TextEncoder().encode('hello noble');
// Can set the random value used internally. Must be 32 bytes long.
const extraRand = new Uint8Array(32); // all zeros
// extraRand[0]  = 4; // just trying a value.
// Does he accept a ctx option? No effect.
const ctx  = hexToBytes("cafe0123");
const sig = ml_dsa44.sign(msg, keys44.secretKey, {extraEntropy: extraRand}, ctx);
console.log(`signature1:  ${bytesToHex(sig)}\n`);
const sig2 = ml_dsa44.sign(msg, keys44.secretKey, {extraEntropy: false});
console.log(`signature2:  ${bytesToHex(sig2)}\n`);
// const isValid = ml_dsa65.verify(sig, msg, keys.publicKey);
