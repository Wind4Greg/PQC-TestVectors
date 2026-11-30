/*
    Multikey encoding of public and private keys: a multicodec varint prefix
    followed by the raw key bytes, multibase encoded. The PQC keys use
    base64url (multibase prefix "u"), ECDSA P-256 keys use base58btc ("z").

    Codes are from the multicodec table
    (https://github.com/multiformats/multicodec/blob/master/table.csv).

    NOTE: the Falcon and SQIsign codes are NOT yet in the multicodec table
    (checked against the table as of 2026-04). They are placeholders chosen to
    follow the registered SLH-DSA public key codes. There are no private key
    codes for Falcon or SQIsign.

    Run `node lib/multikey.js` to print the byte prefixes for every code.
*/
import varint from "varint";
import { base64url } from "multiformats/bases/base64";
import { base58btc } from "multiformats/bases/base58";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { fileURLToPath } from "node:url";

export const multicodec = {
  // FIPS 204 ML-DSA
  "mldsa-44-pub": 0x1210,
  "mldsa-65-pub": 0x1211,
  "mldsa-87-pub": 0x1212,
  "mldsa-44-priv": 0x1317, // expanded key format
  "mldsa-65-priv": 0x1318,
  "mldsa-87-priv": 0x1319,
  "mldsa-44-priv-seed": 0x131a, // 32 byte seed
  "mldsa-65-priv-seed": 0x131b,
  "mldsa-87-priv-seed": 0x131c,
  // FIPS 205 SLH-DSA (SHA2 "small" variants)
  "slhdsa-sha2-128s-pub": 0x1220,
  "slhdsa-sha2-192s-pub": 0x1224,
  "slhdsa-sha2-256s-pub": 0x1228,
  "slhdsa-sha2-128s-priv": 0x131d,
  "slhdsa-sha2-192s-priv": 0x1321,
  "slhdsa-sha2-256s-priv": 0x1325,
  // Falcon -- unregistered placeholders, see note above
  "falcon-512-pub": 0x122c,
  "falcon-1024-pub": 0x122d,
  // SQIsign -- unregistered placeholders, see note above
  "sqisign-1-pub": 0x122e,
  "sqisign-3-pub": 0x122f,
  "sqisign-5-pub": 0x1230,
  // ECDSA
  "p256-pub": 0x1200,
};

const multibases = { base64url, base58btc };

/** Varint byte prefix for a multicodec name. */
export function prefixBytes(codecName) {
  const code = multicodec[codecName];
  if (code === undefined) {
    throw new Error(`Unknown multicodec: ${codecName}`);
  }
  return new Uint8Array(varint.encode(code));
}

/**
 * Encode raw key bytes as a Multikey multibase string.
 * @param {string} codecName - key in `multicodec`
 * @param {Uint8Array} keyBytes
 * @param {"base64url"|"base58btc"} base
 */
export function encodeMultikey(codecName, keyBytes, base = "base64url") {
  return multibases[base].encode(concatBytes(prefixBytes(codecName), keyBytes));
}

/**
 * Decode a Multikey multibase string, checking its multicodec prefix.
 * @param {string} multibaseKey
 * @param {string} codecName - expected key in `multicodec`
 * @returns {Uint8Array} raw key bytes
 */
export function decodeMultikey(multibaseKey, codecName) {
  const base = multibaseKey[0] === "z" ? base58btc : base64url;
  const bytes = base.decode(multibaseKey);
  const prefix = prefixBytes(codecName);
  if (bytesToHex(bytes.slice(0, prefix.length)) !== bytesToHex(prefix)) {
    throw new Error(`Key does not have the ${codecName} multicodec prefix`);
  }
  return bytes.slice(prefix.length);
}

/** Public key bytes from a `did:key:<multikey>[#fragment]` value. */
export function publicKeyFromDidKey(didKey, codecName) {
  const multibaseKey = didKey.replace(/^did:key:/, "").split("#")[0];
  return decodeMultikey(multibaseKey, codecName);
}

// Print the byte prefixes when run directly
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const name of Object.keys(multicodec)) {
    const code = multicodec[name].toString(16);
    console.log(`${name.padEnd(24)} 0x${code.padEnd(6)} bytes 0x${bytesToHex(prefixBytes(name))}`);
  }
}
