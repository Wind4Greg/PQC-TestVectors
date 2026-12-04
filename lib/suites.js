/*
    Registry of the non-SD cryptosuites from VC-DI-Quantum-Resistant, and
    command line selection of which suites a script should run.

    Hash function per claimed security category:

    | Sec Strength | Hash Function |
    |--------------|---------------|
    | Cat 1 or 2   | SHA-256       |
    | Cat 3 or 4   | SHA-384       |
    | Cat 5        | SHA-512       |

    FIPS 204 ML-DSA:

    | Name     | Private Key | Public Key | Signature Size | Sec Strength |
    |----------|-------------|------------|----------------|--------------|
    |ML-DSA-44 | 2528        | 1312       | 2420           | Category 2   |
    |ML-DSA-65 | 4000        | 1952       | 3293           | Category 3   |
    |ML-DSA-87 | 4864        | 2592       | 4595           | Category 5   |

    FIPS 205 SLH-DSA:

    | Name             | Private Key | Public Key | Signature Size | Sec Strength |
    |------------------|-------------|------------|----------------|--------------|
    |SLH-DSA-SHA2-128s |   64        | 32         | 7856           | Category 1   |
    |SLH-DSA-SHA2-192s |   96        | 48         | 16224          | Category 3   |
    |SLH-DSA-SHA2-256s |   128       | 64         | 29792          | Category 5   |

    Falcon (fixed length "padded" signatures):

    | Name        | Private Key | Public Key | Signature Size | Sec Strength |
    |-------------|-------------|------------|----------------|--------------|
    | FALCON-512  | 1281        | 897        | 666            | Category 1   |
    | FALCON-1024 | 2305        | 1793       | 1280           | Category 5   |

    SQIsign: see lib/sqisign.js.

    Usage from scripts: selectSuites() returns the suites chosen with
        --suite <cryptosuite>   (repeatable or a comma list)
        --family <family>       (MLDSA, SLHDSA, FALCON, SQIsign)
    and all suites when neither option is given.
*/
import { parseArgs } from "node:util";
import { readFile } from "node:fs/promises";
import { hexToBytes } from "@noble/hashes/utils.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256s,
} from "@noble/post-quantum/slh-dsa.js";
import { falcon512padded, falcon1024padded } from "@noble/post-quantum/falcon.js";
import { repoPath } from "./paths.js";
import { sqisign1External } from "./sqisign.js";

// Wrap a @noble/post-quantum algorithm as a signer.
//
// `extraEntropy: false` gives deterministic signatures so the test vectors are
// reproducible:
//  - ML-DSA: the deterministic variant of FIPS 204 (rnd = 32 zero bytes).
//  - SLH-DSA: the deterministic variant of FIPS 205 (opt_rand = PK.seed).
//  - Falcon: there is no standardized deterministic mode; @noble uses an
//    all-zero 48-byte seed. This is for reproducible test vectors only and
//    must not be done in real use.
function nobleSigner(alg, signOpts) {
  return {
    sign: (msg, secretKey) => alg.sign(msg, secretKey, signOpts),
    verify: (sig, msg, publicKey) => alg.verify(sig, msg, publicKey),
  };
}
const deterministic = { extraEntropy: false };

// One entry per parameter set; each gives an -rdfc- and a -jcs- suite.
const parameterSets = [
  { family: "MLDSA", name: "mldsa44", hash: "sha256", keyFile: "input/KeysMLDSA.json", keyName: "mldsa44", codec: "mldsa-44-pub", signer: nobleSigner(ml_dsa44, deterministic) },
  { family: "MLDSA", name: "mldsa65", hash: "sha384", keyFile: "input/KeysMLDSA.json", keyName: "mldsa65", codec: "mldsa-65-pub", signer: nobleSigner(ml_dsa65, deterministic) },
  { family: "MLDSA", name: "mldsa87", hash: "sha512", keyFile: "input/KeysMLDSA.json", keyName: "mldsa87", codec: "mldsa-87-pub", signer: nobleSigner(ml_dsa87, deterministic) },
  { family: "SLHDSA", name: "slhdsa128", hash: "sha256", keyFile: "input/KeysSLHDSA.json", keyName: "slh128s", codec: "slhdsa-sha2-128s-pub", signer: nobleSigner(slh_dsa_sha2_128s, deterministic) },
  { family: "SLHDSA", name: "slhdsa192", hash: "sha384", keyFile: "input/KeysSLHDSA.json", keyName: "slh192s", codec: "slhdsa-sha2-192s-pub", signer: nobleSigner(slh_dsa_sha2_192s, deterministic) },
  { family: "SLHDSA", name: "slhdsa256", hash: "sha512", keyFile: "input/KeysSLHDSA.json", keyName: "slh256s", codec: "slhdsa-sha2-256s-pub", signer: nobleSigner(slh_dsa_sha2_256s, deterministic) },
  { family: "FALCON", name: "falcon512", hash: "sha256", keyFile: "input/KeysFALCON.json", keyName: "falcon512", codec: "falcon-512-pub", signer: nobleSigner(falcon512padded, deterministic) },
  { family: "FALCON", name: "falcon1024", hash: "sha512", keyFile: "input/KeysFALCON.json", keyName: "falcon1024", codec: "falcon-1024-pub", signer: nobleSigner(falcon1024padded, deterministic) },
  { family: "SQIsign", name: "sqisign1", hash: "sha256", keyFile: "input/KeysSQIsign.json", keyName: "sqisign1", codec: "sqisign-1-pub", signer: sqisign1External },
];

export const families = [...new Set(parameterSets.map((p) => p.family))];

export const suites = parameterSets.flatMap((p) =>
  ["rdfc", "jcs"].map((canonScheme) => ({
    ...p,
    cryptosuite: `${p.name}-${canonScheme}-2024`,
    canonScheme,
    // The jcs suites set the common algorithms' injectContext and
    // hoistContext flags (VC-DI 1.1 Cryptosuite Common Algorithms).
    injectContext: canonScheme === "jcs",
    hoistContext: canonScheme === "jcs",
  })),
);

/** Output directory for a suite's signed document. */
export const suiteDir = (suite) => repoPath(`output/${suite.cryptosuite}/`);
/** Path of a suite's signed document. */
export const signedDocPath = (suite) =>
  suiteDir(suite) + `signed-${suite.cryptosuite}.json`;

/** The suite's key pair from its key file. */
export async function loadKeys(suite) {
  const allKeys = JSON.parse(await readFile(repoPath(suite.keyFile)));
  const keys = allKeys[suite.keyName];
  return {
    publicKeyMultibase: keys.publicKeyMultibase,
    publicKey: hexToBytes(keys.publicKeyHex),
    secretKey: hexToBytes(keys.secretKeyHex),
  };
}

const splitList = (values) =>
  (values ?? []).flatMap((v) => v.split(",")).map((v) => v.trim()).filter(Boolean);

/**
 * Determine which suites to run from the command line.
 * @param {object} [extraOptions] - additional parseArgs options for the script
 * @returns {{selected: object[], values: object}} chosen suites (registry
 *   order) and all parsed option values
 */
export function selectSuites(extraOptions = {}) {
  const { values } = parseArgs({
    options: {
      suite: { type: "string", short: "s", multiple: true },
      family: { type: "string", short: "f", multiple: true },
      ...extraOptions,
    },
    strict: true,
  });
  const wantSuites = splitList(values.suite);
  const wantFamilies = splitList(values.family);
  const unknown = [
    ...wantSuites.filter((s) => !suites.some((x) => x.cryptosuite === s)),
    ...wantFamilies.filter((f) => !families.includes(f)),
  ];
  if (unknown.length > 0) {
    console.error(
      `Unknown suite(s)/family(ies): ${unknown.join(", ")}\n` +
        `Families: ${families.join(", ")}\n` +
        `Suites: ${suites.map((s) => s.cryptosuite).join(", ")}`,
    );
    process.exit(2);
  }
  const selected =
    wantSuites.length === 0 && wantFamilies.length === 0
      ? suites
      : suites.filter(
          (s) => wantSuites.includes(s.cryptosuite) || wantFamilies.includes(s.family),
        );
  return { selected, values };
}
