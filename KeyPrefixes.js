import * as utils from "@noble/hashes/utils.js";
const { bytesToHex, concatBytes, equalBytes, hexToBytes } = utils;
import pkg from "varint";
const { encode, decode } = pkg;

const prefixVarints = [
  { name: "mldsa44-priv", codeVarint: 0x1317 },
  { name: "mldsa44-priv-seed", codeVarint: 0x131a },
  { name: "slhdsa-sha2-128s-priv",  codeVarint:  0x131d },
  { name: "falcon512-priv", codeVarint: 0x1321 },
  { name: "sqisign-1-priv", codeVarint: 0x1322 },
];

function printBytePrefixes() {
  for (let prefixVarint of prefixVarints) {
    let intArray = encode(prefixVarint.codeVarint);
    console.log(`intArray: ${intArray instanceof Array}`);
    let uintStuff = new Uint8Array(intArray);
    console.log(
      `Byte prefixes for ${prefixVarint.name}: 0x${bytesToHex(uintStuff)}`,
    );
    // check prefixes
    let tempArray = Array(uintStuff);
    let codeVarint = decode(uintStuff);
    console.log(`recovered varint code: ${codeVarint.toString(16)}`);
  }
}

printBytePrefixes();