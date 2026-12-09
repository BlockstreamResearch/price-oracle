// The request lines the leaf compiler module answers, built and checked here
// so that what decides a leaf runs, and is tested, without the module.
// Not part of the package's API.
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import { HEX_32, validateAuthMethod } from "./checks.js";
import type { TickAuthMethod } from "./index.js";

const METHODS = ["signature-auth", "asset-id-auth", "scriptPubKey-auth"];

/** The request for the Account leaf of `ownerPublicKey`. */
export function accountRequest(
  stormEyeAssetId: string,
  ownerPublicKey: string,
): string {
  assertHex32(stormEyeAssetId, "Storm Eye asset ID");
  assertHex32(ownerPublicKey, "owner public key");
  return `account ${stormEyeAssetId.toLowerCase()} ${ownerPublicKey.toLowerCase()}`;
}

/**
 * The request for the voucher leaf of `authMethod`. It takes exactly the
 * authentication a Tick request may name.
 */
export function voucherRequest(
  stormEyeAssetId: string,
  authMethod: TickAuthMethod,
): string {
  assertHex32(stormEyeAssetId, "Storm Eye asset ID");
  if (!METHODS.includes(authMethod?.kind))
    throw new Error("unknown authentication method");
  if (typeof authMethod.auth_data !== "string")
    throw new Error(`${authMethod.kind} auth data must be hex`);
  validateAuthMethod(authMethod);

  const data = authMethod.auth_data.toLowerCase();
  const [method, argument] =
    authMethod.kind === "scriptPubKey-auth"
      ? // The covenant commits to the script's hash, as the node computes it.
        ["script", bytesToHex(sha256(hexToBytes(data)))]
      : authMethod.kind === "signature-auth"
        ? ["signature", data]
        : // The node puts these bytes into the covenant as they come, while
          // the compiler reads an asset ID the way Elements prints it: reversed.
          ["asset", bytesToHex(hexToBytes(data).reverse())];
  return `voucher ${stormEyeAssetId.toLowerCase()} ${method} ${argument}`;
}

function assertHex32(value: unknown, name: string): asserts value is string {
  if (typeof value !== "string" || !HEX_32.test(value))
    throw new Error(`${name} must be 32-byte hex`);
}
