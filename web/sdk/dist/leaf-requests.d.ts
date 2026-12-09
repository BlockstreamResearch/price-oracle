import type { TickAuthMethod } from "./index.js";
/** The request for the Account leaf of `ownerPublicKey`. */
export declare function accountRequest(stormEyeAssetId: string, ownerPublicKey: string): string;
/**
 * The request for the voucher leaf of `authMethod`. It takes exactly the
 * authentication a Tick request may name.
 */
export declare function voucherRequest(stormEyeAssetId: string, authMethod: TickAuthMethod): string;
