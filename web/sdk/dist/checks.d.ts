import type { TickAuthMethod } from "./index.js";
export declare const HEX_32: RegExp;
export declare function assertHex(value: string, name: string): void;
export declare function assertSecureUrl(value: string, name: string): void;
/** What a request may name as its authentication; the compiler takes the same. */
export declare function validateAuthMethod(method: TickAuthMethod): void;
