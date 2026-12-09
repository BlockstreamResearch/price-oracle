export const HEX_32 = /^[0-9a-f]{64}$/i;
export function assertHex(value, name) {
    if (value.length === 0 ||
        value.length % 2 !== 0 ||
        !/^[0-9a-f]+$/i.test(value)) {
        throw new Error(`${name} must be hex`);
    }
}
export function assertSecureUrl(value, name) {
    const url = new URL(value);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))
        throw new Error(`${name} must use HTTPS (HTTP is loopback-only)`);
}
/** What a request may name as its authentication; the compiler takes the same. */
export function validateAuthMethod(method) {
    if (method.kind === "scriptPubKey-auth") {
        assertHex(method.auth_data, "authentication scriptPubKey");
        return;
    }
    if (!HEX_32.test(method.auth_data)) {
        throw new Error(`${method.kind} auth data must be 32-byte hex`);
    }
}
