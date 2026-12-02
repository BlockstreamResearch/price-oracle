import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";

import { deriveAccount, publicKeyFromPrivateKey } from "../src";
import { accountRequest, voucherRequest } from "../src/leaf-requests";
import { loadLeafCompiler } from "../src/leaves";

/** Built by `leaves/build.sh`; a build product the repository does not keep. */
const MODULE = new URL("../dist/leaves.wasm", import.meta.url);
const STORM_EYE = "01".repeat(32);
const OWNER = publicKeyFromPrivateKey("1f".repeat(32));
const SCRIPT = `0014${"55".repeat(20)}`;
// What the contracts crate compiles for these arguments; sdk.test.ts pins the
// same leaves, and the scripts and address derived from them.
const ACCOUNT_LEAF =
  "d1754012c445c3df09b0d1bec1d6fb3addd9678ccc11e3a2833b5bb6b73a7119";
const SIGNATURE_LEAF =
  "c94377a3c786b6aefba98ca7e7c2e6ca6a9a4d6ddbdbf20a17fbc32f846be9a4";
const SCRIPT_LEAF =
  "88367e67f5f27e1aa2e906627cc1b57777489d93c7f48554065602d275c1391a";
const CONTEXT = {
  ownerPublicKey: OWNER,
  network: "elementsregtest" as const,
  stormEyeAssetId: STORM_EYE,
  tickAssetId: "02".repeat(32),
  verifierAssetId: "04".repeat(32),
};

/** A WebAssembly module from its sections, for the host's own checks. */
function wasm(...sections: [number, number[]][]): Uint8Array {
  const bytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const [id, body] of sections) bytes.push(id, body.length, ...body);
  return new Uint8Array(bytes);
}
const name = (text: string) => [text.length, ...new TextEncoder().encode(text)];
/** Exports the interface with a `capacity`-byte buffer; every request traps. */
const trapping = (capacity: number) =>
  wasm(
    [1, [2, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f]],
    [3, [3, 0, 0, 1]],
    [5, [1, 0, 1]],
    [
      7,
      [
        4,
        ...[...name("memory"), 2, 0],
        ...[...name("leaves_buffer"), 0, 0],
        ...[...name("leaves_capacity"), 0, 1],
        ...[...name("leaves_derive"), 0, 2],
      ],
    ],
    [
      10,
      [
        3,
        ...[4, 0, 0x41, 0, 0x0b],
        // i32.const `capacity`, as a two-byte LEB128.
        ...[5, 0, 0x41, 0x80 | (capacity & 0x7f), capacity >> 7, 0x0b],
        ...[3, 0, 0x00, 0x0b],
      ],
    ],
  );

describe("leaf requests", () => {
  test("names each leaf as the compiler reads it", () => {
    const storm =
      "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    const data =
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    expect(accountRequest(storm.toUpperCase(), OWNER.toUpperCase())).toBe(
      `account ${storm} ${OWNER}`,
    );
    expect(
      voucherRequest(storm, { kind: "signature-auth", auth_data: data }),
    ).toBe(`voucher ${storm} signature ${data}`);
    // The asset ID the node takes as it comes goes to the compiler reversed.
    for (const auth_data of [data, data.toUpperCase()])
      expect(voucherRequest(storm, { kind: "asset-id-auth", auth_data })).toBe(
        `voucher ${storm} asset ${data.match(/../g)!.reverse().join("")}`,
      );
    // A wallet script is committed to by its SHA-256.
    expect(
      voucherRequest(storm, {
        kind: "scriptPubKey-auth",
        auth_data: SCRIPT.toUpperCase(),
      }),
    ).toBe(
      `voucher ${storm} script d737b8b837fbe9ea82598a36460a6c2820587fe94c1f2dfbd6a5252557faa163`,
    );
  });

  test("refuses what a Tick request could not name", () => {
    for (const [stormEye, owner] of [
      ["01", OWNER],
      [STORM_EYE, "not-hex"],
      [STORM_EYE, `${OWNER}00`],
    ] as const)
      expect(() => accountRequest(stormEye, owner)).toThrow("32-byte hex");
    for (const [authMethod, message] of [
      [{ kind: "signature-auth", auth_data: "01" }, "32-byte hex"],
      [{ kind: "asset-id-auth", auth_data: SCRIPT }, "32-byte hex"],
      [{ kind: "scriptPubKey-auth", auth_data: "" }, "must be hex"],
      [{ kind: "scriptPubKey-auth", auth_data: "xyz" }, "must be hex"],
      [{ kind: "signature-auth", auth_data: 7 }, "must be hex"],
      [{ kind: "password-auth", auth_data: OWNER }, "unknown authentication"],
    ] as const)
      expect(() => voucherRequest(STORM_EYE, authMethod as never)).toThrow(
        message,
      );
    expect(() =>
      voucherRequest("01", { kind: "signature-auth", auth_data: OWNER }),
    ).toThrow("32-byte hex");
  });
});

describe("leaf compiler host", () => {
  test("refuses a module that imports or exports anything else", async () => {
    await expect(
      loadLeafCompiler(
        wasm(
          [1, [1, 0x60, 0, 0]],
          [2, [1, ...name("env"), ...name("f"), 0, 0]],
        ),
      ),
    ).rejects.toThrow("unexpected import env.f");
    await expect(loadLeafCompiler(wasm())).rejects.toThrow(
      "does not export its interface",
    );
  });

  test("keeps requests within the buffer and never reuses a module that trapped", async () => {
    const small = await loadLeafCompiler(trapping(16));
    for (let attempt = 0; attempt < 2; attempt++)
      expect(() => small.accountTapleafHash(STORM_EYE, OWNER)).toThrow(
        "longer than the leaf compiler's buffer",
      );

    const leaves = await loadLeafCompiler(trapping(512));
    expect(() => leaves.accountTapleafHash(STORM_EYE, OWNER)).toThrow(
      "leaf compiler failed",
    );
    expect(() => leaves.accountTapleafHash(STORM_EYE, OWNER)).toThrow(
      "failed earlier",
    );
  });

  test("fetches a module it is pointed at only over HTTPS, or HTTP on loopback, and not through redirects", async () => {
    for (const address of [
      "http://example.test/leaves.wasm",
      new URL("http://example.test/leaves.wasm"),
    ])
      await expect(loadLeafCompiler(address)).rejects.toThrow("HTTPS");

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: (request) =>
        new URL(request.url).pathname === "/moved"
          ? Response.redirect(new URL("/leaves.wasm", request.url).href, 302)
          : new Response(trapping(512), {
              headers: { "content-type": "application/wasm" },
            }),
    });
    try {
      const base = `http://127.0.0.1:${server.port}`;
      expect(await loadLeafCompiler(`${base}/leaves.wasm`)).toBeDefined();
      await expect(loadLeafCompiler(`${base}/moved`)).rejects.toThrow();
    } finally {
      server.stop(true);
    }
  });
});

// Without the built module there is nothing to hold against the pinned leaves.
describe.skipIf(!existsSync(MODULE))("leaf compiler", () => {
  test("compiles the leaves the contracts crate compiles", async () => {
    const leaves = await loadLeafCompiler(MODULE);
    const signature = { kind: "signature-auth", auth_data: OWNER } as const;

    expect(leaves.accountTapleafHash(STORM_EYE, OWNER)).toBe(ACCOUNT_LEAF);
    expect(leaves.voucherTapleafHash(STORM_EYE, signature)).toBe(
      SIGNATURE_LEAF,
    );
    expect(
      leaves.voucherTapleafHash(STORM_EYE, {
        kind: "scriptPubKey-auth",
        auth_data: SCRIPT,
      }),
    ).toBe(SCRIPT_LEAF);
    // Hex is read in either case, and compiling again changes nothing.
    expect(leaves.accountTapleafHash(STORM_EYE, OWNER.toUpperCase())).toBe(
      ACCOUNT_LEAF,
    );

    // Every argument reaches the leaf.
    const others = [
      leaves.accountTapleafHash("03".repeat(32), OWNER),
      leaves.accountTapleafHash(STORM_EYE, STORM_EYE),
      leaves.voucherTapleafHash("03".repeat(32), signature),
      leaves.voucherTapleafHash(STORM_EYE, {
        kind: "signature-auth",
        auth_data: STORM_EYE,
      }),
      leaves.voucherTapleafHash(STORM_EYE, {
        kind: "asset-id-auth",
        auth_data: OWNER,
      }),
      leaves.voucherTapleafHash(STORM_EYE, {
        kind: "scriptPubKey-auth",
        auth_data: `0014${"56".repeat(20)}`,
      }),
    ];
    const all = [ACCOUNT_LEAF, SIGNATURE_LEAF, SCRIPT_LEAF, ...others];
    for (const leaf of others) expect(leaf).toMatch(/^[0-9a-f]{64}$/);
    expect(new Set(all).size).toBe(all.length);
  });

  test("compiles the voucher leaves the node issues under", async () => {
    const leaves = await loadLeafCompiler(MODULE);
    // Computed by the node's issuance code for these bytes. The node takes
    // `auth_data` as it comes and prints the Storm Eye asset ID reversed.
    const storm =
      "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    const printedStorm = storm.match(/../g)!.reverse().join("");
    const data =
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    expect(
      leaves.voucherTapleafHash(printedStorm, {
        kind: "signature-auth",
        auth_data: data,
      }),
    ).toBe("ec92a4386a1d5fd7c1e41d5ecd7de82bc3742e531342330a3fe6914a677fc90a");
    for (const auth_data of [data, data.toUpperCase()])
      expect(
        leaves.voucherTapleafHash(printedStorm, {
          kind: "asset-id-auth",
          auth_data,
        }),
      ).toBe(
        "6125864e162e258d7785f830aca4b130e144210193823cc2365e0c203ad49850",
      );
  });

  test("fills the context an Account is verified against", async () => {
    const leaves = await loadLeafCompiler(MODULE);

    const verification = leaves.accountVerification(CONTEXT);
    expect(verification).toEqual({
      ...CONTEXT,
      accountTapleafHash: ACCOUNT_LEAF,
      tickTapleafHash: SIGNATURE_LEAF,
    });
    expect(deriveAccount(verification)).toMatchObject({
      address:
        "ert1pkmmvkxqa77evn3fvqjuat2dqrf6xnwtnfau9yycpwjh6acsd9ezsmggutc",
      tick_script_pubkey:
        "5120c34ad1035500f2c8e74a71f36e22ff83cb0094b6fe950b86a709b534b4b226e5",
    });

    // A wallet script authorizes the Tick; the Account stays the owner's.
    const wallet = leaves.accountVerification({
      ...CONTEXT,
      authScriptPubKey: SCRIPT,
    });
    expect(wallet).toMatchObject({
      accountTapleafHash: ACCOUNT_LEAF,
      tickTapleafHash: SCRIPT_LEAF,
      authScriptPubKey: SCRIPT,
    });
    expect(deriveAccount(wallet).tick_script_pubkey).toBe(
      "5120f84a9ece5e4fab1c3c166a27e6695bd715058afe75074ff6c879de19495a81b7",
    );
  });

  test("loads the module from bytes, a response or a compilation", async () => {
    const bytes = readFileSync(MODULE);
    for (const source of [
      bytes,
      new Response(bytes),
      Promise.resolve(new Response(bytes)),
      await WebAssembly.compile(bytes),
      MODULE.href,
    ])
      expect(
        (await loadLeafCompiler(source)).accountTapleafHash(STORM_EYE, OWNER),
      ).toBe(ACCOUNT_LEAF);

    await expect(
      loadLeafCompiler(new Response("not found", { status: 404 })),
    ).rejects.toThrow("HTTP 404");
    await expect(loadLeafCompiler(new Uint8Array(8))).rejects.toThrow();
  });

  test("loads the module shipped beside the built entry point by default", async () => {
    // As the README calls it: the module next to `dist/leaves.js`.
    const shipped = (await import("../dist/leaves.js")) as {
      loadLeafCompiler: typeof loadLeafCompiler;
    };
    expect(
      (await shipped.loadLeafCompiler()).accountTapleafHash(STORM_EYE, OWNER),
    ).toBe(ACCOUNT_LEAF);
  });

  test("refuses arguments it cannot compile for, and stays usable", async () => {
    const leaves = await loadLeafCompiler(MODULE);

    expect(() => leaves.accountTapleafHash("01", OWNER)).toThrow("32-byte hex");
    expect(() =>
      leaves.voucherTapleafHash(STORM_EYE, {
        kind: "signature-auth",
        auth_data: "01",
      }),
    ).toThrow("32-byte hex");
    expect(leaves.accountTapleafHash(STORM_EYE, OWNER)).toBe(ACCOUNT_LEAF);
  });
});
