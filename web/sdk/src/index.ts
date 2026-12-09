import { schnorr, secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import { bech32m } from "@scure/base";

import {
  HEX_32,
  assertHex,
  assertSecureUrl,
  validateAuthMethod,
} from "./checks.js";

const REQUEST_TAG = "OracleNetworkV1/NetworkUserRequests";
export const WALLET_REQUEST_SIGNATURE_SCHEME =
  "bitcoin-signed-message-ecdsa-v1";
const PRICE_TAG = "OracleNetworkV1/Price";
const PRICE_VALIDITY_SECONDS = 300n;
const MAX_STORM_TREE_DEPTH = 17;
const OUTPOINT = /^[0-9a-f]{64}:[0-9]+$/i;
const UNSPENDABLE_INTERNAL_KEY =
  "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const NETWORKS = ["liquidv1", "liquidtestnet", "elementsregtest"] as const;
const NOT_COORDINATOR = "this node is not the coordinator";
/** How long one request is given by default. */
const DEFAULT_TIMEOUT_MS = 15_000;
/** The longest delay timers keep; a longer one fires at once. */
const MAX_TIMER_MS = 2_147_483_647;
const MAX_REQUESTS_PER_BATCH = 100;
const POLICY_FIELDS = [
  "operational_fee_sats",
  "tick_burn_reserve_sats",
  "issuance_transaction_fee_sats",
  "min_fee_utxo_confirmations",
  "finality_confirmations",
  "tick_lifetime_blocks",
  "max_unpriced_request_blocks",
] as const;

/** `fetch`, as far as the SDK calls it. */
export type FetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<Response>;

export type OracleErrorCode =
  | "invalid_request"
  | "unauthorized"
  | "not_found"
  | "conflict"
  /** A 408, or no answer within the client's `timeoutMs` (status 0). */
  | "timeout"
  | "rate_limited"
  /** The node answered, but only the coordinator serves this route. */
  | "not_coordinator"
  | "unavailable"
  | "server_error"
  /** A success whose body is not JSON. */
  | "invalid_response"
  /** No node answered. */
  | "network";

/** A node answer that is not a success, or no answer at all. */
export class OracleApiError extends Error {
  readonly code: OracleErrorCode;
  /** The HTTP status; 0 when the node did not answer. */
  readonly status: number;

  constructor(
    message: string,
    code: OracleErrorCode,
    status: number,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "OracleApiError";
    this.code = code;
    this.status = status;
  }
}

/**
 * An Elements RPC failure, with the node's own message when it sent one;
 * status 0 when the node did not answer.
 */
export class ElementsRpcError extends Error {
  readonly status: number;
  /** The JSON-RPC error code, such as -5 for an unknown transaction. */
  readonly code: number | undefined;

  constructor(
    message: string,
    status: number,
    code?: number,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "ElementsRpcError";
    this.status = status;
    this.code = code;
  }
}

/** An Esplora answer that is not a success, or no answer (status 0). */
export class EsploraError extends Error {
  readonly status: number;

  constructor(message: string, status: number, options?: ErrorOptions) {
    super(message, options);
    this.name = "EsploraError";
    this.status = status;
  }
}

export type OracleNetwork = (typeof NETWORKS)[number];

function isOracleNetwork(value: unknown): value is OracleNetwork {
  return (NETWORKS as readonly unknown[]).includes(value);
}

/** The active network assets and Storm Tree root, as the coordinator reports them. */
export type OracleNetworkInfo = {
  network: OracleNetwork;
  storm_eye_asset_id: string;
  storm_tree_root: string;
  tick_asset_id: string;
  oracle_verifier_asset_id: string;
};

/** Independently pinned network values; each one supplied must match the response. */
export type NetworkVerification = {
  network?: OracleNetwork;
  stormEyeAssetId?: string;
  tickAssetId?: string;
  verifierAssetId?: string;
  stormTreeRoot?: string;
};

/** What a batch has to bring and how long the network holds its results. */
export type OraclePolicy = {
  /** Charged for every request of a batch. */
  operational_fee_sats: number;
  /** Held back for every request of a batch, to pay for burning what it issued. */
  tick_burn_reserve_sats: number;
  /** Charged once for the transaction issuing a batch. */
  issuance_transaction_fee_sats: number;
  /** Confirmations a fee UTXO needs before a request may spend it. */
  min_fee_utxo_confirmations: number;
  /** Confirmations after which an included batch reads `executed`. */
  finality_confirmations: number;
  /** Blocks after which the network burns a Tick nobody spent. */
  tick_lifetime_blocks: number;
  /** Blocks a priced batch waits for a rate before it fails. */
  max_unpriced_request_blocks: number;
};

export type FeeEstimate = {
  /** The least the batch's fee UTXOs must hold for it to be accepted. */
  required: number;
  /**
   * The most its issuance takes: the fee of every request, and the whole
   * transaction fee, which batches issued in one round share.
   */
  charged: number;
};

export type OracleAccount = {
  address: string;
  script_pubkey: string;
  storm_eye_asset_id: string;
  tick_asset_id: string;
  tick_script_pubkey: string;
  /** The asset a `signed-price-data` request is issued in. */
  oracle_verifier_asset_id: string;
  network: OracleNetwork;
};

export type AccountVerification = {
  ownerPublicKey: string;
  network: OracleNetwork;
  stormEyeAssetId: string;
  tickAssetId: string;
  verifierAssetId: string;
  /** Independently compiled Account leaf for this owner and Storm Eye asset. */
  accountTapleafHash: string;
  /** Independently compiled voucher leaf for this owner or authentication script. */
  tickTapleafHash: string;
  /** Omit for owner signature authentication; otherwise compile the Tick for this script. */
  authScriptPubKey?: string;
};

export type OracleUtxo = {
  txid: string;
  vout: number;
  scriptPubKey: string;
  amountSats: number;
  asset?: string;
  height?: number;
};

export type TickAuthMethod =
  | { kind: "signature-auth"; auth_data: string }
  | { kind: "asset-id-auth"; auth_data: string }
  | { kind: "scriptPubKey-auth"; auth_data: string };

/** `tick-utxo` issues a Tick; `signed-price-data` an Oracle Verifier. */
export type TickRequestKind = "tick-utxo" | "signed-price-data";

export type TickRequest = {
  header: {
    signature: string;
    public_key: string;
    fee_utxos: string[];
    signature_scheme?: string;
    signing_public_key?: string;
  };
  requests: Array<{ kind: TickRequestKind; payload: string }>;
};

export type TickRequestResult = {
  kind: string | number;
  vout: number;
  auth_method: TickAuthMethod;
  payload: string;
};

export type TickRequestStatus = {
  status: "pending" | "processing" | "included" | "executed" | "failed";
  payload: string | null;
  /** What a `pending` request waits for; absent in every other status. */
  waiting?:
    | {
        /** The coordinator holds no rate to issue the named feed at. */
        reason: "price";
        price_feed_id: number;
        /** Blocks since the request was queued. */
        blocks: number;
        /** The request fails once it has waited more blocks than this. */
        fails_after_blocks: number;
      }
    | {
        /** Only the next issuance round is awaited. */
        reason: "round";
        /** The feed a priced request names; absent for a plain one. */
        price_feed_id?: number;
        /** Blocks since the request was queued. */
        blocks: number;
        /** A priced request fails once it has waited more blocks than this. */
        fails_after_blocks?: number;
      };
};

export type WaitOptions = {
  /** Give up after this long; 15 minutes by default, `Infinity` for no limit. */
  timeoutMs?: number;
  /** Pause between status reads; 5 seconds by default. */
  intervalMs?: number;
  signal?: AbortSignal;
  /** Called with every status read, the final one included. */
  onStatus?: (status: TickRequestStatus) => void;
};

export type StormTreeBloom = {
  signature: string;
  branch: string;
  proof: Array<{ right: boolean; hash: string }>;
};

/** The payload of an executed `signed-price-data` request. */
export type SignedPriceData = {
  price_data: string;
  storm_tree_bloom: StormTreeBloom;
};

export type PriceFeedData = {
  feedId: number;
  decimals: number;
  price: bigint;
  receivedAt: bigint;
  validUntil: bigint;
};

export type SignedPriceVerification = {
  /** Current Storm Eye root from an independently trusted source, not this response. */
  stormTreeRoot: string;
  feedId: number;
  decimals: number;
  /** Trusted Unix time in seconds. */
  now: bigint;
};

export type IssuedPriceVerification = SignedPriceVerification & {
  /** Verifier asset ID from independently verified network issuance. */
  verifierAssetId: string;
  /** Locally compiled voucher leaf for the requested authentication method. */
  verifierTapleafHash: string;
};

export type PriceFeedInfo = {
  id: number;
  symbol: string;
  decimals: number;
  base: string;
  quote: string;
  kind: string;
};
export type PriceFeedRate = {
  main: {
    feed: {
      feed_id: number;
      decimals: number;
      price: number;
      received_at: number;
      valid_until: number;
    };
    signature: string;
    public_key: string;
  };
};

export type IssuedTick = {
  txid: string;
  vout: number;
  asset: string;
  timestamp: number;
  scriptPubKey: string;
};

export type IssuedTickVerification = {
  /** Tick asset ID from independently verified network issuance. */
  tickAssetId: string;
  /** Locally compiled voucher leaf for the requested authentication method. */
  tickTapleafHash: string;
};

/** No clock: the pair is held against the Tick's own time, as a contract holds it. */
export type IssuedTickWithPriceVerification = Omit<
  IssuedPriceVerification,
  "now"
> &
  IssuedTickVerification;

export type IssuedTickWithPrice = {
  txid: string;
  tick: IssuedTick;
  verifierVout: number;
  signedPrice: SignedPriceData;
  /** The signed rate, decoded. */
  price: PriceFeedData;
};

/** An output as the chain checks read it; a confidential one has no asset or amount. */
export type ChainOutput = {
  confirmations: number;
  scriptPubKey: string;
  asset?: string;
  amountSats?: number;
};

/** Read access to the chain, through Elements RPC or Esplora. */
export interface ChainClient {
  /** The script's confirmed, explicit outputs: those a request can be paid from. */
  getScriptUtxos(scriptPubKey: string): Promise<OracleUtxo[]>;
  /** The output while it is unspent, mempool spends included; null otherwise. */
  getUnspentOutput(txid: string, vout: number): Promise<ChainOutput | null>;
}

export type PredictionResolution = {
  predictionId: string;
  occurredAt: number;
  signature: string;
};

export type TickSpendPlan = {
  inputs: {
    predictionPosition: 0;
    tick: 1;
  };
  outputs: {
    payout: 0;
    tickBurn: 1;
  };
  tickBurnOutput: {
    asset: string;
    amount: number;
    scriptPubKey: "6a";
  };
  tickWitness: {
    path: "signature-auth";
    burnOutputIndex: 1;
    signatureMessage: "sig_all_hash";
  };
  predictionWitness: {
    predictionId: string;
    occurredAt: number;
    adminSignature: string;
    tickInputIndex: 1;
    payoutOutputIndex: 0;
  };
};

export type RpcOptions = {
  url: string;
  username?: string;
  password?: string;
  fetch?: FetchLike;
  /** How long the node is given to answer; 15 seconds by default, `Infinity` for no limit. */
  timeoutMs?: number;
  /**
   * How long the `scantxoutset` of `getScriptUtxos` is given; 5 minutes by
   * default. It walks the whole UTXO set, and the node keeps scanning after
   * the client gives up, refusing another scan until it is done.
   */
  scanTimeoutMs?: number;
};

export class ElementsRpcClient implements ChainClient {
  readonly #options: RpcOptions;
  readonly #timeoutMs: number;
  readonly #scanTimeoutMs: number;
  #requestId = 0;

  constructor(options: RpcOptions) {
    const { timeoutMs = DEFAULT_TIMEOUT_MS, scanTimeoutMs = 300_000 } = options;
    assertTimeoutMs(timeoutMs, "timeoutMs");
    assertTimeoutMs(scanTimeoutMs, "scanTimeoutMs");
    this.#options = options;
    this.#timeoutMs = timeoutMs;
    this.#scanTimeoutMs = scanTimeoutMs;
  }

  call<Result>(method: string, params: unknown[] = []): Promise<Result> {
    return this.#call(method, params, this.#timeoutMs);
  }

  async #call<Result>(
    method: string,
    params: unknown[],
    timeoutMs: number,
  ): Promise<Result> {
    const headers = new Headers({ "content-type": "application/json" });
    if (this.#options.username !== undefined) {
      const credentials = `${this.#options.username}:${this.#options.password ?? ""}`;
      headers.set("authorization", `Basic ${btoa(credentials)}`);
    }
    const fetcher = this.#options.fetch ?? globalThis.fetch;
    let response: Response;
    let text: string;
    try {
      ({ response, text } = await fetchText(
        fetcher,
        this.#options.url,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: ++this.#requestId,
            method,
            params,
          }),
        },
        timeoutMs,
      ));
    } catch (error) {
      if (error instanceof RequestTimeout)
        throw new ElementsRpcError(
          `Elements RPC did not answer within ${timeoutMs} ms`,
          0,
          undefined,
          { cause: error },
        );
      throw new ElementsRpcError(
        `Elements RPC could not be reached: ${errorMessage(error)}`,
        0,
        undefined,
        { cause: error },
      );
    }
    // The node reports a failed call in the body of an HTTP error, so the
    // body is read before the status is judged.
    const body = parseJson(text) as
      | { result: Result; error: { message?: string; code?: number } | null }
      | undefined;
    if (body?.error)
      throw new ElementsRpcError(
        body.error.message ?? `Elements RPC returned HTTP ${response.status}`,
        response.status,
        body.error.code,
      );
    if (!response.ok || body === undefined)
      throw new ElementsRpcError(
        response.ok
          ? "Elements RPC returned a response that is not JSON"
          : `Elements RPC returned HTTP ${response.status}`,
        response.status,
      );
    return body.result;
  }

  async getUnspentOutput(
    txid: string,
    vout: number,
  ): Promise<ChainOutput | null> {
    assertOutpoint(txid, vout);
    const utxo = await this.call<{
      confirmations: number;
      asset?: string;
      value?: number;
      scriptPubKey: { hex: string };
    } | null>("gettxout", [txid, vout, true]);
    if (!utxo) return null;

    return {
      confirmations: utxo.confirmations,
      scriptPubKey: utxo.scriptPubKey.hex,
      ...(utxo.asset === undefined ? {} : { asset: utxo.asset }),
      ...(utxo.value === undefined
        ? {}
        : { amountSats: Math.round(utxo.value * 100_000_000) }),
    };
  }

  async getScriptUtxos(scriptPubKey: string): Promise<OracleUtxo[]> {
    assertHex(scriptPubKey, "scriptPubKey");
    const result = await this.#call<{
      unspents: Array<{
        txid: string;
        vout: number;
        scriptPubKey: string;
        amount?: number;
        asset?: string;
        height?: number;
      }>;
    }>(
      "scantxoutset",
      ["start", [{ desc: `raw(${scriptPubKey})` }]],
      this.#scanTimeoutMs,
    );

    // A confidential output has no amount to report, as with Esplora.
    return result.unspents.flatMap((utxo) =>
      typeof utxo.amount === "number" && Number.isFinite(utxo.amount)
        ? [
            {
              txid: utxo.txid,
              vout: utxo.vout,
              scriptPubKey: utxo.scriptPubKey,
              amountSats: Math.round(utxo.amount * 100_000_000),
              ...(utxo.asset === undefined ? {} : { asset: utxo.asset }),
              ...(utxo.height === undefined ? {} : { height: utxo.height }),
            },
          ]
        : [],
    );
  }

  async getTransactionConfirmations(txid: string): Promise<number> {
    if (!HEX_32.test(txid)) {
      throw new Error("txid must be 32-byte hex");
    }
    const transaction = await this.call<{ confirmations?: number }>(
      "getrawtransaction",
      [txid, true],
    );

    return transaction.confirmations ?? 0;
  }

  broadcast(transactionHex: string, maxBurnSats = 0): Promise<string> {
    assertHex(transactionHex, "transaction");
    if (!Number.isSafeInteger(maxBurnSats) || maxBurnSats < 0) {
      throw new Error("maxBurnSats must be a non-negative safe integer");
    }
    const params: unknown[] = [transactionHex];
    if (maxBurnSats > 0) {
      params.push(0.1, maxBurnSats / 100_000_000);
    }
    return this.call<string>("sendrawtransaction", params);
  }
}

type EsploraStatus = { confirmed: boolean; block_height?: number };

/**
 * Chain reads through an Esplora HTTP API, which public Liquid explorers
 * serve to browsers. It does not broadcast: a Tick redemption burns, and only
 * a node asked directly lifts its burn limit for one transaction.
 */
export type EsploraClientOptions = {
  fetch?: FetchLike;
  /** How long Esplora is given to answer; 15 seconds by default, `Infinity` for no limit. */
  timeoutMs?: number;
};

export class EsploraClient implements ChainClient {
  readonly #url: string;
  readonly #fetch: FetchLike;
  readonly #timeoutMs: number;

  constructor(url: string, options: FetchLike | EsploraClientOptions = {}) {
    const {
      fetch: fetcher = globalThis.fetch,
      timeoutMs = DEFAULT_TIMEOUT_MS,
    } = typeof options === "function" ? { fetch: options } : options;
    assertSecureUrl(url, "Esplora URL");
    assertTimeoutMs(timeoutMs, "timeoutMs");
    this.#url = url.replace(/\/$/, "");
    this.#fetch = fetcher.bind(globalThis);
    this.#timeoutMs = timeoutMs;
  }

  /**
   * Confirmed, explicit outputs, as Elements RPC lists them: an unconfirmed
   * one cannot pay a request yet, and a confidential one has no amount to report.
   */
  async getScriptUtxos(scriptPubKey: string): Promise<OracleUtxo[]> {
    assertHex(scriptPubKey, "scriptPubKey");
    const scriptHash = bytesToHex(sha256(hexToBytes(scriptPubKey)));
    const utxos = await this.#json<
      Array<{
        txid: string;
        vout: number;
        value?: number;
        asset?: string;
        status: EsploraStatus;
      }>
    >(`/scripthash/${scriptHash}/utxo`);
    if (!Array.isArray(utxos))
      throw new EsploraError("Esplora returned an invalid UTXO list", 200);

    return utxos.flatMap((utxo) =>
      Number.isSafeInteger(utxo.value) &&
      utxo.status?.confirmed === true &&
      Number.isSafeInteger(utxo.status.block_height)
        ? [
            {
              txid: utxo.txid,
              vout: utxo.vout,
              scriptPubKey: scriptPubKey.toLowerCase(),
              amountSats: utxo.value as number,
              ...(utxo.asset === undefined ? {} : { asset: utxo.asset }),
              height: utxo.status.block_height as number,
            },
          ]
        : [],
    );
  }

  async getUnspentOutput(
    txid: string,
    vout: number,
  ): Promise<ChainOutput | null> {
    assertOutpoint(txid, vout);
    const [transaction, outspend] = await Promise.all([
      this.#json<{
        vout: Array<{ scriptpubkey: string; value?: number; asset?: string }>;
        status: EsploraStatus;
      } | null>(`/tx/${txid}`, true),
      this.#json<{ spent: boolean } | null>(
        `/tx/${txid}/outspend/${vout}`,
        true,
      ),
    ]);
    const output = transaction?.vout?.[vout];
    // Anything but a plain "not spent" reads as spent.
    if (!transaction || !output || outspend?.spent !== false) return null;
    if (typeof output.scriptpubkey !== "string")
      throw new EsploraError("Esplora returned an invalid output", 200);

    return {
      confirmations: await this.#confirmations(transaction.status),
      scriptPubKey: output.scriptpubkey,
      ...(output.asset === undefined ? {} : { asset: output.asset }),
      ...(output.value === undefined ? {} : { amountSats: output.value }),
    };
  }

  async getTransactionConfirmations(txid: string): Promise<number> {
    if (!HEX_32.test(txid)) {
      throw new Error("txid must be 32-byte hex");
    }
    const status = await this.#json<EsploraStatus | null>(
      `/tx/${txid}/status`,
      true,
    );
    return status ? this.#confirmations(status) : 0;
  }

  async #confirmations(status: EsploraStatus): Promise<number> {
    if (!status?.confirmed) return 0;
    const tip = await this.#json<number>("/blocks/tip/height");
    if (
      !Number.isSafeInteger(tip) ||
      !Number.isSafeInteger(status.block_height)
    )
      throw new EsploraError("Esplora returned an invalid block height", 200);
    // A tip read from a backend lagging behind the transaction counts as none.
    return Math.max(0, tip - (status.block_height as number) + 1);
  }

  async #json<Result>(path: string, optional = false): Promise<Result> {
    let response: Response;
    let text: string;
    try {
      ({ response, text } = await fetchText(
        this.#fetch,
        `${this.#url}${path}`,
        // Esplora lets an unspent output's answer be cached for a while, and
        // a spend inside that while must not read as unspent.
        { redirect: "error", cache: "no-store" },
        this.#timeoutMs,
      ));
    } catch (error) {
      if (error instanceof RequestTimeout)
        throw new EsploraError(
          `Esplora did not answer within ${this.#timeoutMs} ms`,
          0,
          { cause: error },
        );
      throw new EsploraError(
        `Esplora could not be reached: ${errorMessage(error)}`,
        0,
        { cause: error },
      );
    }
    if (optional && response.status === 404) return null as Result;
    if (!response.ok)
      throw new EsploraError(
        `Esplora returned HTTP ${response.status}${text ? `: ${text.slice(0, 200)}` : ""}`,
        response.status,
      );
    const body = parseJson(text);
    if (body === undefined)
      throw new EsploraError(
        "Esplora returned a response that is not JSON",
        response.status,
      );
    return body as Result;
  }
}

export type OracleClientOptions = {
  fetch?: FetchLike;
  /**
   * Extra attempts for a read no node answered in time, or answered with 408,
   * 429 or a server error; 2 by default. A submission is never repeated.
   */
  retries?: number;
  /** Pause before the first retry, doubled for each later one; 500 ms by default. */
  retryDelayMs?: number;
  /**
   * How long one node is given to answer; 15 seconds by default, `Infinity`
   * for no limit. A read asks every node on each attempt, so with every node
   * silent it can take `(retries + 1) × nodes × timeoutMs`, plus the pauses.
   */
  timeoutMs?: number;
};

export class PriceOracleClient {
  readonly #urls: string[];
  readonly #fetch: FetchLike;
  readonly #retries: number;
  readonly #retryDelayMs: number;
  readonly #timeoutMs: number;
  /** The node that answered last; the next call starts from it. */
  #active = 0;

  /**
   * `nodeUrls` is the coordinator, or several members of the network: only
   * the coordinator serves requests and prices, and the role moves, so the
   * client asks the others when one answers that it is not the coordinator.
   */
  constructor(
    nodeUrls: string | readonly string[],
    options: FetchLike | OracleClientOptions = {},
  ) {
    const {
      fetch: fetcher = globalThis.fetch,
      retries = 2,
      retryDelayMs = 500,
      timeoutMs = DEFAULT_TIMEOUT_MS,
    } = typeof options === "function" ? { fetch: options } : options;
    const urls = typeof nodeUrls === "string" ? [nodeUrls] : [...nodeUrls];
    if (urls.length === 0)
      throw new Error("at least one coordinator URL is required");
    for (const url of urls) assertSecureUrl(url, "coordinator URL");
    if (
      !Number.isInteger(retries) ||
      retries < 0 ||
      !(retryDelayMs >= 0 && retryDelayMs <= MAX_TIMER_MS)
    )
      throw new Error(
        "retries must be a non-negative integer and their delay non-negative milliseconds",
      );
    assertTimeoutMs(timeoutMs, "timeoutMs");
    this.#urls = urls.map((url) => url.replace(/\/$/, ""));
    this.#fetch = fetcher.bind(globalThis);
    this.#retries = retries;
    this.#retryDelayMs = retryDelayMs;
    this.#timeoutMs = timeoutMs;
  }

  /** The node the next call goes to first. */
  get nodeUrl(): string {
    return this.#urls[this.#active] as string;
  }

  /**
   * Read the active network assets and Storm Tree root. They are the
   * coordinator's own claims: pin the values held from an independent source
   * to have the response checked against them.
   */
  async getNetwork(
    verification: NetworkVerification = {},
  ): Promise<OracleNetworkInfo> {
    const trusted = {
      storm_eye_asset_id: verification.stormEyeAssetId,
      storm_tree_root: verification.stormTreeRoot,
      tick_asset_id: verification.tickAssetId,
      oracle_verifier_asset_id: verification.verifierAssetId,
    };
    if (
      (verification.network !== undefined &&
        !isOracleNetwork(verification.network)) ||
      Object.values(trusted).some(
        (value) =>
          value !== undefined &&
          (typeof value !== "string" || !HEX_32.test(value)),
      )
    )
      throw new Error(
        "trusted network values must be a supported network and 32-byte hex",
      );

    const info = await this.#json<OracleNetworkInfo>("/users/network");
    if (!isOracleNetwork(info?.network))
      throw new Error("coordinator network is not supported");
    if (
      verification.network !== undefined &&
      info.network !== verification.network
    )
      throw new Error("coordinator network does not match the trusted value");
    for (const [field, value] of Object.entries(trusted)) {
      const received = info[field as keyof typeof trusted];
      if (typeof received !== "string" || !HEX_32.test(received))
        throw new Error(`coordinator network ${field} must be 32-byte hex`);
      if (value !== undefined && received.toLowerCase() !== value.toLowerCase())
        throw new Error(
          `coordinator network ${field} does not match the trusted value`,
        );
    }

    return {
      network: info.network,
      storm_eye_asset_id: info.storm_eye_asset_id.toLowerCase(),
      storm_tree_root: info.storm_tree_root.toLowerCase(),
      tick_asset_id: info.tick_asset_id.toLowerCase(),
      oracle_verifier_asset_id: info.oracle_verifier_asset_id.toLowerCase(),
    };
  }

  /**
   * Read what a batch costs and how long the network holds its results, as
   * the answering node is configured. Every signer validates a round against
   * its own fees and Tick lifetime, so the members share those.
   */
  async getPolicy(): Promise<OraclePolicy> {
    const policy = await this.#json<OraclePolicy>("/users/policy");
    for (const field of POLICY_FIELDS) {
      const value = policy?.[field];
      if (!Number.isSafeInteger(value) || value < 0)
        throw new Error(
          `coordinator policy ${field} must be a non-negative integer`,
        );
    }

    return Object.fromEntries(
      POLICY_FIELDS.map((field) => [field, policy[field]]),
    ) as OraclePolicy;
  }

  async getAccount(
    publicKey: string,
    verification: AccountVerification,
  ): Promise<OracleAccount> {
    assertXOnlyPublicKey(publicKey);
    const expected = deriveAccount(verification);
    if (publicKey.toLowerCase() !== verification.ownerPublicKey.toLowerCase())
      throw new Error(
        "Account verification owner does not match the requested public key",
      );

    const authScriptPubKey = verification.authScriptPubKey;
    const account = await this.#json<OracleAccount>(
      `/users/account/${publicKey.toLowerCase()}${authScriptPubKey === undefined ? "" : `?auth_script_pubkey=${encodeURIComponent(authScriptPubKey)}`}`,
    );

    for (const [field, value] of Object.entries(expected)) {
      const received = account?.[field as keyof OracleAccount];
      if (
        typeof received !== "string" ||
        (field === "address" || field === "network"
          ? received
          : received.toLowerCase()) !== value
      )
        throw new Error(
          `coordinator Account ${field} does not match the trusted derivation`,
        );
    }

    return expected;
  }

  async submitTickRequest(
    request: TickRequest,
  ): Promise<{ request_hash: string }> {
    return this.#json(
      "/users/requests",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(request),
      },
      false,
    );
  }

  getTickRequest(requestHash: string): Promise<TickRequestStatus> {
    return this.#tickRequest(requestHash);
  }

  #tickRequest(
    requestHash: string,
    signal?: AbortSignal,
  ): Promise<TickRequestStatus> {
    if (!HEX_32.test(requestHash)) {
      throw new Error("request hash must be 32-byte hex");
    }
    return this.#json(
      `/users/requests/${requestHash}`,
      undefined,
      true,
      signal,
    );
  }

  /**
   * Poll a request until it is `executed`. A `failed` request rejects with the
   * coordinator's reason, as does a timeout or an aborted `signal`.
   */
  async waitForTickRequest(
    requestHash: string,
    options: WaitOptions = {},
  ): Promise<TickRequestStatus> {
    const { timeoutMs = 900_000, intervalMs = 5_000, signal } = options;
    assertTimeoutMs(timeoutMs, "timeout");
    if (!(intervalMs > 0 && intervalMs <= MAX_TIMER_MS))
      throw new Error(
        `interval must be positive milliseconds, at most ${MAX_TIMER_MS}`,
      );

    signal?.throwIfAborted();

    // Ends a status read or a pause that the caller aborts or that would
    // outlast the wait, so a node that stops answering cannot hold it.
    const stop = new AbortController();
    const expired = new Error("the wait expired");
    const timer = after(timeoutMs, () => stop.abort(expired));
    const forward = () => stop.abort(signal?.reason);
    signal?.addEventListener("abort", forward, { once: true });
    const deadline = Date.now() + timeoutMs;
    let status: TickRequestStatus | undefined;
    try {
      for (;;) {
        status = await this.#tickRequest(requestHash, stop.signal);
        options.onStatus?.(status);
        if (status.status === "executed") return status;
        if (status.status === "failed")
          throw new Error(
            `user request failed: ${status.payload ?? "no reason given"}`,
          );
        // The wait gives up at its deadline, not an interval before it.
        const left = deadline - Date.now();
        if (left <= intervalMs) {
          if (left > 0) await sleep(left, stop.signal);
          throw stillWaiting(status, timeoutMs);
        }
        await sleep(intervalMs, stop.signal);
      }
    } catch (error) {
      if (error === expired) throw stillWaiting(status, timeoutMs);
      throw error;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", forward);
    }
  }

  getPriceFeeds(): Promise<PriceFeedInfo[]> {
    return this.#json("/price-feeds");
  }

  getPriceFeed(feedId: number): Promise<PriceFeedRate> {
    assertFeedId(feedId);
    return this.#json(`/price-feeds/${feedId}`);
  }

  /**
   * `repeatable` is false for a submission: a node that did not answer may
   * still have queued it, so it is neither retried nor sent to another node.
   */
  async #json<Result>(
    path: string,
    init?: RequestInit,
    repeatable = true,
    signal?: AbortSignal,
  ): Promise<Result> {
    for (let attempt = 0; ; attempt++) {
      let failure: OracleApiError | undefined;
      // One pass over the nodes, from the one that answered last.
      for (let offset = 0; offset < this.#urls.length; offset++) {
        const index = (this.#active + offset) % this.#urls.length;
        try {
          const result = await this.#request<Result>(index, path, init, signal);
          this.#active = index;
          return result;
        } catch (error) {
          if (!(error instanceof OracleApiError)) throw error;
          const elsewhere =
            error.code === "not_coordinator" ||
            (repeatable && isTransient(error));
          // A node's definitive answer is the answer, whatever others did.
          if (!elsewhere) {
            failure = error;
            break;
          }
          // "Not the coordinator" says the least about why the call failed.
          if (failure === undefined || failure.code === "not_coordinator")
            failure = error;
        }
      }
      const error = failure as OracleApiError;
      if (!repeatable || !isTransient(error) || attempt >= this.#retries)
        throw error;
      await sleep(this.#retryDelayMs * 2 ** attempt, signal);
    }
  }

  async #request<Result>(
    node: number,
    path: string,
    init?: RequestInit,
    signal?: AbortSignal,
  ): Promise<Result> {
    let response: Response;
    let text: string;
    try {
      ({ response, text } = await fetchText(
        this.#fetch,
        `${this.#urls[node]}${path}`,
        { ...init, redirect: "error" },
        this.#timeoutMs,
        signal,
      ));
    } catch (error) {
      if (signal?.aborted) throw signal.reason;
      const late = error instanceof RequestTimeout;
      throw new OracleApiError(
        late
          ? `node did not answer within ${this.#timeoutMs} ms`
          : error instanceof Error
            ? error.message
            : String(error),
        late ? "timeout" : "network",
        0,
        { cause: error },
      );
    }
    const body = parseJson(text);
    if (!response.ok) {
      const reported = (body as { error?: unknown } | null | undefined)?.error;
      const message =
        typeof reported === "string" ? reported : `HTTP ${response.status}`;
      throw new OracleApiError(
        message,
        oracleErrorCode(response.status, message),
        response.status,
      );
    }
    if (body === undefined)
      throw new OracleApiError(
        "coordinator returned a response that is not JSON",
        "invalid_response",
        response.status,
      );
    return body as Result;
  }
}

/**
 * What a batch of `requests` needs in its fee UTXOs and what issuing it
 * takes. The rest returns to the Account as change, which the network holds
 * as the burn reserve of what the batch issued.
 */
export function estimateRequestFee(
  policy: Pick<
    OraclePolicy,
    | "operational_fee_sats"
    | "tick_burn_reserve_sats"
    | "issuance_transaction_fee_sats"
  >,
  requests: number | TickRequest,
): FeeEstimate {
  const count =
    typeof requests === "number" ? requests : requests.requests.length;
  if (!Number.isInteger(count) || count < 1 || count > MAX_REQUESTS_PER_BATCH)
    throw new Error(`a batch holds 1 to ${MAX_REQUESTS_PER_BATCH} requests`);
  // Each value on its own: a negative fee can still give a positive total.
  for (const value of [
    policy.operational_fee_sats,
    policy.tick_burn_reserve_sats,
    policy.issuance_transaction_fee_sats,
  ])
    if (!Number.isSafeInteger(value) || value < 0)
      throw new Error("fee policy must hold non-negative integers");
  const charged =
    policy.operational_fee_sats * count + policy.issuance_transaction_fee_sats;
  const required = charged + policy.tick_burn_reserve_sats * count;
  if (!Number.isSafeInteger(required) || required < 0)
    throw new Error("fee policy must hold non-negative integers");

  return { required, charged };
}

/** Derive an Account and Tick from independently trusted contract leaves and asset IDs. */
export function deriveAccount(
  verification: AccountVerification,
): OracleAccount {
  if (!verification || typeof verification !== "object")
    throw new Error("trusted Account verification context is required");
  assertXOnlyPublicKey(verification.ownerPublicKey);
  if (!isOracleNetwork(verification.network))
    throw new Error("unsupported trusted Account network");
  if (
    [
      verification.stormEyeAssetId,
      verification.tickAssetId,
      verification.verifierAssetId,
      verification.accountTapleafHash,
      verification.tickTapleafHash,
    ].some((value) => typeof value !== "string" || !HEX_32.test(value))
  )
    throw new Error(
      "trusted Account assets and tapleaf hashes must be 32-byte hex",
    );
  if (verification.authScriptPubKey !== undefined)
    validateAuthMethod({
      kind: "scriptPubKey-auth",
      auth_data: verification.authScriptPubKey,
    });

  const scriptPubKey = elementsTaprootScript(
    UNSPENDABLE_INTERNAL_KEY,
    verification.accountTapleafHash,
  );
  const tickScriptPubKey = elementsTaprootScript(
    UNSPENDABLE_INTERNAL_KEY,
    verification.tickTapleafHash,
  );
  const prefix = {
    liquidv1: "ex",
    liquidtestnet: "tex",
    elementsregtest: "ert",
  }[verification.network];
  const address = bech32m.encode(prefix, [
    1,
    ...bech32m.toWords(hexToBytes(scriptPubKey.slice(4))),
  ]);

  return {
    address,
    script_pubkey: scriptPubKey,
    storm_eye_asset_id: verification.stormEyeAssetId.toLowerCase(),
    tick_asset_id: verification.tickAssetId.toLowerCase(),
    tick_script_pubkey: tickScriptPubKey,
    oracle_verifier_asset_id: verification.verifierAssetId.toLowerCase(),
    network: verification.network,
  };
}

export function publicKeyFromPrivateKey(privateKey: string): string {
  assertPrivateKey(privateKey);
  return bytesToHex(schnorr.getPublicKey(privateKey));
}

export function signSchnorrDigest(privateKey: string, digest: string): string {
  assertPrivateKey(privateKey);
  if (!HEX_32.test(digest)) {
    throw new Error("digest must be 32-byte hex");
  }

  return bytesToHex(schnorr.sign(hexToBytes(digest), privateKey));
}

export function createWalletTickRequest(
  compressedPublicKey: string,
  feeUtxos: string[],
  authScriptPubKey: string,
): TickRequest {
  if (!/^(02|03)[0-9a-f]{64}$/i.test(compressedPublicKey))
    throw new Error("wallet public key must be compressed secp256k1 hex");
  secp256k1.ProjectivePoint.fromHex(compressedPublicKey);
  if (
    feeUtxos.length === 0 ||
    feeUtxos.some((outpoint) => !OUTPOINT.test(outpoint))
  )
    throw new Error("fee UTXOs must contain txid:vout outpoints");
  const authMethod: TickAuthMethod = {
    kind: "scriptPubKey-auth",
    auth_data: authScriptPubKey,
  };
  validateAuthMethod(authMethod);
  return {
    header: {
      signature: "",
      public_key: compressedPublicKey.slice(2).toLowerCase(),
      fee_utxos: [...feeUtxos],
      signature_scheme: WALLET_REQUEST_SIGNATURE_SCHEME,
      signing_public_key: compressedPublicKey.toLowerCase(),
    },
    requests: [
      {
        kind: "tick-utxo",
        payload: JSON.stringify({ utxo_auth_method: authMethod }),
      },
    ],
  };
}

export function walletRequestSigningMessage(request: TickRequest): string {
  if (
    request.header.signature_scheme !== WALLET_REQUEST_SIGNATURE_SCHEME ||
    !request.header.signing_public_key
  ) {
    throw new Error("request must use wallet message authorization");
  }
  return `${REQUEST_TAG}\n${WALLET_REQUEST_SIGNATURE_SCHEME}\n${JSON.stringify([
    request.header.public_key,
    request.header.signing_public_key,
    request.header.fee_utxos,
    request.requests,
  ])}`;
}

function assertFeedId(feedId: number): void {
  if (!Number.isInteger(feedId) || feedId < 0 || feedId > 0xffffffff) {
    throw new Error("price feed id must be an unsigned 32-bit integer");
  }
}

export function createWalletSignedPriceRequest(
  compressedPublicKey: string,
  feeUtxos: string[],
  authScriptPubKey: string,
  priceFeedId: number,
  options: { withTick?: boolean } = {},
): TickRequest {
  assertFeedId(priceFeedId);
  const request = createWalletTickRequest(
    compressedPublicKey,
    feeUtxos,
    authScriptPubKey,
  );
  const tick = request.requests[0];
  if (!tick) throw new Error("wallet request has no Tick template");
  request.requests = [
    {
      kind: "signed-price-data",
      payload: JSON.stringify({
        ...JSON.parse(tick.payload),
        price_feed_id: priceFeedId,
      }),
    },
  ];
  if (options.withTick) request.requests.push(tick);
  return request;
}

export function createTickRequest(
  privateKey: string,
  feeUtxos: string[],
  authMethod?: TickAuthMethod,
): TickRequest {
  return buildRequest(privateKey, feeUtxos, "tick-utxo", authMethod);
}

/**
 * A priced request: issues an Oracle Verifier and returns the signed rate,
 * checked by {@link verifySignedPriceData}. `withTick` orders a Tick in the
 * same batch, at the fees of a second output.
 */
export function createSignedPriceRequest(
  privateKey: string,
  feeUtxos: string[],
  priceFeedId: number,
  authMethod?: TickAuthMethod,
  options: { withTick?: boolean } = {},
): TickRequest {
  if (
    !Number.isInteger(priceFeedId) ||
    priceFeedId < 0 ||
    priceFeedId > 0xffffffff
  ) {
    throw new Error("price feed id must be an unsigned 32-bit integer");
  }
  return buildRequest(
    privateKey,
    feeUtxos,
    "signed-price-data",
    authMethod,
    priceFeedId,
    options.withTick,
  );
}

function buildRequest(
  privateKey: string,
  feeUtxos: string[],
  kind: TickRequestKind,
  authMethod: TickAuthMethod | undefined,
  priceFeedId?: number,
  withTick?: boolean,
): TickRequest {
  assertPrivateKey(privateKey);
  if (
    feeUtxos.length === 0 ||
    feeUtxos.some((outpoint) => !OUTPOINT.test(outpoint))
  ) {
    throw new Error("fee UTXOs must contain txid:vout outpoints");
  }
  const publicKey = publicKeyFromPrivateKey(privateKey);
  const selectedAuth = authMethod ?? {
    kind: "signature-auth",
    auth_data: publicKey,
  };
  validateAuthMethod(selectedAuth);
  // The network rejects a payload carrying any field it does not know, and a
  // plain Tick must name no feed at all, so the key is present only for a
  // priced request and spelled as the specification spells it.
  const payload = JSON.stringify(
    priceFeedId === undefined
      ? { utxo_auth_method: selectedAuth }
      : { utxo_auth_method: selectedAuth, price_feed_id: priceFeedId },
  );
  const request: TickRequest = {
    header: {
      signature: "",
      public_key: publicKey,
      fee_utxos: [...feeUtxos],
    },
    requests: [{ kind, payload }],
  };
  // A contract holds a price against the time of a Tick spent beside its
  // Verifier, so one batch can order both under the same authentication.
  if (withTick)
    request.requests.push({
      kind: "tick-utxo",
      payload: JSON.stringify({ utxo_auth_method: selectedAuth }),
    });
  request.header.signature = bytesToHex(
    schnorr.sign(tickRequestSigningHash(request), privateKey),
  );
  return request;
}

export function tickRequestSigningHash(request: TickRequest): Uint8Array {
  const message =
    request.requests.map(({ payload }) => payload).join("") +
    request.header.fee_utxos.join("");
  const tagHash = sha256(utf8ToBytes(REQUEST_TAG));
  return sha256(
    new Uint8Array([...tagHash, ...tagHash, ...utf8ToBytes(message)]),
  );
}

/** The 32 canonical bytes the network signs, as the numbers they encode. */
export function decodePriceData(priceData: string): PriceFeedData {
  if (!HEX_32.test(priceData)) {
    throw new Error("price data must be 32-byte hex");
  }
  const bytes = hexToBytes(priceData);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  return {
    feedId: view.getUint32(0),
    decimals: view.getUint32(4),
    price: view.getBigUint64(8),
    receivedAt: view.getBigUint64(16),
    validUntil: view.getBigUint64(24),
  };
}

/**
 * Authenticate a fresh rate against the caller's trusted current Storm Eye root.
 * This does not establish issuance, confirmation, or unspentness of a Verifier.
 */
export function verifySignedPriceData(
  details: SignedPriceData,
  verification: SignedPriceVerification,
): boolean {
  try {
    if (typeof verification.now !== "bigint" || verification.now < 0n)
      return false;
    const price = authenticatedPrice(details, verification);

    return (
      price !== null &&
      price.receivedAt <= verification.now &&
      verification.now < price.validUntil
    );
  } catch {
    return false;
  }
}

/**
 * The rate, when a member of the trusted Storm Tree signed it for the expected
 * feed and decimals; null otherwise. The time it is read at is the caller's.
 */
function authenticatedPrice(
  details: SignedPriceData,
  verification: Omit<SignedPriceVerification, "now">,
): PriceFeedData | null {
  try {
    if (!HEX_32.test(verification.stormTreeRoot)) return null;
    assertFeedId(verification.feedId);
    assertFeedId(verification.decimals);

    const price = decodePriceData(details.price_data);
    if (
      price.feedId !== verification.feedId ||
      price.decimals !== verification.decimals ||
      price.validUntil <= price.receivedAt ||
      price.validUntil - price.receivedAt > PRICE_VALIDITY_SECONDS
    )
      return null;

    const { signature, branch, proof } = details.storm_tree_bloom;
    if (
      !HEX_32.test(branch) ||
      !/^[0-9a-f]{128}$/i.test(signature) ||
      !Array.isArray(proof) ||
      proof.length < 1 ||
      proof.length > MAX_STORM_TREE_DEPTH
    )
      return null;

    let root = sha256(new Uint8Array([...hexToBytes(branch), 0x01]));
    for (const sibling of proof) {
      if (typeof sibling.right !== "boolean" || !HEX_32.test(sibling.hash))
        return null;
      const hash = hexToBytes(sibling.hash);
      root = sha256(
        new Uint8Array(sibling.right ? [...hash, ...root] : [...root, ...hash]),
      );
    }
    if (bytesToHex(root) !== verification.stormTreeRoot.toLowerCase())
      return null;

    const tagHash = sha256(utf8ToBytes(PRICE_TAG));
    const message = sha256(
      new Uint8Array([
        ...tagHash,
        ...tagHash,
        ...hexToBytes(details.price_data),
      ]),
    );

    return schnorr.verify(hexToBytes(signature), message, hexToBytes(branch))
      ? price
      : null;
  } catch {
    return null;
  }
}

export function parseExecutedTick(
  status: TickRequestStatus,
): { txid: string; results: TickRequestResult[] } | null {
  if (
    status.payload === null ||
    (status.status !== "processing" &&
      status.status !== "included" &&
      status.status !== "executed")
  ) {
    return null;
  }
  return JSON.parse(status.payload) as {
    txid: string;
    results: TickRequestResult[];
  };
}

/** The one result of `kind` in a finalized batch, or null before it is final. */
function executedResult(
  status: TickRequestStatus,
  kind: TickRequestKind,
  name: string,
): { txid: string; result: TickRequestResult } | null {
  if (status.status !== "executed") return null;
  const executed = parseExecutedTick(status);
  if (!executed) return null;
  if (!HEX_32.test(executed.txid) || !Array.isArray(executed.results))
    throw new Error("invalid issuance result");
  const results = executed.results.filter((result) => result.kind === kind);
  if (results.length !== 1)
    throw new Error(`expected exactly one issued ${name}`);
  const result = results[0];
  if (!result) throw new Error(`issuance result has no ${name}`);
  if (
    !Number.isInteger(result.vout) ||
    result.vout < 0 ||
    result.vout > 0xffffffff
  )
    throw new Error(`invalid ${name} output index`);
  return { txid: executed.txid, result };
}

/** Authenticate an executed response; its returned outpoint is not chain-verified. */
export function parseExecutedSignedPrice(
  status: TickRequestStatus,
  verification: SignedPriceVerification,
): { txid: string; verifierVout: number; signedPrice: SignedPriceData } | null {
  const executed = executedResult(status, "signed-price-data", "Verifier");
  if (!executed) return null;
  const signedPrice = JSON.parse(executed.result.payload) as SignedPriceData;
  decodePriceData(signedPrice.price_data);
  if (!verifySignedPriceData(signedPrice, verification))
    throw new Error("oracle price does not verify against the trusted context");
  return {
    txid: executed.txid,
    verifierVout: executed.result.vout,
    signedPrice,
  };
}

/** Check a finalized price and its confirmed, unspent Verifier via an independent chain source. */
export async function verifyExecutedSignedPrice(
  status: TickRequestStatus,
  verification: IssuedPriceVerification,
  chain: ChainClient,
): Promise<ReturnType<typeof parseExecutedSignedPrice>> {
  assertVerifierContext(verification);
  const executed = parseExecutedSignedPrice(status, verification);
  if (!executed) return null;
  await assertIssuedVerifier(executed, verification, chain);

  return executed;
}

function assertTickContext(verification: IssuedTickVerification): void {
  if (
    !HEX_32.test(verification.tickAssetId) ||
    !HEX_32.test(verification.tickTapleafHash)
  )
    throw new Error("trusted Tick asset and tapleaf hash must be 32-byte hex");
}

function assertVerifierContext(
  verification: Pick<
    IssuedPriceVerification,
    "verifierAssetId" | "verifierTapleafHash"
  >,
): void {
  if (
    !HEX_32.test(verification.verifierAssetId) ||
    !HEX_32.test(verification.verifierTapleafHash)
  )
    throw new Error(
      "trusted Verifier asset and tapleaf hash must be 32-byte hex",
    );
}

/** One unit of the Verifier asset, confirmed, unspent and locked to the signing branch. */
async function assertIssuedVerifier(
  executed: {
    txid: string;
    verifierVout: number;
    signedPrice: SignedPriceData;
  },
  verification: Pick<
    IssuedPriceVerification,
    "verifierAssetId" | "verifierTapleafHash"
  >,
  chain: ChainClient,
): Promise<void> {
  const scriptPubKey = elementsTaprootScript(
    executed.signedPrice.storm_tree_bloom.branch,
    verification.verifierTapleafHash,
  );
  await assertUnspentOutput(
    chain,
    executed.txid,
    executed.verifierVout,
    { asset: verification.verifierAssetId, amountSats: 1, scriptPubKey },
    "Verifier",
  );
}

/**
 * Hold an output, read from the chain, against what the trusted context says
 * it must be: confirmed, unspent, explicit, and of this asset, amount and script.
 */
async function assertUnspentOutput(
  chain: ChainClient,
  txid: string,
  vout: number,
  expected: { asset: string; amountSats: number; scriptPubKey: string },
  name: string,
): Promise<void> {
  const utxo = await chain.getUnspentOutput(txid, vout);
  if (
    !utxo ||
    !Number.isSafeInteger(utxo.confirmations) ||
    utxo.confirmations < 1 ||
    utxo.asset?.toLowerCase() !== expected.asset.toLowerCase() ||
    utxo.amountSats !== expected.amountSats ||
    utxo.scriptPubKey?.toLowerCase() !== expected.scriptPubKey
  )
    throw new Error(
      `confirmed unspent ${name} does not match the trusted context`,
    );
}

/**
 * Check a finalized Tick via an independent chain source: confirmed, unspent,
 * in the Tick asset, locked by the trusted voucher leaf, and carrying the
 * reported time.
 */
export async function verifyExecutedTick(
  status: TickRequestStatus,
  verification: IssuedTickVerification,
  chain: ChainClient,
): Promise<IssuedTick | null> {
  assertTickContext(verification);
  const executed = executedResult(status, "tick-utxo", "Tick");
  if (!executed) return null;
  const { timestamp } = JSON.parse(executed.result.payload) as {
    timestamp: number;
  };
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0)
    throw new Error("invalid Tick timestamp");

  const scriptPubKey = elementsTaprootScript(
    UNSPENDABLE_INTERNAL_KEY,
    verification.tickTapleafHash,
  );

  await assertUnspentOutput(
    chain,
    executed.txid,
    executed.result.vout,
    {
      asset: verification.tickAssetId,
      amountSats: timestamp,
      scriptPubKey,
    },
    "Tick",
  );

  return {
    txid: executed.txid,
    vout: executed.result.vout,
    asset: verification.tickAssetId.toLowerCase(),
    timestamp,
    scriptPubKey,
  };
}

/**
 * Check the Tick and the Verifier one batch issued, as a contract spending
 * them together does: each is the confirmed, unspent output its covenant
 * expects, a current member signed the rate, and the rate is still valid at
 * the time the Tick carries. No clock is read: the pair is held against the
 * Tick's time alone, which is what `verify_tick_with_price` enforces.
 */
export async function verifyExecutedTickWithPrice(
  status: TickRequestStatus,
  verification: IssuedTickWithPriceVerification,
  chain: ChainClient,
): Promise<IssuedTickWithPrice | null> {
  assertVerifierContext(verification);
  assertTickContext(verification);
  const executed = executedResult(status, "signed-price-data", "Verifier");
  if (!executed) return null;

  // The signature is checked before the chain is asked about either output.
  const signedPrice = JSON.parse(executed.result.payload) as SignedPriceData;
  const price = authenticatedPrice(signedPrice, verification);
  if (!price)
    throw new Error("oracle price does not verify against the trusted context");
  const tick = await verifyExecutedTick(status, verification, chain);
  if (!tick) return null;
  if (BigInt(tick.timestamp) >= price.validUntil)
    throw new Error("oracle price is not valid at the time of its Tick");
  const verifier = {
    txid: executed.txid,
    verifierVout: executed.result.vout,
    signedPrice,
  };
  await assertIssuedVerifier(verifier, verification, chain);

  return { ...verifier, tick, price };
}

function elementsTaprootScript(
  internalPublicKey: string,
  tapleafHash: string,
): string {
  const tagHash = sha256(utf8ToBytes("TapTweak/elements"));
  const tweakHash = sha256(
    new Uint8Array([
      ...tagHash,
      ...tagHash,
      ...hexToBytes(internalPublicKey),
      ...hexToBytes(tapleafHash),
    ]),
  );
  const tweak = BigInt(`0x${bytesToHex(tweakHash)}`);
  if (tweak >= secp256k1.CURVE.n)
    throw new Error("invalid Elements Taproot tweak");

  const internalKey = secp256k1.ProjectivePoint.fromHex(
    `02${internalPublicKey}`,
  );
  const outputKey =
    tweak === 0n
      ? internalKey
      : internalKey.add(secp256k1.ProjectivePoint.BASE.multiply(tweak));
  return `5120${bytesToHex(outputKey.toRawBytes(true).slice(1))}`;
}

export function createTickSpendPlan(
  tick: IssuedTick,
  resolution: PredictionResolution,
): TickSpendPlan {
  if (!HEX_32.test(resolution.predictionId)) {
    throw new Error("prediction id must be 32-byte hex");
  }
  if (!/^[0-9a-f]{128}$/i.test(resolution.signature)) {
    throw new Error("admin signature must be 64-byte hex");
  }
  if (
    !Number.isSafeInteger(tick.timestamp) ||
    tick.timestamp < resolution.occurredAt
  ) {
    throw new Error(
      "Tick timestamp must be at or after the signed occurrence time",
    );
  }
  assertHex(tick.asset, "Tick asset");

  return {
    inputs: { predictionPosition: 0, tick: 1 },
    outputs: { payout: 0, tickBurn: 1 },
    tickBurnOutput: {
      asset: tick.asset,
      amount: tick.timestamp,
      scriptPubKey: "6a",
    },
    tickWitness: {
      path: "signature-auth",
      burnOutputIndex: 1,
      signatureMessage: "sig_all_hash",
    },
    predictionWitness: {
      predictionId: resolution.predictionId.toLowerCase(),
      occurredAt: resolution.occurredAt,
      adminSignature: resolution.signature.toLowerCase(),
      tickInputIndex: 1,
      payoutOutputIndex: 0,
    },
  };
}

/** Why a wait ended before the request was final. */
function stillWaiting(
  status: TickRequestStatus | undefined,
  timeoutMs: number,
): Error {
  if (status === undefined)
    return new Error(`user request status was not read within ${timeoutMs} ms`);
  const feed =
    status.waiting?.reason === "price"
      ? `, waiting for a rate of feed ${status.waiting.price_feed_id}`
      : "";
  return new Error(
    `user request is still ${status.status} after ${timeoutMs} ms${feed}`,
  );
}

/** A failure that asking again, or asking another node, may get past. */
function isTransient(error: OracleApiError): boolean {
  return [
    "network",
    "timeout",
    "rate_limited",
    "unavailable",
    "server_error",
  ].includes(error.code);
}

/** No answer, or no whole body, within the time a request is given. */
class RequestTimeout extends Error {}

/**
 * `fetch` and the body of its answer, given up once `timeoutMs` pass or
 * `signal` aborts, whether or not the fetch implementation heeds its signal.
 */
async function fetchText(
  fetcher: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<{ response: Response; text: string }> {
  signal?.throwIfAborted();
  const controller = new AbortController();
  const timer = after(timeoutMs, () =>
    controller.abort(new RequestTimeout(`no answer within ${timeoutMs} ms`)),
  );
  const forward = () => controller.abort(signal?.reason);
  signal?.addEventListener("abort", forward, { once: true });
  const stopped = new Promise<never>((_, reject) =>
    controller.signal.addEventListener(
      "abort",
      () => reject(controller.signal.reason),
      { once: true },
    ),
  );
  try {
    const response = await Promise.race([
      fetcher(url, { ...init, signal: controller.signal }),
      stopped,
    ]);
    const text = await Promise.race([response.text(), stopped]);
    return { response, text };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", forward);
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** A request or wait limit: positive milliseconds a timer keeps, or `Infinity`. */
function assertTimeoutMs(value: number, name: string): void {
  if (!(value === Infinity || (value > 0 && value <= MAX_TIMER_MS)))
    throw new Error(
      `${name} must be positive milliseconds, at most ${MAX_TIMER_MS}, or Infinity`,
    );
}

/** `setTimeout`, armed only for a delay a timer can keep: `Infinity` never fires. */
function after(
  milliseconds: number,
  run: () => void,
): ReturnType<typeof setTimeout> | undefined {
  return milliseconds <= MAX_TIMER_MS
    ? setTimeout(run, milliseconds)
    : undefined;
}

function sleep(milliseconds: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const abort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(
      () => {
        signal?.removeEventListener("abort", abort);
        resolve();
      },
      Math.min(milliseconds, MAX_TIMER_MS),
    );
    signal?.addEventListener("abort", abort, { once: true });
  });
}

function assertPrivateKey(privateKey: string): void {
  if (!HEX_32.test(privateKey)) {
    throw new Error("private key must be 32-byte hex");
  }
  schnorr.getPublicKey(hexToBytes(privateKey));
}

function assertXOnlyPublicKey(publicKey: string): void {
  if (!HEX_32.test(publicKey)) {
    throw new Error("public key must be 32-byte x-only hex");
  }
  schnorr.utils.lift_x(BigInt(`0x${publicKey}`));
}

function assertOutpoint(txid: string, vout: number): void {
  if (
    !HEX_32.test(txid) ||
    !Number.isInteger(vout) ||
    vout < 0 ||
    vout > 0xffffffff
  )
    throw new Error("outpoint must be a 32-byte hex txid and an output index");
}

function oracleErrorCode(status: number, message: string): OracleErrorCode {
  if (status === 503)
    return message === NOT_COORDINATOR ? "not_coordinator" : "unavailable";
  if (status >= 500) return "server_error";
  if (status === 401 || status === 403) return "unauthorized";
  if (status === 404) return "not_found";
  if (status === 408) return "timeout";
  if (status === 409) return "conflict";
  if (status === 429) return "rate_limited";
  return "invalid_request";
}

/** The parsed body, or undefined when it is not JSON. */
function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
