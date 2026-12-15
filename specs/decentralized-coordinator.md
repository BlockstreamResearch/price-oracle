# Decentralized Coordinator Specification

## Introduction

This document describes how the oracle network handles user requests without a fixed coordinator node. It extends the Oracle Network Specification (`oracle-network-architecture.md`, referred to below as the general specification) and replaces its coordinator node (Part I, Section 6). Anything this document does not mention stays as the general specification defines it.

## Motivation

In the general specification the coordinator is one fixed node, the discovery node, and its public key is part of the network state. The network depends on that node in three ways:

1. While it is offline, no user request is accepted or executed, and the Storm Eye timelock is not renewed.
2. It cannot be replaced. The current implementation refuses a member update that removes it.
3. It alone chooses which user requests are executed.

The purpose of this document is to remove these dependencies.

# Part I. Network topology

## 1\. Coordinator nodes

**Every node is a coordinator.** It accepts user requests and executes them through the Storm Eye UTXOs assigned to it for the current block. Every node computes that assignment on its own from the chain, and a node that spends a UTXO assigned to another node gets no signature.

A user request names its coordinator, and no other node can execute it. Conflicting requests that a user addresses to two coordinators are invalidated by all nodes.

## 2\. Coordinator duties

This document reassigns every duty of the coordinator of the general specification.

| Duty | Defined in (general specification) | New owner |
| :---- | :---- | :---- |
| Exposing the REST API for users | Part I, Section 6 | Every node. |
| Sending `execute-user-requests` | Part VI, Section 1.2 | The owner of the issuance lane (Part II, Section 1 of this document). |
| Storing user requests and serving their status | Part VII, Section 2.5 | The coordinator that the request names (Part III of this document). |
| Refusing requests that spend a reserved-fee UTXO | Part V, Section 3 | Every node, when a request is submitted and again before it signs `execute-user-requests`. Each node's indexer already records these UTXOs in `MonitoredUTXOs`. |
| Renewing the Storm Eye timelock | Part IV, Section 2 | The renewing node of a renewal block (Part II, Section 3 of this document). |
| Providing `ExchangeRateInfo::main` | Part I, Section 11.2.3 | The node that answers the query. |
| Announcing the network assets | Part VII, Section 2.4. The implementation accepts `network-assets` only from the coordinator. | Every node can send `network-assets`. A node accepts it only from a peer it marked as `Discovery` and never replaces an asset it already stores. |
| Being recorded in the network state | Part I, Section 6 | Nobody. The coordinator public key leaves the network state, and `update-network-members` can remove any member. |

## 3\. Member order

`members(h)` is the list of network members at block `h`, taken from the `NetworkMembers` table and sorted in ascending byte order of their public keys. `n` is its length.

**The network leader rotation uses the same order: the leader of block `h` is `members(h)[h mod n]`.** Both must sort the same encoding of the keys. The implementation sorts 33-byte compressed keys for the leader rotation, while `NetworkMembers` stores 32-byte x-only keys, which can order the members differently.

## 4\. Chain anchor

Every message that asks for a signature over a transaction names the block the transaction was built on, in a field `anchor`: `execute-user-requests`, `renew-storm-utxos`, `execute-voting-request`, `burn-expired-utxos` and `exchange-rewards`. The implementation already carries this field as `chain_tip`.

```rust
struct ChainAnchor {
    block_height: u64,
    block_hash: Hash,
}
```

| Field | Description |
| :---- | :---- |
| `block_height` | The height of the block the transaction was built on. Written as `h` in this document. |
| `block_hash` | The hash of that block. |

A node that is asked to sign a message sent by another node is called a cosigner. A cosigner rejects a message by creating no signing session and sending no nonces.

**A cosigner signs a message only while its anchor is the tip of the chain the cosigner has indexed.** A cosigner that is behind indexes up to the anchor first.

Every role in this document is computed at the anchor's height, so the sender and its cosigners evaluate it on the same state, and a change of members or of Storm Eye UTXOs takes effect at the block that confirms it.

The checks of this document come in addition to the validation of the general specification. A cosigner rejects a message that fails any of them.

# Part II. Storm Eye and reissuance token UTXOs

## 1\. Storm Eye distribution

The set of Storm Eye UTXOs and its split are calculated at every block. Each node derives them from the chain it has indexed; nothing is stored or exchanged.

At block `h`:

1. **Set.** `storm_eyes(h)` is the list of Storm Eye UTXOs unspent as of block `h`, sorted by transaction id bytes and then by output index.
2. **Split.** The first half of the list serves user request processing. The second half serves burn processing and belongs to the network leader of the block (general specification, Part VI, Section 2.1).
3. **Distribution.** The UTXO at position `i` of the first half is issuance lane `i`. Its owner is `members(h)[calculate_lane_owner(h, i, n)]`, which distributes the lanes over the coordinators in the order of their public keys.

```rust
/// Calculates the number of issuance lanes for a number of Storm Eye UTXOs.
fn calculate_issuance_lane_count(storm_eye_utxo_count: u64) -> u64 {
    return storm_eye_utxo_count / 2
}

/// Calculates the position in the member order of the node that owns an issuance lane at a block.
fn calculate_lane_owner(block_height: u64, lane: u64, member_count: u64) -> u64 {
    return (block_height + 1 + lane) % member_count
}
```

Lane 0 goes to the node after the network leader, so the leader, which runs the burning rounds of the block, owns a lane only when there are at least `n` lanes. The distribution moves by one position per block, which keeps it fair when there are fewer lanes than nodes.

Example for three members `N0`, `N1`, `N2` and six Storm Eye UTXOs:

| `h mod 3` | Network leader | Lane 0 | Lane 1 | Lane 2 |
| :---- | :---- | :---- | :---- | :---- |
| 0 | `N0` | `N1` | `N2` | `N0` |
| 1 | `N1` | `N2` | `N0` | `N1` |
| 2 | `N2` | `N0` | `N1` | `N2` |

Five members and six Storm Eye UTXOs give each node a lane in three of every five blocks, with a wait of at most two blocks.

**The network should hold at least `2 * n` Storm Eye UTXOs, so that every node owns a lane in every block.** The count is raised by a `split-storm-eye` vote (Section 4). More lanes do not raise the issuance capacity of a block: a lane's transaction is limited to `calculate_max_issuance_round_tx_size()`, evaluated with the length of `storm_eyes(h)` in place of `MAX_STORM_EYE_UTXOS` (general specification, Part VI, Section 1.1).

`tokens(a, h)` is the list of reissuance token UTXOs of the network-issued asset `a` unspent as of block `h`, sorted like `storm_eyes(h)`.

**Lane `i` also holds the UTXO at position `i` of each `tokens(a, h)`.** A lane beyond the end of that list cannot issue the asset `a`, so every network-issued asset should have at least as many reissuance token UTXOs as there are lanes (Section 4).

A lane carries one issuance transaction per block: the UTXOs that the transaction returns are unconfirmed and enter the lists only with the next block, under a new transaction id.

## 2\. Lane rule

**A node may spend only the UTXOs of the lanes it owns.** A cosigner refuses to sign `execute-user-requests` unless its transaction spends exactly one Storm Eye UTXO, of a lane that the sender owns, and no reissuance token UTXO outside that lane.

The network leader is held to the second half in the same way: a cosigner refuses to sign `burn-expired-utxos` or `exchange-rewards` whose transaction spends a Storm Eye UTXO of the first half.

## 3\. Storm Eye renewal

The renewal transaction moves every Storm Eye UTXO to the new timelock at once, so it conflicts with every issuance and burning transaction of the same block. Without a fixed coordinator to schedule it, the renewal receives blocks of its own.

```rust
/// How long before the rescue block number the renewal starts (30 days).
const RENEWAL_LEAD_BLOCKS: u64 = 43_200;

/// The distance between two renewal blocks (1 hour).
const RENEWAL_BLOCK_INTERVAL: u64 = 60;

/// Tells whether a block is reserved for the Storm Eye renewal.
fn is_renewal_block(block_height: u64, rescue_block_number: u64) -> bool {
    return block_height + RENEWAL_LEAD_BLOCKS >= rescue_block_number
        && block_height % RENEWAL_BLOCK_INTERVAL == 0
}

/// Calculates the position in the member order of the node that renews at a renewal block.
fn calculate_renewing_node(block_height: u64, member_count: u64) -> u64 {
    return (block_height / RENEWAL_BLOCK_INTERVAL) % member_count
}
```

**`renew-storm-utxos` is valid only when its anchor is a renewal block `h` and its sender is `members(h)[calculate_renewing_node(h, n)]`.**

The renewal transaction records the public key of the renewing node, whose Droplets pay the fee, as in every transaction that spends from the Treasury (general specification, Part I, Section 10). A cosigner rejects the message if the transaction records another key, or if those Droplets do not cover the fee.

While a renewal block is the chain tip, no node sends any other message whose transaction spends a Storm Eye UTXO, and a cosigner rejects such a message.

Once the renewal transaction is confirmed, the rescue block number lies three years ahead and no block is reserved until the next renewal. If the renewing node is offline or cannot pay, the next renewal block falls to the next node in the member order one hour later. The lead allows 720 attempts.

## 4\. Splitting and merging

The number of Storm Eye UTXOs and of reissuance token UTXOs changes by vote (general specification, Part IV, Section 3). This document adds the `split-reissuance-token` kind, and changes how `split-storm-eye` and `merge-storm-eyes` are requested and executed.

A vote can stay open for a week, while a UTXO gets a new transaction id whenever it is used. A request that names a UTXO, as `split-storm-eye` and `merge-storm-eyes` do in the general specification, goes stale before it is executed, and its transaction spends UTXOs that belong to other nodes in that block.

**A voting request of this section therefore names no UTXO. The node that executes it uses UTXOs that are its own in the block, and keeps them out of its issuance or burning rounds for that block.**

The amounts are fixed, so that a cosigner can check the transaction exactly: when a UTXO is split, each new UTXO holds its amount divided by the number of new UTXOs, which must be at least 1, and the first also holds the remainder.

A cosigner performs the checks of each kind on `execute-voting-request`, and also rejects the message when a transaction in its mempool spends one of its inputs.

### 4.1 Split Storm Eye

```rust
struct SplitStormEyes {
    number_of_splits: u64,
}
```

| Field | Description |
| :---- | :---- |
| `number_of_splits` | The number of UTXOs that one Storm Eye UTXO is split into. Above 1 and below `MAX_SPLIT_UTXOS_COUNT`. |

1. The transaction spends exactly one Storm Eye UTXO, of a lane that the sender owns.
2. The transaction creates `number_of_splits` Storm Eye UTXOs in the fixed amounts.

### 4.2 Merge Storm Eyes

```rust
struct MergeStormEyes {
    number_of_utxos: u64,
}
```

| Field | Description |
| :---- | :---- |
| `number_of_utxos` | The number of Storm Eye UTXOs that are merged into one. Above 1 and below `MAX_MERGE_UTXOS_COUNT`. |

A merge needs more Storm Eye UTXOs than a lane holds, so the network leader runs it in the second half.

1. The sender is the network leader of the block.
2. The transaction spends exactly the last `number_of_utxos` UTXOs of `storm_eyes(h)`, and all of them lie in the second half.
3. The transaction creates one Storm Eye UTXO that holds the sum of their amounts.

### 4.3 Split reissuance token

The `split-reissuance-token` kind takes ID 3, after the vote kinds that the implementation numbers from 0 to 2.

```rust
struct SplitReissuanceToken {
    asset_id: AssetId,
    number_of_splits: u64,
}
```

| Field | Description |
| :---- | :---- |
| `asset_id` | The Asset ID of the network-issued asset whose reissuance token is split: the Tick Asset or the Oracle Verifier Asset. |
| `number_of_splits` | The number of UTXOs that one reissuance token UTXO is split into. At least 2. |

The Storm Eye UTXO of the lane authorizes the transaction. The contracts are not modified: reissuance tokens are locked by the Treasury contract, which only requires a Storm Eye UTXO in the transaction.

1. The transaction spends exactly one Storm Eye UTXO and exactly one reissuance token UTXO, both of one lane that the sender owns.
2. The reissuance token UTXO is of the asset that the request names.
3. The transaction returns the Storm Eye UTXO unchanged and creates `number_of_splits` UTXOs of the reissuance token under the Treasury contract, in the fixed amounts.
4. The new UTXOs are blinded like the UTXO they replace, with the key that every node holds, so that every node can still read their amounts.

The implementation issues each reissuance token as a single UTXO of 1 token, which is 100 000 000 base units: enough to split far beyond the number of lanes, but only one lane can issue until the first split. It also accepts a reissuance token UTXO only if it holds that whole amount, which has to change.

Reissuance tokens are never merged: a UTXO beyond the last lane stays unused.

## 5\. Network members update

The transaction of an `update-network-members` request moves every Storm Eye UTXO to the new Storm Tree root, so it conflicts with every other transaction that spends one (general specification, Part IV, Section 3.3.2).

**While a node holds a migration session, it sends no other message whose transaction spends a Storm Eye UTXO, and as a cosigner it rejects such a message.** It resumes when the transaction is confirmed or the session is discarded.

A user request that names a removed node can no longer be executed and expires.

# Part III. User requests

## 1\. Network user requests

The header of `NetworkUserRequests` gains two fields (general specification, Part I, Section 11.1).

```rust
struct Header {
    signature: String,
    public_key: String,
    coordinator_public_key: String,
    expiry_block_height: u64,
    fee_utxos: [String],
}
```

| Field | Description |
| :---- | :---- |
| `Header::coordinator_public_key` | The public key of the coordinator the request is addressed to. No other node can execute the request. |
| `Header::expiry_block_height` | The last block height at which the request can be executed. |
| `Header::signature` | The user signs the concatenation of the general specification followed by: 3\. **Coordinator public key** – the 32 raw bytes of `coordinator_public_key`. 4\. **Expiry block height** – `expiry_block_height` as 8 big-endian bytes. The tag is unchanged. |

**The signature covers the coordinator public key, so a node cannot replay a request it has seen as if the user had addressed it to that node.** The expiry limits how long a fee UTXO is tied to one coordinator.

```rust
/// The largest number of blocks between the chain tip and the expiry of a user request.
const MAX_USER_REQUEST_LIFETIME_BLOCKS: u64 = 10;
```

**A request is live at block `h` when `h <= expiry_block_height <= h + MAX_USER_REQUEST_LIFETIME_BLOCKS`.**

`NetworkInfo` gains the two fields that a user needs to build the header (general specification, Part I, Section 11.2.2). The user can check the key against the member public keys recorded on-chain (general specification, Part VII, Section 1.1).

```rust
struct NetworkInfo {
    magic: String,
    auth_asset_id: String,
    tick_asset_id: String,
    oracle_verifier_asset_id: String,
    public_key: String,
    block_height: u64,
}
```

| Field | Description |
| :---- | :---- |
| `public_key` | The public key of the node that answers. The user writes it into `Header::coordinator_public_key`. |
| `block_height` | The height of the chain tip the node has indexed. The user chooses `Header::expiry_block_height` from it. |

## 2\. User requests submission

A user sends `NetworkUserRequests` to the coordinator it names. Node addresses reach users out of band, like the network asset information (general specification, Part VIII, Section 1.1).

The coordinator performs the following checks:

1. `Header::coordinator_public_key` is its own public key.
2. The request is live at its chain tip.
3. No `pending` or `processing` request of the coordinator names one of the fee UTXOs.
4. The request conflicts with no request that the coordinator knows (Section 3).

The coordinator stores an accepted request as `pending` in its own `NetworkUserRequestsStatus` table, and sets it to `failed` if it is still `pending` when it expires.

**A user must not sign a request that names a fee UTXO of another request of theirs that has not expired.** To leave a coordinator that does not execute a request, the user waits for the request to expire, or signs a new request with other fee UTXOs.

## 3\. Conflicting user requests

**Two user requests conflict when they name a common fee UTXO, name different coordinators, and are both live.** Only the user can create a conflict, because a node cannot forge the user's signature over another coordinator.

A node knows a user request from the moment it accepts the request over REST or receives it, with a valid user signature, in `execute-user-requests` or `user-requests-conflict`, until the request expires.

A node that validates a user request, over REST or as a cosigner, and finds that it conflicts with a request it knows sends both to every member in `user-requests-conflict`. The ID of this node message kind continues after `protocol-settings`, which holds ID 13 in the implementation.

| ID | Kind | Description |
| :---- | :---- | :---- |
| `14` | `user-requests-conflict` | Carries two conflicting user requests as the proof of their conflict. |

```rust
struct UserRequestsConflict {
    first: NetworkUserRequests,
    second: NetworkUserRequests,
}
```

A node performs the following validation on `user-requests-conflict`:

1. Both user requests are well-formed and carry valid user signatures.
2. The two user requests conflict at the node's chain tip.
3. The common fee UTXO is an unspent UTXO of the user's account at that tip.

**Every node, the sender included, invalidates both requests of a valid `user-requests-conflict`.** It records both as known, so each conflicts with a known request for as long as the other is live: a cosigner rejects `execute-user-requests` that contains either, and their coordinators set them to `failed`.

A signature cannot be withdrawn: a request whose issuance transaction is already signed stays `processing` and becomes `executed` when the transaction confirms. A conflict therefore ends with both requests failed, or with one executed and the other failed.

## 4\. User requests status

`GET /requests/{request_hash}` is answered by the coordinator that the request names. Any other node answers that the request does not exist.

# Part IV. Network-issued UTXOs issuance

## 1\. Issuance round

A node runs one issuance round for each lane it owns. It starts the round when it indexes the block, so that its transaction is confirmed with the next block, and abandons a round that it has not broadcast by the time the next block arrives.

Lanes share no network UTXO, so the rounds of one block need no order and do not wait for each other.

## 2\. Issuance requesting

A cosigner performs the following checks on `execute-user-requests`:

1. The transaction obeys the lane rule (Part II, Section 2 of this document).
2. Every user request names the sender in `Header::coordinator_public_key`.
3. Every user request is live at the anchor.
4. No user request conflicts with a request the cosigner knows (Part III, Section 3 of this document).
5. No transaction in the cosigner's mempool spends an input of this transaction.

The following diagram demonstrates a request served through lane 1.

```mermaid
sequenceDiagram
    participant U as User
    participant A as Node A (owner of lane 1)
    participant C as Cosigners
    participant L as Liquid
    U->>A: POST /requests, request names A
    A-->>U: request hash
    Note over A: indexes block h, owns lane 1
    A->>C: execute-user-requests, anchor h
    Note over C: inputs belong to lane 1, lane 1 belongs to A, requests name A
    C-->>A: signing-nonces, partial-signatures
    A->>L: issuance transaction
    U->>A: GET request status
```

# Part V. State

## 1\. On-chain state

This document adds no table. A node computes the Storm Eye distribution from `NetworkMembers` and `OperationUTXOs`, which its indexer maintains (general specification, Part VII, Section 1).

## 2\. Off-chain state

`NetworkUserRequestsStatus` holds only the requests addressed to the node and cannot be recovered from other nodes.

Each node also records the user requests it knows (Part III, Section 3 of this document), and deletes a record once its chain tip is above the expiry block height.

```sql
CREATE TABLE KnownUserRequests (
    request_hash BYTEA NOT NULL UNIQUE,
    request BYTEA NOT NULL,
    expiry_block_height BIGINT NOT NULL
);
```

A node that lost this table can sign for a request without noticing its conflict. Liquid still confirms only one transaction that spends a fee UTXO, so two conflicting requests are never both executed.

# Part VI. Failure handling

| Case | Behaviour |
| :---- | :---- |
| The owner of a lane is offline. | The lane stays unused in that block. The requests addressed to the owner wait for its return or expire. |
| An issuance transaction is not confirmed with the next block. | Its Storm Eye and reissuance token UTXOs stay spent in the mempool. The lanes that hold them cannot use them until the transaction confirms. |
| The signing session expires. | The owner retries with another Storm Tree Branch while the anchor is still the chain tip (general specification, Part III, Section 3). |
| Two rounds spend the same fee UTXO because no cosigner detected the conflict. | The node whose transaction was refused or displaced sets the other requests of that round back to `pending`. |
