use simplex::either::Either;

use contracts::auth::{Branch, WITNESS_DEPTH, build_tree};
use price_feed::PriceFeedData;

use super::case::{self, Bytes32};
use super::common::case::DispatchCase;

/// A proof that uses all `WITNESS_DEPTH` levels, the deepest the covenant takes.
#[test]
fn network_authorization_folds_the_full_witness_depth() {
    let leaves: Vec<Branch> = (0..(1u32 << (WITNESS_DEPTH - 1)) + 1)
        .map(|index| {
            let mut branch = [0x42; 32];
            branch[..4].copy_from_slice(&index.to_be_bytes());
            branch
        })
        .collect();
    let tree = build_tree(&leaves);
    let proof = case::proof_in(&tree, leaves[0]);

    assert!(proof.iter().all(Either::is_right), "every level is used");

    case::network_authorization(tree.root(), leaves[0], proof).accepts_unsigned();
}

#[test]
fn encode_price_feed_data_lays_fields_out_big_endian() {
    let price = PriceFeedData {
        feed_id: 7,
        price: 9_876_543_210,
        decimals: 8,
        received_at: 1_700_000_000,
        valid_until: 1_700_000_060,
    };
    let expected: Bytes32 = [
        0, 0, 0, 7, // feed_id
        0, 0, 0, 8, // decimals
        0, 0, 0, 2, 0x4c, 0xb0, 0x16, 0xea, // price
        0, 0, 0, 0, 0x65, 0x53, 0xf1, 0x00, // received_at
        0, 0, 0, 0, 0x65, 0x53, 0xf1, 0x3c, // valid_until
    ];

    case::encode_price_feed_data(price, expected).accepts();
}

/// Negative control for `library.simf`: every other library test expects an accept,
/// so this shows a wrong `expected` is rejected.
/// Remove once each arm has its own rejecting test.
#[test]
#[should_panic(expected = "the program rejected the unit case")]
fn library_rejects_a_wrong_expected() {
    let price = PriceFeedData {
        feed_id: 7,
        price: 9_876_543_210,
        decimals: 8,
        received_at: 1_700_000_000,
        valid_until: 1_700_000_060,
    };

    case::encode_price_feed_data(price, [0; 32]).accepts_unsigned();
}
