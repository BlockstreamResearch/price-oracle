//! The Voucher's permissionless burn path, fuzzed against BIP68 and the burn tag the SDK
//! builds.

use simplex::either::Either;
use simplex::fuzz::{Expect, FuzzCase, Mutations, Scenario};
use simplex::provider::SimplicityNetwork;
use simplex::simplicityhl::elements::{AssetId, OutPoint, Script, Txid};
use simplex::transaction::utxo::UTXO;
use simplex::transaction::{FinalTransaction, PartialInput, PartialOutput};
use simplex::utils::hash_script;
use simplex::{FuzzMode, TestContext};

use contracts::artifacts::voucher::VoucherProgram;
use contracts::voucher::{Voucher, VoucherAuthMethod, VoucherParameters, VoucherSpendPath};

/// The witness path of the permissionless burn: `Right(Right(Right(output_index)))`.
const PERMISSIONLESS_PATH: [&str; 3] = ["Right", "Right", "Right"];

/// The name the voucher is added to the scenario with.
const VOUCHER: &str = "voucher";

const VOUCHER_AMOUNT: u64 = 1_700_000_000;
const VOUCHER_ASSET: [u8; 32] = [4; 32];

const NEIGHBOUR_AMOUNT: u64 = 1_000;
const NEIGHBOUR_ASSET: [u8; 32] = [5; 32];

fn voucher() -> Voucher {
    Voucher::new(VoucherParameters {
        storm_eye_asset_id: AssetId::from_byte_array([1; 32]),
        auth_method: VoucherAuthMethod::Asset {
            auth_asset_id: AssetId::from_byte_array([2; 32]),
        },
        network: SimplicityNetwork::default_regtest(),
    })
}

/// BIP68: a time-based relative lock of at least nine 512-second intervals.
fn sequence_allows_burn(sequence: u32) -> bool {
    sequence & 0x8040_0000 == 0x0040_0000 && sequence & 0xffff >= 9
}

/// What the contract must decide for a case of the engine, from its transaction.
fn expected_permissionless_burn(case: &FuzzCase<'_>) -> Expect {
    // Where the voucher input ended up after the mutations.
    let voucher_input = case.input_index(0);

    // The engine generates the witness too, so read which output it points at.
    let Either::Right(Either::Right(Either::Right(burn_output))) =
        case.program::<VoucherProgram>(VOUCHER).witness().path
    else {
        unreachable!("the scenario fixes the permissionless path")
    };
    let burn_output = burn_output as usize;

    let burn_ok = case.transaction().n_outputs() > burn_output
        && case.output_script_hash(burn_output)
            == hash_script(&Voucher::get_burn_script(voucher_input as u32))
        && case.output_asset(burn_output) == case.input_asset(voucher_input)
        && case.output_amount(burn_output) == case.input_amount(voucher_input);
    let sequence = case.input_sequence(voucher_input).to_consensus_u32();

    if burn_ok && sequence_allows_burn(sequence) {
        Expect::Accept
    } else {
        Expect::Reject
    }
}

/// A permissionless burn as the SDK builds it: the voucher at input 0 with the minimum
/// delay, its tagged burn at output 0. A neighbour input and its change follow, so a
/// single swap moves the voucher off the input its burn is tagged for.
fn permissionless_transaction() -> FinalTransaction {
    let voucher = voucher();
    let utxo = UTXO::explicit(
        OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        voucher.get_script_pubkey(),
        VOUCHER_AMOUNT,
        AssetId::from_byte_array(VOUCHER_ASSET),
    );
    let neighbour = UTXO::explicit(
        OutPoint::new(Txid::from_byte_array([0xf1; 32]), 0),
        Script::new(),
        NEIGHBOUR_AMOUNT,
        AssetId::from_byte_array(NEIGHBOUR_ASSET),
    );

    let mut ft = FinalTransaction::new();
    voucher.attach_spend(
        &mut ft,
        &utxo,
        VoucherSpendPath::PermissionlessBurn {
            voucher_output_index: 0,
        },
    );
    voucher.attach_voucher_output(&mut ft, &utxo, 0);
    ft.add_input(PartialInput::new(neighbour), None);
    ft.add_output(PartialOutput::new(
        Script::new(),
        NEIGHBOUR_AMOUNT,
        AssetId::from_byte_array(NEIGHBOUR_ASSET),
    ));
    ft
}

/// Everything the engine can change: amounts, assets, sequences, extra attacker inputs
/// and outputs, reordering. `expected_permissionless_burn` says when the burn still holds.
#[simplex::fuzz]
fn permissionless_burn_survives_transaction_mutations(context: TestContext<FuzzMode>) {
    let mut scenario = Scenario::new(permissionless_transaction());
    scenario
        .add::<VoucherProgram>(VOUCHER)
        .spends(0)
        .bind_arguments(|arguments, _| *arguments = voucher().get_parameters().build_arguments())
        .spending_path("PATH", PERMISSIONLESS_PATH)
        // The only output index the contract may accept; the engine also tries others.
        .requires_witness(|witness, _| {
            *witness = VoucherSpendPath::PermissionlessBurn {
                voucher_output_index: 0,
            }
            .build_witness();
        });

    context
        .engine(scenario)
        .mutations(Mutations::default().layout().everywhere())
        .spec(expected_permissionless_burn)
        .run();
}
