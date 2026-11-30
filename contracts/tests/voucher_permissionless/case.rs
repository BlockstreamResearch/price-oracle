use simplex::either::Either;
use simplex::fuzz::{Expect, FuzzCase};
use simplex::provider::SimplicityNetwork;
use simplex::simplicityhl::elements::{AssetId, OutPoint, Script, Sequence, Txid};
use simplex::transaction::utxo::UTXO;
use simplex::transaction::{FinalTransaction, PartialInput, PartialOutput};
use simplex::utils::hash_script;

use contracts::artifacts::voucher::VoucherProgram;
use contracts::artifacts::voucher::derived_voucher::{VoucherArguments, VoucherWitness};
use contracts::voucher::{Voucher, VoucherAuthMethod, VoucherParameters, VoucherSpendPath};

use super::common::case::DispatchCase;
use super::common::unit::{self, UnitTx};

/// The witness path of the permissionless burn: `Right(Right(Right(output_index)))`.
pub const PERMISSIONLESS_PATH: [&str; 3] = ["Right", "Right", "Right"];

/// The name the voucher is added to every scenario with.
pub const VOUCHER: &str = "voucher";

const VOUCHER_AMOUNT: u64 = 1_700_000_000;
const VOUCHER_ASSET: [u8; 32] = [4; 32];

pub fn voucher() -> Voucher {
    Voucher::new(VoucherParameters {
        storm_eye_asset_id: AssetId::from_byte_array([1; 32]),
        auth_method: VoucherAuthMethod::Asset {
            auth_asset_id: AssetId::from_byte_array([2; 32]),
        },
        network: SimplicityNetwork::default_regtest(),
    })
}

// The rules, computed independently of the contract.

/// BIP68: a time-based relative lock of at least nine 512-second intervals.
pub fn sequence_allows_burn(sequence: u32) -> bool {
    sequence & 0x8040_0000 == 0x0040_0000 && sequence & 0xffff >= 9
}

/// BIP68 applies to versions 2 and up; the top bit makes a version negative.
pub fn version_allows_burn(version: u32) -> bool {
    (2..=0x7fff_ffff).contains(&version)
}

/// What the contract must decide for a case of the engine, from its transaction.
pub fn expected_permissionless_burn(case: &FuzzCase<'_>) -> Expect {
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

// Transactions for the engine.

fn voucher_utxo(voucher: &Voucher) -> UTXO {
    UTXO::explicit(
        OutPoint::new(Txid::from_byte_array([3; 32]), 0),
        voucher.get_script_pubkey(),
        VOUCHER_AMOUNT,
        AssetId::from_byte_array(VOUCHER_ASSET),
    )
}

/// An input that is not the voucher.
fn neighbour() -> PartialInput {
    PartialInput::new(UTXO::explicit(
        OutPoint::new(Txid::from_byte_array([0xf1; 32]), 0),
        Script::new(),
        unit::AMOUNT,
        unit::asset(),
    ))
}

/// A permissionless burn as the SDK builds it: the voucher at input 0 with the minimum
/// delay, its tagged burn at output 0. A neighbour input follows, so a single swap moves
/// the voucher off the input its burn is tagged for.
pub fn permissionless_transaction() -> FinalTransaction {
    let voucher = voucher();
    let utxo = voucher_utxo(&voucher);

    let mut ft = FinalTransaction::new();
    voucher.attach_spend(
        &mut ft,
        &utxo,
        VoucherSpendPath::PermissionlessBurn {
            voucher_output_index: 0,
        },
    );
    voucher.attach_voucher_output(&mut ft, &utxo, 0);
    ft.add_input(neighbour(), None);
    ft.add_output(PartialOutput::new(
        Script::new(),
        unit::AMOUNT,
        unit::asset(),
    ));
    ft
}

// Unit cases.

/// A burn of the whole input at output 0, tagged for input 0, under the voucher's own
/// `sequence` and the transaction's `version`. `valid_neighbour` adds a second input whose
/// own delay would pass.
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub sequence: u32,
    pub version: u32,
    pub valid_neighbour: bool,
}

impl DispatchCase for Case {
    type Program = VoucherProgram;

    const PROGRAM_NAME: &'static str = VOUCHER;

    fn arguments() -> VoucherArguments {
        voucher().get_parameters().build_arguments()
    }

    fn into_witness(self) -> VoucherWitness {
        VoucherSpendPath::PermissionlessBurn {
            voucher_output_index: 0,
        }
        .build_witness()
    }

    fn unit_tx(&self) -> UnitTx {
        let burn = PartialOutput::new(Voucher::get_burn_script(0), unit::AMOUNT, unit::asset());
        let trailing_inputs = self
            .valid_neighbour
            .then(|| neighbour().with_sequence(Sequence::from_512_second_intervals(9)))
            .into_iter()
            .collect();

        UnitTx {
            leading_outputs: vec![burn],
            trailing_inputs,
            sequence: Some(Sequence(self.sequence)),
            version: Some(self.version),
        }
    }
}
