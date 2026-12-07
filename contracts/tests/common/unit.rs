//! Runs a program on one input of an in-memory transaction, without a node.

use simplex::program::{Program, ProgramError, ProgramTrait};
use simplex::provider::SimplicityNetwork;
use simplex::simplicityhl::WitnessValues;
use simplex::simplicityhl::elements::{OutPoint, Script, Txid};
use simplex::transaction::{FinalTransaction, PartialInput, PartialOutput, ProgramInput, UTXO};

/// What the program's input holds, in the network's policy asset.
const AMOUNT: u64 = 1_000;

/// Whether signature checks run. `Skipped` passes every `bip_0340_verify`, for cases that
/// test what surrounds a signature without signing the unit transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signatures {
    Checked,
    Skipped,
}

/// Spends the program's input alone into one `OP_TRUE` output, and panics unless the
/// program accepts.
#[track_caller]
pub fn accepts(program: &Program, witness: impl Into<WitnessValues>, signatures: Signatures) {
    if let Err(error) = run_in(program, witness.into(), signatures) {
        panic!("the program rejected the unit case: {error}");
    }
}

fn run_in(
    program: &Program,
    witness: WitnessValues,
    signatures: Signatures,
) -> Result<(), ProgramError> {
    let network = SimplicityNetwork::default_regtest();
    let asset = network.policy_asset();
    let utxo = UTXO::explicit(
        OutPoint::new(Txid::from_byte_array([0xf0; 32]), 0),
        program.get_script_pubkey(&network),
        AMOUNT,
        asset,
    );

    let mut ft = FinalTransaction::new();
    ft.add_program_input(
        PartialInput::new(utxo),
        ProgramInput::new(Box::new(program.clone()), witness.clone()),
        None,
    );
    ft.add_output(PartialOutput::new(Script::from(vec![0x51]), AMOUNT, asset));

    let (pst, _) = ft.extract_pst().expect("the unit transaction is explicit");

    match signatures {
        Signatures::Checked => program.finalize(&pst, &witness, 0, &network),
        Signatures::Skipped => program.finalize_unverified(&pst, &witness, 0, &network),
    }
    .map(|_| ())
}
