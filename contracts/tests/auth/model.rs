//! What the Storm Eye covenant must decide, written from the spec (§1.4) rather than
//! from `auth.simf`, so the fuzz engine can judge every mutated transaction with it.

use simplex::either::Either;
use simplex::fuzz::{Expect, FuzzCase, FuzzProgram, FuzzProgramTrait};

use contracts::artifacts::account::AccountProgram;
use contracts::artifacts::account::derived_account::{AccountArguments, AccountWitness};
use contracts::artifacts::auth::AuthProgram;
use contracts::artifacts::auth::derived_auth::AuthWitness;
use contracts::artifacts::treasury::TreasuryProgram;
use contracts::artifacts::treasury::derived_treasury::{TreasuryArguments, TreasuryWitness};
use contracts::artifacts::voucher::VoucherProgram;
use contracts::artifacts::voucher::derived_voucher::{VoucherArguments, VoucherWitness};
use contracts::auth::{Branch, WITNESS_DEPTH, WitnessStep};
use storm_tree::smt::{hash_leaf, hash_node};

use super::common::rescue_slot;

pub type Bytes32 = [u8; 32];

/// The two storage slots: the Storm Tree root and the rescue block number.
pub type Storage = (Bytes32, u32);

/// The witness arm of paths 1-5, as `AuthKind` in `auth.simf`.
pub type Kind = Either<u32, Either<Either<(Bytes32, u32), (u32, u32)>, Either<u8, u8>>>;

pub type Bloom = ([u8; 64], Branch, [WitnessStep; WITNESS_DEPTH]);

/// The name the covenant is added to the scenarios with.
pub const AUTH: &str = "auth";

/// §1.4.3: a rescue block update moves the rescue height three years of minutes ahead.
pub const RESCUE_EXTENSION: u32 = 1_576_800;

pub fn storage_slots((merkle_root, rescue_block_number): Storage) -> Vec<Bytes32> {
    vec![merkle_root, rescue_slot(rescue_block_number)]
}

/// The storage a case's covenant is spent with, read back from its slots.
pub fn program_storage(auth: &FuzzProgram<'_, AuthProgram>) -> Storage {
    let slots = auth.storage();
    let height = u32::from_be_bytes(slots[1][28..].try_into().expect("four bytes"));

    (slots[0], height)
}

/// The spec of every scenario: the case is accepted iff each covenant input is and the
/// Storm Eye value they spend all arrives where their path sends it.
pub fn expected(case: &FuzzCase<'_>) -> Expect {
    let auth = case.program::<AuthProgram>(AUTH);
    let model = Model {
        case,
        auth: &auth,
        current: auth.script_hash(),
    };
    let witness = auth.witness();
    let destination = model.destination(witness);

    if auth
        .inputs()
        .iter()
        .all(|&input| model.accepts(witness, input, destination))
        && model.conserves(destination)
    {
        Expect::Accept
    } else {
        Expect::Reject
    }
}

/// A covenant that asks only for a Storm Eye input it names: the Account, the Treasury
/// and the voucher's network path.
pub trait NetworkAuthorized: FuzzProgramTrait {
    /// The name it is added to the scenarios with.
    const NAME: &'static str;

    fn arguments(storm_eye_asset: Bytes32) -> Self::Arguments;

    fn witness(storm_eye_input: u32) -> Self::Witness;

    /// The Storm Eye asset it asks for and the input it names.
    fn storm_eye(program: &FuzzProgram<'_, Self>) -> (Bytes32, usize);
}

impl NetworkAuthorized for AccountProgram {
    const NAME: &'static str = "account";

    fn arguments(storm_eye_asset: Bytes32) -> AccountArguments {
        AccountArguments {
            storm_eye_asset_id: storm_eye_asset,
            account_owner_pubkey: [0; 32],
        }
    }

    fn witness(storm_eye_input: u32) -> AccountWitness {
        AccountWitness {
            storm_eye_input_index: storm_eye_input,
        }
    }

    fn storm_eye(program: &FuzzProgram<'_, Self>) -> (Bytes32, usize) {
        (
            program.arguments().storm_eye_asset_id,
            program.witness().storm_eye_input_index as usize,
        )
    }
}

impl NetworkAuthorized for TreasuryProgram {
    const NAME: &'static str = "treasury";

    fn arguments(storm_eye_asset: Bytes32) -> TreasuryArguments {
        TreasuryArguments {
            storm_eye_asset_id: storm_eye_asset,
        }
    }

    fn witness(storm_eye_input: u32) -> TreasuryWitness {
        TreasuryWitness {
            storm_eye_input_index: storm_eye_input,
        }
    }

    fn storm_eye(program: &FuzzProgram<'_, Self>) -> (Bytes32, usize) {
        (
            program.arguments().storm_eye_asset_id,
            program.witness().storm_eye_input_index as usize,
        )
    }
}

/// A voucher on the network path, whatever its own authentication method.
impl NetworkAuthorized for VoucherProgram {
    const NAME: &'static str = "voucher";

    fn arguments(storm_eye_asset: Bytes32) -> VoucherArguments {
        VoucherArguments {
            storm_eye_asset_id: storm_eye_asset,
            auth_method: 0,
            auth_asset_id: [0; 32],
            auth_script_hash: [0; 32],
            auth_pubkey: [0; 32],
        }
    }

    fn witness(storm_eye_input: u32) -> VoucherWitness {
        VoucherWitness {
            path: Either::Right(Either::Right(Either::Left(storm_eye_input))),
        }
    }

    fn storm_eye(program: &FuzzProgram<'_, Self>) -> (Bytes32, usize) {
        let Either::Right(Either::Right(Either::Left(storm_eye_input))) = program.witness().path
        else {
            unreachable!("the scenario takes the network path")
        };

        (
            program.arguments().storm_eye_asset_id,
            storm_eye_input as usize,
        )
    }
}

/// The spec of a scenario with a network-authorized covenant `P` too: it may move only
/// when the input it names is a Storm Eye the network signed for, on paths 1-5.
pub fn expected_with<P: NetworkAuthorized>(case: &FuzzCase<'_>) -> Expect {
    let auth = case.program::<AuthProgram>(AUTH);
    let (storm_eye_asset, storm_eye) = P::storm_eye(&case.program::<P>(P::NAME));

    let signed_storm_eye = auth.inputs().contains(&storm_eye)
        && case.input_asset(storm_eye) == storm_eye_asset
        && matches!(auth.witness().path, Either::Left(_));

    if expected(case) == Expect::Accept && signed_storm_eye {
        Expect::Accept
    } else {
        Expect::Reject
    }
}

struct Model<'c, 'a> {
    case: &'c FuzzCase<'a>,
    auth: &'c FuzzProgram<'c, AuthProgram>,
    current: Bytes32,
}

impl Model<'_, '_> {
    /// Every path first ties the claimed storage to the script being spent. Paths 1-5 also
    /// need the default signer's branch under the claimed root; the engine signs.
    fn accepts(&self, witness: &AuthWitness, input: usize, destination: Bytes32) -> bool {
        match witness.path {
            Either::Left((storage, bloom, kind)) => {
                let (merkle_root, rescue_block_number) = storage;

                self.script_for(storage) == self.current
                    && self.authorizes(merkle_root, &bloom)
                    && match kind {
                        // 1. inclusion, 2. root update
                        Either::Left(output_index)
                        | Either::Right(Either::Left(Either::Left((_, output_index)))) => {
                            self.moves_whole(input, output_index, destination)
                        }
                        // 3. rescue block update
                        Either::Right(Either::Left(Either::Right((new_height, output_index)))) => {
                            rescue_block_number.checked_add(RESCUE_EXTENSION) == Some(new_height)
                                && self.moves_whole(input, output_index, destination)
                        }
                        Either::Right(Either::Right(Either::Left(count))) => {
                            self.splits(input, count)
                        }
                        Either::Right(Either::Right(Either::Right(count))) => {
                            self.merges(input, count)
                        }
                    }
            }
            // 6. rescue
            Either::Right((storage, output_index)) => {
                self.script_for(storage) == self.current
                    && self.case.lock_height() >= storage.1
                    && self.moves_whole(input, output_index, destination)
            }
        }
    }

    /// The script a path sends the Storm Eye to.
    fn destination(&self, witness: &AuthWitness) -> Bytes32 {
        match witness.path {
            Either::Left(((merkle_root, rescue_block_number), _, kind)) => match kind {
                Either::Right(Either::Left(Either::Left((new_root, _)))) => {
                    self.script_for((new_root, rescue_block_number))
                }
                Either::Right(Either::Left(Either::Right((new_height, _)))) => {
                    self.script_for((merkle_root, new_height))
                }
                _ => self.current,
            },
            Either::Right(_) => self.auth.arguments().rescue_output_script_hash,
        }
    }

    /// No output counts for two inputs: the outputs at the destination, in the covenant's
    /// asset, hold at least what all its inputs spend.
    fn conserves(&self, destination: Bytes32) -> bool {
        let inputs = self.auth.inputs();
        let Some(&first) = inputs.first() else {
            return true;
        };
        let asset = self.case.input_asset(first);

        let spent: u128 = inputs
            .iter()
            .map(|&input| u128::from(self.case.input_amount(input)))
            .sum();
        let arrived: u128 = (0..self.case.transaction().n_outputs())
            .filter(|&output| {
                self.case.output_script_hash(output) == destination
                    && self.case.output_asset(output) == asset
            })
            .map(|output| u128::from(self.case.output_amount(output)))
            .sum();

        arrived >= spent
    }

    fn authorizes(&self, merkle_root: Bytes32, (_, branch, proof): &Bloom) -> bool {
        let signer = self.case.signer().get_schnorr_public_key().serialize();

        let folded = proof
            .iter()
            .fold(hash_leaf(branch), |hash, step| match step {
                Either::Left(()) => hash,
                Either::Right((true, sibling)) => hash_node(sibling, &hash),
                Either::Right((false, sibling)) => hash_node(&hash, sibling),
            });

        *branch == signer && folded == merkle_root
    }

    /// §1.4.1-§1.4.3 and §1.4.6: the whole input, same asset and amount, at one output.
    fn moves_whole(&self, input: usize, output_index: u32, script_hash: Bytes32) -> bool {
        let output = output_index as usize;

        output < self.case.transaction().n_outputs()
            && self.case.output_script_hash(output) == script_hash
            && self.case.output_asset(output) == self.case.input_asset(input)
            && self.case.output_amount(output) == self.case.input_amount(input)
    }

    /// §1.4.4: input 0 into outputs `0..count`, each under the same storage, in the same
    /// asset, adding up to the input.
    fn splits(&self, input: usize, count: u8) -> bool {
        let max = self.auth.arguments().max_split_utxos_count;
        let outputs = usize::from(count);
        let asset = self.case.input_asset(input);

        let total = (0..outputs).try_fold(0u64, |total, output| {
            let same = output < self.case.transaction().n_outputs()
                && self.case.output_script_hash(output) == self.current
                && self.case.output_asset(output) == asset;

            same.then(|| total.checked_add(self.case.output_amount(output)))
                .flatten()
        });

        input == 0 && count > 1 && count < max && total == Some(self.case.input_amount(input))
    }

    /// §1.4.5: inputs `0..count`, each this covenant in the same asset, into output 0.
    fn merges(&self, input: usize, count: u8) -> bool {
        let max = self.auth.arguments().max_merge_utxos_count;
        let inputs = usize::from(count);
        let asset = self.case.input_asset(input);

        let total = (0..inputs).try_fold(0u64, |total, merged| {
            let same = merged < self.case.transaction().n_inputs()
                && self.case.input_script_hash(merged) == self.current
                && self.case.input_asset(merged) == asset;

            same.then(|| total.checked_add(self.case.input_amount(merged)))
                .flatten()
        });

        count > 1
            && count < max
            && input < inputs
            && self.case.transaction().n_outputs() > 0
            && self.case.output_script_hash(0) == self.current
            && total.is_some_and(|total| {
                self.case.output_asset(0) == asset && self.case.output_amount(0) == total
            })
    }

    /// The covenant's script under `storage`, through the Simplex storage layout.
    fn script_for(&self, storage: Storage) -> Bytes32 {
        let mut program = self.auth.program().clone();
        program.set_storage(storage_slots(storage));

        program.get_script_hash(self.case.network())
    }
}
