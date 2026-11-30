//! What the Storm Eye covenant must decide, written from the spec (§1.4) rather than
//! from `auth.simf`, so the fuzz engine can judge every mutated transaction with it.

use simplex::either::Either;
use simplex::fuzz::{Expect, FuzzCase, FuzzProgram};

use contracts::artifacts::auth::AuthProgram;
use contracts::artifacts::auth::derived_auth::AuthWitness;
use contracts::auth::{Branch, WITNESS_DEPTH, WitnessStep};
use storm_tree::smt::{hash_leaf, hash_node};

use super::common::rescue_slot;

pub type Bytes32 = [u8; 32];

/// The two storage slots: the Storm Tree root and the rescue block number.
pub type Storage = (Bytes32, u32);

/// The witness arm of paths 1-5, as `AuthKind` in `auth.simf`.
pub type Kind = Either<u32, Either<Either<(Bytes32, u32), (u32, u32)>, Either<u8, u8>>>;

pub type Bloom = ([u8; 64], Branch, [WitnessStep; WITNESS_DEPTH]);

/// The name the covenant is added to every scenario with.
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

/// The spec of every scenario: the case is accepted iff each covenant input is.
pub fn expected(case: &FuzzCase<'_>) -> Expect {
    let auth = case.program::<AuthProgram>(AUTH);
    let model = Model {
        case,
        auth: &auth,
        current: auth.script_hash(),
    };

    if auth
        .inputs()
        .iter()
        .all(|&input| model.accepts(auth.witness(), input))
    {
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
    fn accepts(&self, witness: &AuthWitness, input: usize) -> bool {
        match witness.path {
            Either::Left((storage, bloom, kind)) => {
                let (merkle_root, rescue_block_number) = storage;

                self.script_for(storage) == self.current
                    && self.authorizes(merkle_root, &bloom)
                    && match kind {
                        // 1. inclusion
                        Either::Left(output_index) => {
                            self.moves_whole(input, output_index, self.current)
                        }
                        // 2. root update
                        Either::Right(Either::Left(Either::Left((new_root, output_index)))) => self
                            .moves_whole(
                                input,
                                output_index,
                                self.script_for((new_root, rescue_block_number)),
                            ),
                        // 3. rescue block update
                        Either::Right(Either::Left(Either::Right((new_height, output_index)))) => {
                            rescue_block_number.checked_add(RESCUE_EXTENSION) == Some(new_height)
                                && self.moves_whole(
                                    input,
                                    output_index,
                                    self.script_for((merkle_root, new_height)),
                                )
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
                    && self.moves_whole(
                        input,
                        output_index,
                        self.auth.arguments().rescue_output_script_hash,
                    )
            }
        }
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
