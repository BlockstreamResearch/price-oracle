use std::fmt::Debug;

use simplex::fuzz::proptest::prelude::any;
use simplex::fuzz::proptest::prop_oneof;
use simplex::fuzz::proptest::sample::select;
use simplex::fuzz::proptest::strategy::Strategy;
use simplex::fuzz::proptest::test_runner::{TestCaseError, TestRunner};
use simplex::fuzz::{Expect, FuzzProgramValues, Scenario};
use simplex::simplicityhl::{Arguments, WitnessValues};
use simplex::transaction::{FinalTransaction, PartialInput, ProgramInput, ProgramSignature};
use simplex::{FuzzMode, TestContext};

use super::case::DispatchCase;
use super::unit::{self, Signatures};

pub fn arb_u32() -> impl Strategy<Value = u32> {
    prop_oneof![select(vec![0, 1, u32::MAX - 1, u32::MAX]), any::<u32>()]
}

pub fn arb_bytes32() -> impl Strategy<Value = [u8; 32]> {
    let mut one = [0; 32];
    one[31] = 1;

    prop_oneof![select(vec![[0; 32], one, [u8::MAX; 32]]), any::<[u8; 32]>()]
}

/// The engine signs for the default signer, so that is the Storm Tree branch that signs.
pub fn signer_branch(context: &TestContext<FuzzMode>) -> [u8; 32] {
    context
        .get_default_signer()
        .get_schnorr_public_key()
        .serialize()
}

pub fn accepts<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T> + 'static,
    build: impl Fn(T) -> C + 'static,
) where
    C: DispatchCase,
    T: Debug + 'static,
{
    check(context, inputs, build, None, Expect::Accept);
}

pub fn rejects<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T> + 'static,
    build: impl Fn(T) -> C + 'static,
) where
    C: DispatchCase,
    T: Debug + 'static,
{
    check(context, inputs, build, None, Expect::Reject);
}

/// As [`accepts`], with the engine signing at `signature` for the default signer. The
/// engine then also checks that an attacker's key or a replayed signature is refused.
pub fn accepts_signed<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T> + 'static,
    build: impl Fn(T) -> C + 'static,
    signature: ProgramSignature,
) where
    C: DispatchCase,
    T: Debug + 'static,
{
    check(context, inputs, build, Some(signature), Expect::Accept);
}

/// As [`rejects`], with a valid signature at `signature`, so the rejection comes from
/// something other than the signature.
pub fn rejects_signed<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T> + 'static,
    build: impl Fn(T) -> C + 'static,
    signature: ProgramSignature,
) where
    C: DispatchCase,
    T: Debug + 'static,
{
    check(context, inputs, build, Some(signature), Expect::Reject);
}

/// Runs the cases on one input, the program spending it.
fn check<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T> + 'static,
    build: impl Fn(T) -> C + 'static,
    signature: Option<ProgramSignature>,
    expect: Expect,
) where
    C: DispatchCase,
    T: Debug + 'static,
{
    let arguments: Arguments = C::arguments().into();
    let values = inputs.prop_map(move |input| {
        FuzzProgramValues::from((arguments.clone(), build(input).into_witness().into()))
    });

    let mut scenario = Scenario::new(spending_transaction::<C>(signature));
    scenario
        .add::<C::Program>(C::PROGRAM_NAME)
        .spends(0)
        .custom_strategy(values);

    let engine = context.engine(scenario).spec(move |_| expect);

    // Negative scenarios deliberately generate no accepting witness.
    if expect == Expect::Reject {
        engine.allow_unspendable().run();
    } else {
        engine.run();
    }
}

/// Runs unit cases under the fuzz config, for what the engine cannot vary: each input
/// builds a case and the outcome it must have in its own unit transaction.
pub fn check_units<C, T>(
    context: &TestContext<FuzzMode>,
    inputs: impl Strategy<Value = T>,
    build: impl Fn(T) -> (C, unit::Expect),
) where
    C: DispatchCase,
    T: Debug,
{
    let mut runner = TestRunner::new(context.get_fuzz_config().clone());
    let program = C::program();

    runner
        .run(&inputs, |input| {
            let (case, expect) = build(input);
            let tx = case.unit_tx();
            let result = unit::run_in(&program, case.into_witness(), Signatures::Checked, tx);

            match unit::outcome(result) {
                Ok(actual) if actual == expect => Ok(()),
                Ok(actual) => Err(TestCaseError::fail(format!(
                    "expected {expect:?}, the program ended with {actual:?}"
                ))),
                Err(error) => Err(TestCaseError::fail(format!(
                    "the case failed before the program ran: {error}"
                ))),
            }
        })
        .unwrap_or_else(|error| panic!("{error}"));
}

/// `Scenario::default()`'s one input, carrying `signature` when the case verifies one.
fn spending_transaction<C: DispatchCase>(signature: Option<ProgramSignature>) -> FinalTransaction {
    let mut transaction = FinalTransaction::new();

    match signature {
        // The engine replaces the program and the witness with the case's.
        Some(signature) => {
            transaction.add_program_input(
                PartialInput::default(),
                ProgramInput::new(Box::new(C::program()), WitnessValues::default()),
                Some(signature),
            );
        }
        None => {
            transaction.add_input(PartialInput::default(), None);
        }
    }

    transaction
}
