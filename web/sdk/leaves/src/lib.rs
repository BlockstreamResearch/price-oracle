//! The Account and voucher leaf hashes the browser SDK pins, compiled from the
//! contract sources the nodes compile, by the compiler they compile them with.
//!
//! One request line in, one answer out, both through a shared buffer:
//!
//! ```text
//! account <storm eye asset id> <owner x-only key>
//! voucher <storm eye asset id> signature <x-only key>
//! voucher <storm eye asset id> script <SHA-256 of the script>
//! voucher <storm eye asset id> asset <asset id>
//! ```
//!
//! The answer is `ok <32-byte hex leaf>` or `error <reason>`. The buffer holds
//! `leaves_capacity()` bytes, which bounds both the request and the answer.

use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::str::FromStr;

use simplicityhl::ast::ElementsJetHinter;
use simplicityhl::elements::taproot::TapLeafHash;
use simplicityhl::elements::{AssetId, Script};
use simplicityhl::num::U256;
use simplicityhl::simplicity::leaf_version;
use simplicityhl::value::UIntValue;
use simplicityhl::{
    Arguments, CompiledProgram, TemplateProgramWitness, UnstableFeatures, Value,
    WitnessNameToValueMap,
};

/// What `simplex build` writes, and the contracts crate embeds.
pub const ACCOUNT_SOURCE: &str =
    include_str!("../../../../contracts/src/artifacts/simf/account.simf");
pub const VOUCHER_SOURCE: &str =
    include_str!("../../../../contracts/src/artifacts/simf/voucher.simf");

/// How a voucher's burn is authorized, as the contracts crate names it.
#[derive(Clone, Copy, Debug)]
pub enum AuthMethod {
    Asset(AssetId),
    ScriptHash([u8; 32]),
    Signature([u8; 32]),
}

const CAPACITY: usize = 512;

struct Buffer(UnsafeCell<[u8; CAPACITY]>);

// The module is single-threaded: one caller writes, calls and reads in turn.
unsafe impl Sync for Buffer {}

static BUFFER: Buffer = Buffer(UnsafeCell::new([0; CAPACITY]));

/// How many bytes the buffer holds.
#[unsafe(no_mangle)]
pub extern "C" fn leaves_capacity() -> usize {
    CAPACITY
}

/// Where the caller writes a request and reads its answer.
#[unsafe(no_mangle)]
pub extern "C" fn leaves_buffer() -> *mut u8 {
    BUFFER.0.get().cast()
}

/// Answers the `length`-byte request in the buffer; returns the answer's length.
#[unsafe(no_mangle)]
pub extern "C" fn leaves_derive(length: usize) -> usize {
    // SAFETY: the buffer is only touched between calls, by the one caller.
    let buffer = unsafe { &mut *BUFFER.0.get() };
    let answer = match buffer
        .get(..length)
        .ok_or_else(|| "request is longer than the buffer".to_string())
        .and_then(|request| std::str::from_utf8(request).map_err(|error| error.to_string()))
        .and_then(derive)
    {
        Ok(leaf) => format!("ok {}", hex::encode(leaf)),
        Err(reason) => format!("error {reason}"),
    };
    let answer = &answer.as_bytes()[..answer.len().min(CAPACITY)];
    buffer[..answer.len()].copy_from_slice(answer);
    answer.len()
}

/// The leaf a request names.
pub fn derive(request: &str) -> Result<[u8; 32], String> {
    let fields: Vec<&str> = request.split(' ').collect();
    match fields.as_slice() {
        ["account", storm_eye, owner] => account_leaf(asset(storm_eye)?, bytes(owner)?),
        ["voucher", storm_eye, method, data] => {
            let auth_method = match *method {
                "signature" => AuthMethod::Signature(bytes(data)?),
                "script" => AuthMethod::ScriptHash(bytes(data)?),
                "asset" => AuthMethod::Asset(asset(data)?),
                _ => return Err(format!("unknown authentication method '{method}'")),
            };
            voucher_leaf(asset(storm_eye)?, auth_method)
        }
        _ => Err("unknown request".to_string()),
    }
}

/// The Account of `owner`, as `AccountProgram::new` compiles it.
pub fn account_leaf(storm_eye_asset_id: AssetId, owner: [u8; 32]) -> Result<[u8; 32], String> {
    leaf(
        ACCOUNT_SOURCE,
        [
            (
                "STORM_EYE_ASSET_ID",
                u256(storm_eye_asset_id.to_byte_array()),
            ),
            ("ACCOUNT_OWNER_PUBKEY", u256(owner)),
        ],
    )
}

/// A Tick or Verifier, as `Voucher::new` compiles it: the method's own
/// argument is set and the other two are zero.
pub fn voucher_leaf(
    storm_eye_asset_id: AssetId,
    auth_method: AuthMethod,
) -> Result<[u8; 32], String> {
    let (method, asset_id, script_hash, pubkey) = match auth_method {
        AuthMethod::Asset(asset_id) => (0, asset_id.to_byte_array(), [0; 32], [0; 32]),
        AuthMethod::ScriptHash(script_hash) => (1, [0; 32], script_hash, [0; 32]),
        AuthMethod::Signature(pubkey) => (2, [0; 32], [0; 32], pubkey),
    };
    leaf(
        VOUCHER_SOURCE,
        [
            (
                "STORM_EYE_ASSET_ID",
                u256(storm_eye_asset_id.to_byte_array()),
            ),
            ("AUTH_METHOD", Value::from(UIntValue::U32(method))),
            ("AUTH_ASSET_ID", u256(asset_id)),
            ("AUTH_SCRIPT_HASH", u256(script_hash)),
            ("AUTH_PUBKEY", u256(pubkey)),
        ],
    )
}

/// Compiled as the Simplex `Program` compiles: every unstable feature on,
/// no debug symbols, and the leaf is the program's commitment root.
fn leaf<const N: usize>(
    source: &'static str,
    arguments: [(&'static str, Value); N],
) -> Result<[u8; 32], String> {
    let arguments =
        Arguments::from_map(HashMap::from(arguments.map(|(name, value)| {
            (TemplateProgramWitness::parameter_from_str(name), value)
        })));
    let compiled = CompiledProgram::new_with_unstable(
        source,
        &UnstableFeatures::all(),
        arguments,
        false,
        Box::new(ElementsJetHinter),
    )?;
    let script = Script::from(compiled.commit().cmr().as_ref().to_vec());

    Ok(TapLeafHash::from_script(&script, leaf_version()).to_byte_array())
}

fn u256(bytes: [u8; 32]) -> Value {
    Value::from(UIntValue::U256(U256::from_byte_array(bytes)))
}

fn asset(encoded: &str) -> Result<AssetId, String> {
    AssetId::from_str(encoded).map_err(|error| format!("invalid asset id: {error}"))
}

fn bytes(encoded: &str) -> Result<[u8; 32], String> {
    hex::decode(encoded)
        .ok()
        .and_then(|decoded| decoded.try_into().ok())
        .ok_or_else(|| "expected 32-byte hex".to_string())
}

#[cfg(test)]
mod tests {
    use contracts::artifacts::account::{AccountProgram, derived_account::AccountArguments};
    use contracts::artifacts::voucher::{VoucherProgram, derived_voucher::VoucherArguments};
    use contracts::voucher::{Voucher, VoucherAuthMethod, VoucherParameters};
    use simplex::provider::SimplicityNetwork;

    use super::*;

    const STORM_EYE: &str = "25b251070e29ca19043cf33ccd7324e2ddab03ecc4ae0b5e77c4fc0e5cf6c95a";
    const OWNER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// Distinct, unstructured 32-byte values.
    fn sample(seed: u8) -> [u8; 32] {
        std::array::from_fn(|index| seed.wrapping_mul(31).wrapping_add(index as u8 * 7))
    }

    fn contract_voucher(storm_eye: AssetId, auth_method: VoucherAuthMethod) -> [u8; 32] {
        Voucher::new(VoucherParameters {
            storm_eye_asset_id: storm_eye,
            auth_method,
            network: SimplicityNetwork::default_regtest(),
        })
        .get_tapleaf_hash()
    }

    #[test]
    fn compiles_the_sources_the_contracts_crate_embeds() {
        assert_eq!(ACCOUNT_SOURCE, AccountProgram::SOURCE);
        assert_eq!(VOUCHER_SOURCE, VoucherProgram::SOURCE);
    }

    #[test]
    fn compiles_every_leaf_the_contracts_crate_compiles() {
        for seed in 1..=4 {
            let storm_eye = AssetId::from_byte_array(sample(seed));
            let data = sample(seed + 100);

            assert_eq!(
                account_leaf(storm_eye, data).unwrap(),
                AccountProgram::new(&AccountArguments {
                    storm_eye_asset_id: storm_eye.to_byte_array(),
                    account_owner_pubkey: data,
                })
                .get_tapleaf_hash(),
            );
            assert_eq!(
                voucher_leaf(storm_eye, AuthMethod::Signature(data)).unwrap(),
                contract_voucher(
                    storm_eye,
                    VoucherAuthMethod::Signature { auth_pubkey: data }
                ),
            );
            assert_eq!(
                voucher_leaf(storm_eye, AuthMethod::ScriptHash(data)).unwrap(),
                contract_voucher(
                    storm_eye,
                    VoucherAuthMethod::Script {
                        auth_script_hash: data
                    }
                ),
            );
            let auth_asset = AssetId::from_byte_array(data);
            assert_eq!(
                voucher_leaf(storm_eye, AuthMethod::Asset(auth_asset)).unwrap(),
                contract_voucher(
                    storm_eye,
                    VoucherAuthMethod::Asset {
                        auth_asset_id: auth_asset
                    }
                ),
            );
        }
    }

    #[test]
    fn reads_an_asset_id_as_the_node_prints_it() {
        let storm_eye = AssetId::from_str(STORM_EYE).unwrap();
        let owner = bytes(OWNER).unwrap();

        assert_eq!(
            derive(&format!("account {STORM_EYE} {OWNER}")).unwrap(),
            account_leaf(storm_eye, owner).unwrap(),
        );
        assert_eq!(
            derive(&format!("voucher {STORM_EYE} signature {OWNER}")).unwrap(),
            voucher_leaf(storm_eye, AuthMethod::Signature(owner)).unwrap(),
        );
        assert_eq!(
            derive(&format!("voucher {STORM_EYE} script {OWNER}")).unwrap(),
            voucher_leaf(storm_eye, AuthMethod::ScriptHash(owner)).unwrap(),
        );
        assert_eq!(
            derive(&format!("voucher {STORM_EYE} asset {STORM_EYE}")).unwrap(),
            voucher_leaf(storm_eye, AuthMethod::Asset(storm_eye)).unwrap(),
        );
    }

    #[test]
    fn refuses_a_malformed_request() {
        assert!(derive("account").is_err());
        assert!(derive(&format!("account {STORM_EYE} 00")).is_err());
        assert!(derive(&format!("account not-an-asset {OWNER}")).is_err());
        assert!(derive(&format!("voucher {STORM_EYE} password {OWNER}")).is_err());
    }

    /// Writes `request` and reads the answer the way the JavaScript host does,
    /// through the raw buffer, holding no reference across the call.
    fn ask(request: &[u8], length: usize) -> String {
        // SAFETY: this is the only test touching the buffer, and no reference
        // into it outlives this function.
        unsafe {
            std::ptr::copy_nonoverlapping(request.as_ptr(), leaves_buffer(), request.len());
            let answer = leaves_derive(length);
            let answer = std::slice::from_raw_parts(leaves_buffer(), answer);
            String::from_utf8(answer.to_vec()).unwrap()
        }
    }

    #[test]
    fn answers_through_the_buffer() {
        assert_eq!(leaves_capacity(), CAPACITY);
        let request = format!("account {STORM_EYE} {OWNER}");
        let expected = format!("ok {}", hex::encode(derive(&request).unwrap()));
        assert_eq!(ask(request.as_bytes(), request.len()), expected);

        assert_eq!(ask(b"nothing", 7), "error unknown request");
        assert_eq!(
            ask(b"", CAPACITY + 1),
            "error request is longer than the buffer"
        );
        assert!(ask(&[0xff], 1).starts_with("error "));
        // The module still answers after refusing.
        assert_eq!(ask(request.as_bytes(), request.len()), expected);
    }

    #[test]
    fn pins_the_leaves_the_sdk_tests_expect() {
        // The values `web/sdk/test/leaves.test.ts` pins for the built module.
        let storm_eye = "01".repeat(32);
        let owner = "505f234a81fe3af88625ebda259dbaec44c72b181e2f64735f8b8ec8d7cf7377";
        // SHA-256 of the script 0014 5555…55.
        let script_hash = "d737b8b837fbe9ea82598a36460a6c2820587fe94c1f2dfbd6a5252557faa163";
        for (request, leaf) in [
            (
                format!("account {storm_eye} {owner}"),
                "d1754012c445c3df09b0d1bec1d6fb3addd9678ccc11e3a2833b5bb6b73a7119",
            ),
            (
                format!("voucher {storm_eye} signature {owner}"),
                "c94377a3c786b6aefba98ca7e7c2e6ca6a9a4d6ddbdbf20a17fbc32f846be9a4",
            ),
            (
                format!("voucher {storm_eye} script {script_hash}"),
                "88367e67f5f27e1aa2e906627cc1b57777489d93c7f48554065602d275c1391a",
            ),
        ] {
            assert_eq!(hex::encode(derive(&request).unwrap()), leaf, "{request}");
        }
    }

    #[test]
    fn compiles_the_voucher_leaves_the_node_issues_under() {
        // As the node's `voucher_arguments` builds them: the Storm Eye asset
        // ID and `auth_data` go into the covenant as raw bytes.
        let storm_eye: [u8; 32] = std::array::from_fn(|index| 0x10 + index as u8);
        let data: [u8; 32] = std::array::from_fn(|index| 0x01 + index as u8);
        let node_leaf = |auth_method: u32| {
            let mut arguments = VoucherArguments {
                storm_eye_asset_id: storm_eye,
                auth_method,
                auth_asset_id: [0; 32],
                auth_script_hash: [0; 32],
                auth_pubkey: [0; 32],
            };
            match auth_method {
                0 => arguments.auth_asset_id = data,
                _ => arguments.auth_pubkey = data,
            }
            hex::encode(VoucherProgram::new(&arguments).get_tapleaf_hash())
        };
        // The leaves `web/sdk/test/leaves.test.ts` pins for these bytes.
        let signature = "ec92a4386a1d5fd7c1e41d5ecd7de82bc3742e531342330a3fe6914a677fc90a";
        let asset = "6125864e162e258d7785f830aca4b130e144210193823cc2365e0c203ad49850";
        assert_eq!(node_leaf(2), signature);
        assert_eq!(node_leaf(0), asset);

        // A request names asset IDs as they are printed: byte-reversed.
        let printed = |bytes: [u8; 32]| {
            let mut reversed = bytes;
            reversed.reverse();
            hex::encode(reversed)
        };
        let storm_eye = printed(storm_eye);
        assert_eq!(
            hex::encode(
                derive(&format!(
                    "voucher {storm_eye} signature {}",
                    hex::encode(data)
                ))
                .unwrap()
            ),
            signature
        );
        assert_eq!(
            hex::encode(derive(&format!("voucher {storm_eye} asset {}", printed(data))).unwrap()),
            asset
        );
    }
}
