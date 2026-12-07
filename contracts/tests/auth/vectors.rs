use simplex::provider::SimplicityNetwork;
use simplex::simplicityhl::elements::taproot::TapNodeHash;

use contracts::artifacts::auth::AuthProgram;
use contracts::auth::{Auth, AuthParameters, AuthStorage};

/// Pins the Storm Eye leaf and script, so a compiler or dependency bump cannot
/// move the covenant of a deployed network unnoticed.
#[test]
fn matches_storm_eye_vectors() {
    let params =
        AuthParameters::new(4, 4, SimplicityNetwork::LiquidTestnet).with_rescue_output([7; 32]);

    assert_eq!(
        TapNodeHash::from_byte_array(AuthProgram::new(params.build_arguments()).get_tapleaf_hash())
            .to_string(),
        "148f8b7f1bb3b37d6b76fd7d32f2635124860b7372fdbe53283df30ee3a60589"
    );

    let storm_eye = Auth::new(
        params,
        AuthStorage {
            merkle_root: [3; 32],
            rescue_block_number: 1_000,
        },
    );
    assert_eq!(
        format!("{:x}", storm_eye.get_script_pubkey()),
        "51209c49afe787819599a388524c21d896332bb37177a3275aa547e77a6f28eb5fa7"
    );
}
