//! Driver-face helper pins: `with_prefix` idempotence (T9 D7), the §3.5
//! default-`by` level-2 JSON-order law (the T8 regression pin) and the
//! §1.A.5 selector-collision report shape.

use std::collections::HashMap;

use super::PreludeCtx;
use super::resolve::{selector_collisions, with_prefix};

/// §1.A.5: a shared selector inside the maincall set is reported (the
/// main slot's reverse lookup demands uniqueness). Fabricated signs —
/// real `calc_func_sign` collisions are not constructible on demand.
/// §3.5 level 2: the world layer's FIRST passphrase entry in JSON
/// order — never the HashMap's unspecified order (T8 regression pin:
/// the T6 rewrite iterated the HashMap, so with two world passphrase
/// entries either could win).
#[test]
fn default_by_level2_takes_the_first_world_pass_entry_in_json_order() {
    use crate::teststate::WorldAddrForm;
    let anchor = field::Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap();
    let world_forms: HashMap<String, WorldAddrForm> = [
        ("wacct", WorldAddrForm::Pass("p1".to_string())),
        ("vault", WorldAddrForm::Anchor(anchor)),
        ("wlate", WorldAddrForm::Pass("p2".to_string())),
    ]
    .into_iter()
    .map(|(n, f)| (n.to_string(), f))
    .collect();
    let world_order: Vec<String> = ["wacct", "vault", "wlate"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let dby = PreludeCtx::section_default_by(&[], &world_forms, &world_order);
    assert_eq!(dby, "wacct");
    // Reversing the recorded order flips the answer — the order (not
    // the map) decides.
    let mut reversed = world_order.clone();
    reversed.reverse();
    let dby = PreludeCtx::section_default_by(&[], &world_forms, &reversed);
    assert_eq!(dby, "wlate");
}

/// `with_prefix` idempotence pin (T9 D7: moved here from the retired
/// `dslhint` module together with the function itself).
#[test]
fn prefix_join_is_idempotent() {
    assert_eq!(
        with_prefix("a.fitsh", "line 3: bad"),
        "a.fitsh: line 3: bad"
    );
    assert_eq!(
        with_prefix("a.fitsh", "a.fitsh: line 3: bad"),
        "a.fitsh: line 3: bad"
    );
    assert_eq!(with_prefix("a.fitsh", "a.fitsh:3: bad"), "a.fitsh:3: bad");
    assert_eq!(with_prefix("a.fitsh", "a.fitsh"), "a.fitsh");
    assert_eq!(with_prefix("", "plain"), "plain");
    // A path that merely shares a textual prefix is NOT eaten.
    assert_eq!(
        with_prefix("a.fitsh", "a.fitsh.lock: nope"),
        "a.fitsh: a.fitsh.lock: nope"
    );
}

#[test]
fn selector_collisions_reports_the_first_shared_sign() {
    assert!(
        selector_collisions([("a".to_string(), [0u8; 4]), ("b".to_string(), [1u8; 4])].into_iter())
            .is_none()
    );
    let hit = selector_collisions(
        [
            ("a".to_string(), [0u8; 4]),
            ("b".to_string(), [1u8; 4]),
            ("c".to_string(), [0u8; 4]),
        ]
        .into_iter(),
    )
    .expect("collision found");
    assert_eq!(hit, ("a".to_string(), "c".to_string(), [0u8; 4]));
}
