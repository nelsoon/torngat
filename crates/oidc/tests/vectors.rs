//! Whole tokens written out with what each must give, signed by python3-cryptography
//! (`make-vectors.py`). Files are only ever added.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use serde_json::Value;
use torngat_api::identity::Groups;

#[test]
fn the_written_out_tokens_give_what_they_must() {
    let file: Value = serde_json::from_str(include_str!("vectors-add-only/tokens-1.json")).unwrap();
    let keys = key_set(file["jwks"]["keys"].as_array().unwrap());
    // The key of exponent 1 is not one of them.
    assert_eq!(keys.len(), 2);
    assert_eq!(
        (&file["now"], &file["issuer"]),
        (&NOW.into(), &ISSUER.into())
    );
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 34);
    for vector in vectors {
        let token = vector[1].as_str().unwrap();
        let given = match judge(token, &provider(), &keys, at(NOW)) {
            Ok(user) => {
                assert_eq!(
                    (user.subject(), user.groups()),
                    ("alice-1", &Groups::Stated(vec!["dev".into(), "ops".into()]))
                );
                "ok".to_owned()
            }
            Err(refusal) => format!("{refusal:?}"),
        };
        assert_eq!(vector[2], given, "{}", vector[0]);
    }
}
