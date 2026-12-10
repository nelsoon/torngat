//! The rule for a TPM test without a software TPM, in one place for every TPM test (agent, controller, torngatd).
//! Included with `#[path]` by each test program that needs a TPM.

#![allow(dead_code)] // each includer uses part of it

/// What a TPM test does: skip on a developer machine, fail where a TPM is required.
/// `required` is `TORNGAT_REQUIRE_TPM=1` or `CI` set (see `required_from_env`).
pub fn decide(tcti: Option<String>, required: bool) -> Result<Option<String>, String> {
    match (tcti, required) {
        (Some(t), _) => Ok(Some(t)),
        (None, false) => Ok(None),
        (None, true) => Err("TORNGAT_TEST_TCTI is not set, but a TPM is required here \
             (TORNGAT_REQUIRE_TPM=1 or CI is set): start one with \
             `out=$(scripts/swtpm.sh start) && eval \"$out\"`"
            .to_string()),
    }
}

fn required_from_env() -> bool {
    std::env::var("TORNGAT_REQUIRE_TPM").is_ok_and(|v| v == "1")
        || std::env::var("CI").is_ok_and(|v| !v.is_empty())
}

/// The TCTI of the software TPM, `None` (skip) on a developer machine without one; fails the
/// test where a TPM is required.
#[allow(clippy::panic)]
pub fn tcti_or_skip() -> Option<String> {
    match decide(std::env::var("TORNGAT_TEST_TCTI").ok(), required_from_env()) {
        Ok(None) => {
            eprintln!("TORNGAT_TEST_TCTI not set: skipping TPM test");
            None
        }
        Ok(t) => t,
        Err(m) => panic!("{m}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::decide;

    #[test]
    fn unset_and_required_fails() {
        assert!(
            decide(None, true)
                .unwrap_err()
                .contains("TORNGAT_TEST_TCTI")
        );
    }

    #[test]
    fn unset_and_not_required_skips() {
        assert_eq!(decide(None, false), Ok(None));
    }

    #[test]
    fn set_runs_whether_required_or_not() {
        for required in [false, true] {
            assert_eq!(decide(Some("t".into()), required), Ok(Some("t".into())));
        }
    }
}
