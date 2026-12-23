//! What a request of the API was decided from, for an operation that writes only while it holds.

use torngat_store::Condition;

/// The conditions of a decision of the serving program (#556): the state keys it read and what the
/// caller's check rested on, each at the revision read or absent. The operation adds them to its
/// write; when one of them fails it wrote nothing and answers [`super::OpError::ProofMoved`], and the
/// request is decided again.
///
/// The controller program takes the serving program's word for them: it checks that they hold, not
/// that they are all that a decision needs, nor that there was one. So this stops a request that
/// lost its right meanwhile, not a serving program that is taken over.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proof(Vec<Condition>);

impl Proof {
    pub fn new(conditions: Vec<Condition>) -> Self {
        Self(conditions)
    }

    pub fn conditions(&self) -> &[Condition] {
        &self.0
    }
}
