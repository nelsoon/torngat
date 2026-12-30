//! The proof of a request's first write (#556): what decided the request still holds when it is
//! committed.
//!
//! [`Authorized`] is what a handler writes with. Its [`Authorized::transact`] adds to the handler's
//! own conditions those of the decision: each state key that was read for it is at the revision it
//! was read at (or still absent), and so is what the check of the caller rested on (for an
//! administrator's key the list of the keys). Whoever changes a role binding, a provider, a
//! project's record or its place rewrites the state key in the same transaction, so nothing that a
//! decision reads changes without failing the writes it let in.
//!
//! When such a condition fails, nothing is written and the request is decided again from the start:
//! its caller is checked again by the same credential, then the permission on what is read then.
//! So a role or a key that is gone refuses it, and so does a key that is somebody else's by then: a
//! request is of one caller from its first check to its last write ([`Caller::same`]). A project of
//! that name that is another one now is `ABORTED`; and what goes on is written on the new proof. A request is decided [`CAS_RETRIES`]
//! times at most in all, and then told to come again.
//!
//! A person's session and a service account's key can end by their own time while the request's body
//! arrives, which changes nothing in the store: once that time is over, the caller is checked again
//! before the write is sent. So can what a formula says of the time (#559): a decision that rests on one is
//! made again before the write when it is older than [`ANSWERS_HOLD`].
//!
//! Only the first commit of a request is proved. A later write that ends what that commit began is
//! made with [`Authorized::finishing`], or on the store itself: a role taken away in between must
//! not leave half a change. Each such place is named in this module's test, with the one that goes on
//! from another request's first commit: the delete of a project or an organization sent again.

use std::sync::{MutexGuard, PoisonError};

use torngat_seam::OpError;
use torngat_store::{
    Condition, FailedCondition, Key, Kv, Leadership, NodeId, Operation, Precondition, Prefix, Rows,
    StoreError, Transaction, Versioned,
};

use super::*;
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::tenancy::{Resolved, changed, resolved};

/// How long what a formula said lets a write be made (owner's decision Q807). Of what it reads only the
/// time can change without failing the proof: every write of a tag puts a state key that is in it. A body
/// takes longer to arrive only when it is large or slow, so nearly no request is decided twice for it.
const ANSWERS_HOLD: Duration = Duration::from_secs(5);

type Checking = Pin<Box<dyn Future<Output = Result<Caller, ApiError>> + Send>>;

/// Checks the caller of a request again, by the credential it came with.
#[derive(Clone)]
pub(super) struct Again(Arc<dyn Fn() -> Checking + Send + Sync>);

impl Again {
    /// What the request came with (`presented`), a key checked as `check` says. No refusal is counted:
    /// it was let in once.
    pub(super) fn by(state: AppState, presented: impl Into<Credential>, check: KeyCheck) -> Self {
        let presented = match presented.into() {
            Credential::Session(sent) => Credential::Session(sent.let_in()),
            presented => presented,
        };
        Self(Arc::new(move || {
            let (state, presented) = (state.clone(), presented.clone());
            Box::pin(async move {
                // Without its type: with those of a request around it, it is deeper than the
                // compiler follows.
                let looking: Pin<Box<dyn Future<Output = _> + Send + '_>> = match &presented {
                    Credential::Key(key) => Box::pin(authenticate(&state, *key, check, None)),
                    Credential::KeyThere(sent) => Box::pin(key_there(&state, sent, check)),
                    Credential::Token(token) => Box::pin(signed_in(&state, token, true)),
                    Credential::Session(sent) => {
                        type Found<'a> =
                            Pin<Box<dyn Future<Output = Result<Caller, NotIn>> + Send + 'a>>;
                        let looking: Found<'_> = Box::pin(session_there(&state, sent, check));
                        return Ok(looking.await?);
                    }
                    Credential::NotHere => return Err(ApiError::SignInUnchecked),
                    Credential::OtherOrigin => return Err(ApiError::OtherOrigin),
                    Credential::Nothing => return Err(ApiError::Unauthenticated),
                };
                looking.await
            })
        }))
    }

    /// A check that answers at once, with nothing read.
    #[cfg(test)]
    pub(super) fn answering(
        answer: impl Fn() -> Result<Caller, ApiError> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(move || Box::pin(std::future::ready(answer()))))
    }

    pub(super) fn check(&self) -> Checking {
        (self.0)()
    }
}

impl std::fmt::Debug for Again {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Again")
    }
}

/// What a write needs of the organization or project it is made in, beyond its being the one that
/// was asked about.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Needs {
    /// Nothing, nor any proof: a write that follows the request's first commit.
    NoProof,
    /// Nothing: a delete, which works also in what is being deleted, or gone.
    Nothing,
    /// That it is not being deleted: a change. What a project that is gone left behind can still be
    /// changed: a protected volume could not be deleted otherwise.
    NotDeleting,
    /// That it is there and is not being deleted: whatever is made in it.
    Active,
}

/// The decision that a request's writes rest on, shared by the clones of its [`Authorized`].
#[derive(Debug, Clone)]
pub(super) struct Proof {
    again: Again,
    asked: (Option<Permission>, On),
    needs: Needs,
    now: Arc<Mutex<Now>>,
}

#[derive(Debug)]
struct Now {
    decided: Decided,
    /// What [`Authorized::also`] was asked, and the decision on it once there is one.
    also: Vec<Also>,
    /// What the request gives ([`Authorized::giving`]).
    gives: Option<Gives>,
    /// How often the request was decided.
    times: usize,
    /// The last of them refused it.
    refused: bool,
    /// A write was made for the request, or may have been.
    wrote: bool,
}

/// One more question of a request, in one view with the decision on it.
#[derive(Debug, Clone)]
struct Also {
    permission: Permission,
    on: On,
    /// What the request gives there ([`Authorized::giving_in`]).
    gives: Option<Gives>,
    /// [`When::ToNarrow`].
    narrows: bool,
    decided: Option<Decided>,
}

impl Also {
    fn new(permission: Permission, on: On) -> Self {
        Self {
            permission,
            on,
            gives: None,
            narrows: false,
            decided: None,
        }
    }

    /// Whether it asks the same as `other`; what is given is never taken for the permission alone.
    fn is(&self, other: &Self) -> bool {
        self.gives.is_none() && self.permission == other.permission && self.on == other.on
    }
}

impl Now {
    /// Adds `asked`, in the place of the same question asked before.
    fn ask(&mut self, asked: Also) {
        self.also.retain(|a| !a.is(&asked));
        self.also.push(asked);
    }

    /// The decision on the request, and those on what else it was asked.
    fn decisions(&self) -> impl Iterator<Item = &Decided> {
        let also = self.also.iter().filter_map(|a| a.decided.as_ref());
        std::iter::once(&self.decided).chain(also)
    }

    /// Whether one of them rests on what a formula said longer ago than that is good for.
    fn is_stale(&self) -> bool {
        let mut asked = self.decisions().filter_map(|d| d.asked_at);
        asked.any(|at| at.elapsed() >= ANSWERS_HOLD)
    }
}

impl Proof {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Each state key once, and what the caller's check rested on; of a guest also what that rests on in
    /// their own organization.
    fn conditions(&self) -> Vec<Condition> {
        if self.needs == Needs::NoProof {
            return Vec::new();
        }
        let now = self.now();
        let nodes = now.decisions().flat_map(|d| &d.nodes).map(|n| &n.stamp);
        let mut stamps: Vec<&Stamp> = Vec::new();
        let home = &now.decided.at_home;
        for stamp in nodes.chain(&now.decided.caller.checked).chain(home) {
            if !stamps.contains(&stamp) {
                stamps.push(stamp);
            }
        }
        let conditions = stamps.into_iter().map(|Stamp { key, revision }| {
            let key = key.clone();
            match *revision {
                Some(revision) => Condition::Revision { key, revision },
                None => Condition::Absent { key },
            }
        });
        conditions.collect()
    }
}

impl Authorized {
    pub(super) fn new(
        gate: Gate,
        again: Again,
        asked: (Option<Permission>, On),
        decided: Decided,
    ) -> Self {
        let Decided { caller, nodes, .. } = decided.clone();
        let now = Now {
            decided,
            also: Vec::new(),
            gives: None,
            times: 1,
            refused: false,
            wrote: false,
        };
        Self {
            caller,
            nodes,
            gate,
            proof: Proof {
                again,
                asked,
                needs: Needs::Nothing,
                now: Arc::new(Mutex::new(now)),
            },
        }
    }

    /// Whether what the request is about is the platform's own.
    pub(crate) fn on_platform(&self) -> bool {
        matches!(self.proof.asked.1, On::Node(Node::Platform {}))
    }

    fn needing(&self, needs: Needs) -> Self {
        let mut same = self.clone();
        same.proof.needs = needs;
        same
    }

    /// For what the request writes once its first commit is made, to end what that began: without
    /// the proof.
    pub(crate) fn finishing(&self) -> Self {
        self.needing(Needs::NoProof)
    }

    /// For a change of what is in the organization or project of the request's path: refused while
    /// that is being deleted.
    pub(crate) fn changing(&self) -> Result<Self, ApiError> {
        let changing = self.needing(Needs::NotDeleting);
        changing.meets(&self.nodes)?;
        Ok(changing)
    }

    /// The organization or project in the request's path, to write in it or on it: refused when
    /// there is none and while it is being deleted.
    pub(crate) fn within(&self) -> Result<Resolved, ApiError> {
        let node = self.node()?;
        let uid = resolved(&node.of, node.state)?;
        let by = self.needing(Needs::Active);
        Ok(Resolved::new(node.of.clone(), uid, by))
    }

    /// Whether `nodes`, read for a new decision, are those that the request asked about, in a state
    /// that takes the write.
    fn meets(&self, nodes: &[NodeRead]) -> Result<(), ApiError> {
        let there = |n: &NodeRead| {
            let state = n.state.filter(|s| !matches!(s.state, Life::Gone(_)));
            state.map(|s| s.uid)
        };
        // By the node, not by its place: the folders above can be others by now.
        for now in nodes {
            let was = self.nodes.iter().find(|was| was.of == now.of);
            if was.is_some_and(|was| there(now).is_some() && there(now) != there(was)) {
                return Err(changed(&now.of));
            }
        }
        let Some(node) = nodes.last().filter(|n| n.of != Node::Platform {}) else {
            return Ok(());
        };
        match (self.proof.needs, resolved(&node.of, node.state)) {
            (Needs::NoProof | Needs::Nothing, _) => Ok(()),
            (Needs::NotDeleting, Err(ApiError::NotFound(_))) => Ok(()),
            (_, state) => state.map(drop),
        }
    }

    /// Asks one more permission of the same caller, where only the body, or a record, says that the
    /// request needs it. Decided from the store as it is now, and only together with the decision
    /// that the request rests on: when a node both read, or what the caller was checked against, has
    /// changed in between, `503` to try again. It is then part of the proof.
    pub(crate) async fn also(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<(), ApiError> {
        let asked = Also::new(permission, On::Node(on.into()));
        let asked = self.also_as_decided(asked).await;
        asked.map_err(|e| self.as_answer(e))
    }

    /// [`Authorized::also`], a refusal as it was decided.
    async fn also_as_decided(&self, mut asked: Also) -> Result<(), ApiError> {
        let decided = self.proof.now().decided.clone();
        asked.decided = Some(self.second(&decided, &asked).await?);
        self.proof.now().ask(asked);
        Ok(())
    }

    /// For a write that needs one more permission of the same caller: the request is decided again,
    /// `permission` with it, and the write rests on that decision, also when this handle goes on
    /// without the proof.
    pub(crate) async fn asking(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<Self, ApiError> {
        let by = match self.proof.needs {
            Needs::NoProof => self.needing(Needs::Nothing),
            _ => self.clone(),
        };
        let asked = Also::new(permission, On::Node(on.into()));
        by.proof.now().ask(asked);
        by.decide_again().await?;
        Ok(by)
    }

    /// Whether the caller may also read what the request changes: its own permission with the verb
    /// `get`. If so, it is part of the proof ([`Authorized::also`]). Without a permission of that
    /// name, everybody who belongs there reads it, and so whoever may change it
    /// (`each_changed_object_has_a_permission_to_read_it`).
    pub(crate) async fn may_read(&self) -> Result<bool, ApiError> {
        let (Some(asked), On::Node(on) | On::PastASuspension(on) | On::Stop(on)) =
            &self.proof.asked
        else {
            return Ok(false);
        };
        let Some((kind, _)) = asked.name().rsplit_once('.') else {
            return Ok(false);
        };
        let Some(get) = Permission::from_name(&format!("{kind}.get")) else {
            return Ok(true);
        };
        match self.also_now(get, on).await {
            Ok(()) => Ok(true),
            Err(e) if is_denial(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// On a route that a suspension lets through ([`On::PastASuspension`]), for a body that asks for another
    /// change than the one it does so for: refused under a suspension, as on any other route. It is part of
    /// the proof ([`Authorized::also`]): a suspension that comes before the write refuses it too.
    pub(crate) async fn unless_suspended(&self) -> Result<(), ApiError> {
        match &self.proof.asked {
            (Some(asked), On::PastASuspension(on) | On::Stop(on)) => {
                self.also_now(*asked, on).await
            }
            _ => Ok(()),
        }
    }

    /// [`Authorized::also`] once the request is under way: when what was read for it is not in one
    /// view with the decision, both are made again.
    pub(crate) async fn also_now(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<(), ApiError> {
        let asked = Also::new(permission, On::Node(on.into()));
        self.asked_now(asked).await
    }

    /// [`Authorized::also_now`] of a move, which can give its caller a role for good on what they move: what
    /// they have only by an approval, or under another condition, does not count.
    pub(crate) async fn moving(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<(), ApiError> {
        let mut asked = Also::new(permission, On::Node(on.into()));
        asked.gives = Some(Gives::Place);
        self.asked_now(asked).await
    }

    async fn asked_now(&self, asked: Also) -> Result<(), ApiError> {
        let done = match self.also_as_decided(asked.clone()).await {
            Err(ApiError::PermissionUnchecked | ApiError::PermissionUnread) => {
                self.decide_again().await?;
                self.also_as_decided(asked).await
            }
            done => done,
        };
        done.map_err(|e| self.as_answer(e))
    }

    /// [`Authorized::also_now`] for a request that says less to who lacks `permission`: the refusal, if
    /// they do. It is no refused request, and is counted only once it is the answer
    /// ([`Authorized::denied`]).
    pub(crate) async fn lacks(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<Option<ApiError>, ApiError> {
        self.lacks_as(permission, On::Node(on.into())).await
    }

    /// [`Authorized::lacks`] of what a suspension does not refuse: it only takes away.
    pub(crate) async fn lacks_past_a_suspension(
        &self,
        permission: Permission,
        on: impl Into<Node>,
    ) -> Result<Option<ApiError>, ApiError> {
        let on = On::PastASuspension(on.into());
        self.lacks_as(permission, on).await
    }

    async fn lacks_as(&self, permission: Permission, on: On) -> Result<Option<ApiError>, ApiError> {
        let mut asked = Also::new(permission, on);
        asked.narrows = true;
        match self.asked_now(asked).await {
            Ok(()) => Ok(None),
            Err(e) if is_denial(&e) => Ok(Some(e)),
            Err(e) => Err(e),
        }
    }

    /// `refusal`, of [`Authorized::lacks`], as the request's answer.
    pub(crate) fn denied(&self, refusal: ApiError) -> ApiError {
        self.gate.state.places.denied(&self.caller.principal);
        refusal
    }

    /// Whether the caller is of another organization, a person or a service.
    pub(crate) fn is_a_guest_s(&self) -> bool {
        self.caller.guest().is_some()
    }

    /// Asks whether the caller holds all of what the request gives, on what it is about, as nobody
    /// gives more than they hold. The request is decided again for it, as only its body says what
    /// that is, and from then on every decision of the request asks it, in the place of what this
    /// was asked before.
    pub(crate) async fn giving(&self, gives: Gives) -> Result<(), ApiError> {
        self.proof.now().gives = Some(gives);
        self.decide_again().await
    }

    /// [`Authorized::giving`], of a request that gives something on `on`, which is in what it is about:
    /// the caller must have `permission` there too, and hold all of what is given there.
    pub(crate) async fn giving_in(
        &self,
        permission: Permission,
        on: impl Into<Node>,
        gives: Gives,
    ) -> Result<(), ApiError> {
        let mut asked = Also::new(permission, On::Node(on.into()));
        asked.gives = Some(gives);
        self.proof.now().ask(asked);
        self.decide_again().await
    }

    /// The decision that allows what is `asked` too, in one view with `first`.
    async fn second(&self, first: &Decided, asked: &Also) -> Result<Decided, ApiError> {
        let (permission, on, gives) = (asked.permission, &asked.on, asked.gives.as_ref());
        let (state, evaluator) = (&self.gate.state, &self.gate.evaluator);
        let when = if asked.narrows {
            When::ToNarrow
        } else {
            When::Later
        };
        let decided = decide(state, evaluator, &first.caller, permission, on, gives, when).await?;
        let moved = |was: &NodeRead, now: &NodeRead| {
            was.stamp.key == now.stamp.key && was.stamp != now.stamp
        };
        let mut were = first.nodes.iter();
        match decided {
            Some(too)
                if too.at_home == first.at_home
                    && !were.any(|was| too.nodes.iter().any(|now| moved(was, now))) =>
            {
                Ok(too)
            }
            _ => Err(ApiError::PermissionUnchecked),
        }
    }

    /// Whether the decision made again for a write refused the request: its answer is then final,
    /// also an `ABORTED` that a handler takes for "changed: read again" from the store.
    pub(crate) fn refused(&self) -> bool {
        self.proof.now().refused
    }

    /// Decides the request again, from the check of its caller on, at most [`CAS_RETRIES`] times in
    /// all. Any answer but "it may" is the request's, and leaves the proof as it was: it fails again.
    pub(crate) async fn decide_again(&self) -> Result<(), ApiError> {
        {
            let mut now = self.proof.now();
            if now.times >= CAS_RETRIES {
                return Err(ApiError::Aborted(
                    "what decides whether this may be written kept changing: send it again".into(),
                ));
            }
            now.times += 1;
        }
        self.decide_now().await.map_err(|e| self.as_answer(e))
    }

    /// Refuses a write by somebody who may not make it any more by the time alone, which no condition of
    /// the write sees: their session or key has ended since it was checked, or a formula that let them in
    /// says something else now. A decision that rests on one is made again when it is older than
    /// [`ANSWERS_HOLD`]. That is none of the request's tries ([`Authorized::decide_again`]): what it was
    /// decided on need not have changed.
    async fn not_over(&self) -> Result<(), ApiError> {
        if self.proof.needs == Needs::NoProof {
            return Ok(());
        }
        let (over, stale) = {
            let now = self.proof.now();
            (now.decided.caller.is_over(), now.is_stale())
        };
        let still = match (over, stale) {
            (_, true) => self.decide_now().await,
            (true, false) => self.caller_again().await.map(drop),
            (false, false) => Ok(()),
        };
        still.map_err(|e| {
            self.proof.now().refused = true;
            self.as_answer(e)
        })
    }

    /// `e`, which refuses a write, as the request is answered: one that says that nothing was done
    /// (a `401`, after which a client signs in again and repeats the request, or a `503` to repeat)
    /// only when that is so.
    fn as_answer(&self, e: ApiError) -> ApiError {
        if e.says_nothing_was_done() && self.proof.now().wrote {
            return ApiError::Unavailable;
        }
        e
    }

    /// Whether the caller still may do what they were let in for, asked from the check of their
    /// credential on: for what goes on after the request's answer. No refusal is counted.
    pub(crate) async fn still(&self) -> Result<(), ApiError> {
        self.decide_now().await
    }

    /// Ends when what the caller came with does by itself: never, for an administrator's key.
    pub(crate) async fn signed_in_until(&self) {
        let Some(end) = self.caller.ends() else {
            return std::future::pending().await;
        };
        // Looked at again after each wait, as a clock can be set.
        while let Ok(left) = Duration::try_from(end - crate::handlers::now()) {
            tokio::time::sleep(left).await;
        }
    }

    /// The caller, checked again. `401`: what they came with is somebody else's now.
    async fn caller_again(&self) -> Result<Caller, ApiError> {
        self.caller.same(self.proof.again.check().await?)
    }

    async fn decide_now(&self) -> Result<(), ApiError> {
        let Proof { again, asked, .. } = &self.proof;
        let (asked_too, gives) = {
            let now = self.proof.now();
            (now.also.clone(), now.gives.clone())
        };
        let caller = self.caller_again().await?;
        let check = || again.check();
        let decided =
            authorize(&self.gate, caller, check, asked.0, &asked.1, gives.as_ref()).await?;
        self.meets(&decided.nodes)?;
        let mut also = Vec::new();
        for mut asked in asked_too {
            asked.decided = Some(self.second(&decided, &asked).await?);
            also.push(asked);
        }
        let mut now = self.proof.now();
        (now.decided, now.also) = (decided, also);
        Ok(())
    }

    /// [`torngat_seam::Seam::transact`] on the proof as well (see the module). A failed condition
    /// of `txn` is answered with its position there, once the proof holds. A refusal by a new
    /// decision is an error that `ApiError::from` gives back as it was ([`refusal`]).
    pub(crate) async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        let own = &txn.conditions;
        let mut failures = 0;
        loop {
            self.not_over().await.map_err(refusal)?;
            let mut proof = self.proof.conditions();
            // A transaction has a key once among its conditions, and a delete of a project has its
            // state key among its own. Where the two differ, one is out of date: the decision's,
            // unless it was made after `txn` was.
            let proved = |own: &Condition| proof.iter().find(|p| p.key() == own.key());
            let differs = |own: &Condition| proved(own).is_some_and(|p| p != own);
            if let Some(position) = own.iter().position(differs) {
                if failures > 0 {
                    let current = match proved(&own[position]) {
                        Some(Condition::Revision { revision, .. }) => Some(*revision),
                        _ => None,
                    };
                    let failed = vec![FailedCondition { position, current }];
                    return Err(StoreError::ConditionFailed { failed });
                }
            } else {
                let shared: Vec<bool> = own.iter().map(|o| proved(o).is_some()).collect();
                proof.retain(|p| own.iter().all(|o| o.key() != p.key()));
                let mut with = txn.clone();
                with.conditions.extend(proof);
                let (rests_on, writes) = (with.conditions.len(), with.operations.len());
                tracing::trace!(rests_on, writes, "a write on its decision");
                match self.gate.state.seam.transact(with).await {
                    Err(StoreError::ConditionFailed { failed })
                        if (failed.iter()).any(|f| *shared.get(f.position).unwrap_or(&true)) => {}
                    not_made @ Err(
                        StoreError::ConditionFailed { .. }
                        | StoreError::TransactionTooLarge
                        | StoreError::UidNotIssued
                        | StoreError::QuotaExceeded(_)
                        | StoreError::QuotaUnreadable { .. }
                        | StoreError::QuotaBusy,
                    ) => return not_made,
                    done => {
                        self.proof.now().wrote = true;
                        return done;
                    }
                }
            }
            failures += 1;
            self.decide_after(failures).await.map_err(refusal)?;
        }
    }

    /// Decides the request again once its write failed for the proof, for the `failures`th time.
    async fn decide_after(&self, failures: usize) -> Result<(), ApiError> {
        retry_wait(failures).await;
        let decided = self.decide_again().await;
        self.proof.now().refused = decided.is_err();
        decided
    }

    /// Asks the controller program an operation that writes only while the proof it is given holds.
    /// As a write, it is not asked for somebody whose token has ended. When the proof does not hold,
    /// nothing was written, but for a report time that `Members.EndWait` may have cleared before: the
    /// request is decided again, and `ask` called with the new proof. Any other answer, a lost one
    /// too, is given as it is; the outer error is the new decision's refusal. A decision that gives
    /// no condition is a fault of this program: without one the operation would write whatever
    /// changed.
    pub(crate) async fn operate<T, F>(
        &self,
        ask: impl Fn(torngat_seam::Proof) -> F,
    ) -> Result<Result<T, OpError>, ApiError>
    where
        F: Future<Output = Result<T, OpError>>,
    {
        let mut failures = 0;
        loop {
            // Before the proof is taken: another decision makes another one.
            self.not_over().await?;
            let conditions = self.proof.conditions();
            if conditions.is_empty() {
                return Err(ApiError::Internal(
                    "an operation asked without a proof".into(),
                ));
            }
            match ask(torngat_seam::Proof::new(conditions)).await {
                Err(OpError::ProofMoved) => {}
                // An error is taken for one that may have written.
                done => {
                    self.proof.now().wrote = true;
                    return Ok(done);
                }
            }
            failures += 1;
            self.decide_after(failures).await?;
        }
    }

    /// [`Authorized::operate`] for a request that may write more than once: once an operation is done,
    /// this handle goes on without the proof ([`Authorized::finishing`]), and an operation asked with
    /// such a one is given none.
    pub(crate) async fn operate_in_turn<T, F>(
        &mut self,
        ask: impl Fn(torngat_seam::Proof) -> F,
    ) -> Result<Result<T, OpError>, ApiError>
    where
        F: Future<Output = Result<T, OpError>>,
    {
        if matches!(self.proof.needs, Needs::NoProof) {
            return Ok(ask(torngat_seam::Proof::default()).await);
        }
        let done = self.operate(ask).await?;
        if done.is_ok() {
            *self = self.finishing();
        }
        Ok(done)
    }

    /// [`Authorized::transact`] of the one write that [`torngat_seam::Seam::put`] makes.
    pub(crate) async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        let write = Operation::Put {
            key: key.clone(),
            value,
        };
        self.write_one(key, precondition, write).await
    }

    /// The same for [`torngat_seam::Seam::delete`].
    pub(crate) async fn delete(
        &self,
        key: Key,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        let write = Operation::Delete { key: key.clone() };
        self.write_one(key, precondition, write).await
    }

    async fn write_one(
        &self,
        key: Key,
        precondition: Precondition,
        write: Operation,
    ) -> Result<u64, StoreError> {
        let condition = match precondition {
            Precondition::None => None,
            Precondition::Absent => Some(Condition::Absent { key }),
            Precondition::Revision(revision) => Some(Condition::Revision { key, revision }),
        };
        let txn = Transaction::new(condition.into_iter().collect(), vec![write]);
        self.transact(txn).await.map_err(one_failed)
    }
}

/// A failure of a transaction with one condition of its own, as a plain compare-and-swap gives it.
pub(crate) fn one_failed(e: StoreError) -> StoreError {
    match e {
        StoreError::ConditionFailed { failed } => StoreError::PreconditionFailed {
            current: failed.first().and_then(|f| f.current),
        },
        e => e,
    }
}

/// Why a write was refused by the decision made again for it. It travels as a [`StoreError`], so
/// that what writes with an [`Authorized`] is written as with the store's own handle, also in the
/// crates that know no API ([`Kv`]).
#[derive(Debug, thiserror::Error)]
#[error("refused: decided again")]
struct Refusal(ApiError);

fn refusal(e: ApiError) -> StoreError {
    StoreError::Io(std::io::Error::other(Refusal(e)))
}

/// The refusal that `e` carries, or the failure of the store that it is.
pub(crate) fn refused(e: std::io::Error) -> Result<ApiError, std::io::Error> {
    e.downcast::<Refusal>().map(|Refusal(e)| e)
}

/// `done`, with a refusal by a new decision told apart from what the store answered.
pub(crate) fn answered(done: Result<u64, StoreError>) -> Result<Result<u64, StoreError>, ApiError> {
    match done {
        Err(StoreError::Io(e)) => match refused(e) {
            Ok(refused) => Err(refused),
            Err(e) => Ok(Err(StoreError::Io(e))),
        },
        done => Ok(done),
    }
}

/// So that what other crates write for a request is proved too.
impl Kv for Authorized {
    async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        self.gate.state.seam.get(key).await
    }
    async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        self.gate.state.seam.list(prefix, start_after, limit).await
    }
    async fn read_prefixes(&self, prefixes: &[Prefix]) -> Result<(Rows, Option<u64>), StoreError> {
        self.gate.state.seam.read_prefixes(prefixes).await
    }
    async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        Authorized::put(self, key, value, precondition).await
    }
    async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        Authorized::delete(self, key, precondition).await
    }
    async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        Authorized::transact(self, txn).await
    }
    async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.gate.state.seam.confirm_leader().await
    }
}

impl Leadership for Authorized {
    fn id(&self) -> NodeId {
        Leadership::id(&self.gate.state.seam)
    }
    fn known_leader(&self) -> Option<NodeId> {
        Leadership::known_leader(&self.gate.state.seam)
    }
}

#[cfg(feature = "test-util")]
pub(super) fn test_gate(st: &AppState) -> Gate {
    Gate {
        state: st.clone(),
        table: Arc::default(),
        evaluator: Arc::new(torngat_iam::Roles::default()),
        tokens: None,
        only: None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
impl Authorized {
    /// What the handler of a request of `principal` on the platform gets, as if decided in a store
    /// where nobody was given a role on the platform yet: for one whom the gate lets through nowhere
    /// yet.
    pub(crate) fn of(st: &AppState, principal: Principal) -> Self {
        let caller = Caller {
            principal,
            checked: None,
            vouched: None,
            session: None,
            key_ends: None,
        };
        let same = caller.clone();
        let again = Again::answering(move || Ok(same.clone()));
        let asked = (
            Some(Permission::TenancyOrganizationsGet),
            On::Node(Node::Platform {}),
        );
        let nothing = Stamp {
            key: torngat_seam::tenancy_state_key(&Scope::Platform).unwrap(),
            revision: None,
        };
        let decided = Decided {
            caller,
            nodes: vec![NodeRead {
                of: Node::Platform {},
                stamp: nothing,
                state: None,
            }],
            at_home: Vec::new(),
            asked_at: None,
        };
        Self::new(test_gate(st), again, asked, decided)
    }
}

/// Whether `e` says that the caller has not a permission: to the platform's support it names none.
fn is_denial(e: &ApiError) -> bool {
    matches!(
        e,
        ApiError::PermissionDenied { .. } | ApiError::AdminKeyRefused
    )
}

/// A request of the test's administrator key on `on`, let in now: for tests that call what is
/// behind the gate.
#[cfg(feature = "test-util")]
pub(crate) async fn let_in(st: &AppState, on: impl Into<Node>) -> Result<Authorized, ApiError> {
    let gate = test_gate(st);
    let_in_by(gate, Permission::TenancyOrganizationsGet, on.into()).await
}

/// The same for `permission`, decided by `evaluator`, which may take the key for a user.
#[cfg(test)]
pub(crate) async fn let_in_as(
    st: &AppState,
    evaluator: impl torngat_iam::Evaluator + 'static,
    permission: Permission,
    on: impl Into<Node>,
) -> Result<Authorized, ApiError> {
    let mut gate = test_gate(st);
    gate.evaluator = Arc::new(evaluator);
    let_in_by(gate, permission, on.into()).await
}

#[cfg(feature = "test-util")]
async fn let_in_by(gate: Gate, permission: Permission, on: Node) -> Result<Authorized, ApiError> {
    let st = &gate.state;
    let key = Some(crate::testing::admin_key().1);
    let again = Again::by(st.clone(), key, KeyCheck::Current);
    let asked = (Some(permission), On::Node(on));
    // The stores of some tests of other crates hold no administrator key.
    let keys = crate::admin_keys::admin_keys_key();
    let keys = keys.map_err(|e| ApiError::Internal(e.to_string()))?;
    let caller = match st.seam.get(&keys).await? {
        Some(_) => again.check().await?,
        None => Caller {
            principal: crate::testing::principal(),
            checked: None,
            vouched: None,
            session: None,
            key_ends: None,
        },
    };
    let decided = authorize(&gate, caller, || again.check(), asked.0, &asked.1, None).await?;
    Ok(Authorized::new(gate, again, asked, decided))
}

#[cfg(test)]
impl Authorized {
    /// The same request, during which `change` happens when it is decided again for the first time:
    /// after its handler read what its write is conditioned on, and before the write.
    pub(crate) fn meanwhile(mut self, change: impl Future<Output = ()> + Send + 'static) -> Self {
        let again = self.proof.again.clone();
        let change = Arc::new(tokio::sync::Mutex::new(Some(Box::pin(change))));
        self.proof.again = Again(Arc::new(move || {
            let (again, change) = (again.clone(), change.clone());
            Box::pin(async move {
                if let Some(change) = change.lock().await.take() {
                    change.await;
                }
                again.check().await
            })
        }));
        self
    }
}

#[cfg(test)]
pub(crate) mod tests;
