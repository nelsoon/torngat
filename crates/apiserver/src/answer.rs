//! What a route answers, read from its handler's type: a type a tenant may read, or a stored
//! object, which is the operator's.
//!
//! [`crate::routes`] takes a handler only if its answer says which ([`Answers`]), and keeps it in
//! the table ([`crate::routes::Route::answer`]). A tenant's route answers through [`Show`], which
//! holds nothing but a type `torngat_api` lets a tenant read ([`Shown`]).

use std::future::Future;

use axum::Json;
use axum::response::{IntoResponse, Response};
use torngat_api::Object;
use torngat_api::view::{List, Shown, View};

use crate::ApiError;
use crate::query::Takes;

/// What a route's answer may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Only what a tenant may read ([`Show`]).
    Shown,
    /// What a guest wrote on its console ([`Stream`]).
    Stream,
    /// Anything, a stored object too.
    Whole,
}

/// The answer of a tenant's route.
#[derive(Debug)]
pub struct Show<T: Shown>(pub T);

impl<T: Shown> IntoResponse for Show<T> {
    fn into_response(self) -> Response {
        Json(self.0).into_response()
    }
}

/// The view of a stored object.
impl<S, St, V> From<Json<Object<S, St>>> for Show<View<S, V>>
where
    V: From<St>,
    View<S, V>: Shown,
{
    fn from(Json(object): Json<Object<S, St>>) -> Self {
        Self(object.into())
    }
}

/// A page of the views of stored objects.
impl<S, St, V> From<Json<List<Object<S, St>>>> for Show<List<View<S, V>>>
where
    V: From<St>,
    View<S, V>: Shown,
{
    fn from(Json(page): Json<List<Object<S, St>>>) -> Self {
        Self(List {
            items: page.items.into_iter().map(Into::into).collect(),
            next_page_token: page.next_page_token,
        })
    }
}

/// An instance's console, or its output: the guest's bytes, as they are.
#[derive(Debug)]
pub struct Stream(pub Response);

impl IntoResponse for Stream {
    fn into_response(self) -> Response {
        self.0
    }
}

/// A type that a handler answers, or the output of a handler.
pub trait Answered {
    const ANSWER: Answer;
}

impl<T: Shown> Answered for Show<T> {
    const ANSWER: Answer = Answer::Shown;
}

impl Answered for Stream {
    const ANSWER: Answer = Answer::Stream;
}

impl<T> Answered for Json<T> {
    const ANSWER: Answer = Answer::Whole;
}

/// It may hold anything.
impl Answered for Response {
    const ANSWER: Answer = Answer::Whole;
}

impl<T: Answered> Answered for Result<T, ApiError> {
    const ANSWER: Answer = T::ANSWER;
}

/// A handler whose answer is known. `T` is what axum's `Handler` takes for the same function: what
/// it extracts.
pub trait Answers<T> {
    const ANSWER: Answer;
    /// The parameters of the query that it reads: of the first of its parts that reads one.
    fn query() -> &'static [&'static str];
    /// Whether the type that it reads its query as refuses every other parameter itself.
    fn refuses_others() -> bool;
    /// The type of what it answers, by its full path.
    fn output() -> &'static str;
}

/// Without an extractor.
impl<F, Fut> Answers<((),)> for F
where
    F: FnOnce() -> Fut,
    Fut: Future<Output: Answered>,
{
    const ANSWER: Answer = Fut::Output::ANSWER;
    fn query() -> &'static [&'static str] {
        &[]
    }
    fn refuses_others() -> bool {
        false
    }
    fn output() -> &'static str {
        std::any::type_name::<Fut::Output>()
    }
}

macro_rules! answers {
    ($($t:ident)+) => {
        impl<F, Fut, M, $($t),+> Answers<(M, $($t,)+)> for F
        where
            F: FnOnce($($t),+) -> Fut,
            Fut: Future<Output: Answered>,
            $($t: Takes),+
        {
            const ANSWER: Answer = Fut::Output::ANSWER;
            fn query() -> &'static [&'static str] {
                let each = [$($t::parameters()),+];
                each.into_iter().find(|names| !names.is_empty()).unwrap_or_default()
            }
            fn refuses_others() -> bool {
                [$($t::refuses_others()),+].contains(&true)
            }
            fn output() -> &'static str {
                std::any::type_name::<Fut::Output>()
            }
        }
    };
}

answers!(A);
answers!(A B);
answers!(A B C);
answers!(A B C D);
answers!(A B C D E);
answers!(A B C D E G);

#[cfg(all(test, feature = "test-util"))]
mod tests;
