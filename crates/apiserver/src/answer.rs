//! What a route answers, read from its handler's type: a type a tenant may read, or a stored
//! object, which is the operator's.
//!
//! [`crate::routes`] takes a handler only if its answer says which ([`crate::shape::Typed`]), and keeps it in
//! the table ([`crate::routes::Route::answer`]). A tenant's route answers through [`Show`], which
//! holds nothing but a type `torngat_api` lets a tenant read ([`Shown`]).

use std::any::type_name;

use axum::Json;
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use torngat_api::Object;
use torngat_api::view::{List, Shown, View};

use crate::ApiError;
use crate::shape::{BYTES, Described, Form, Wire};

/// What a route's answer may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Only what a tenant may read ([`Show`]).
    Shown,
    /// What a guest wrote on its console ([`Stream`], [`Upgrade`]).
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
        Self(crate::pages::shown(page))
    }
}

/// An instance's console output: the guest's bytes, as they are.
#[derive(Debug)]
pub struct Stream(pub Response);

/// An instance's console as a session: `101`, then the guest's bytes and what is typed.
#[derive(Debug)]
pub struct Upgrade(pub Response);

/// The operators' answer that is not JSON (the backup): bytes, with the headers that describe them.
#[derive(Debug)]
pub struct Bytes(pub Response);

/// An answer that holds a secret shown this once (a token): never cached.
#[derive(Debug)]
pub struct Once<T>(pub T);

impl<T: Serialize> IntoResponse for Once<T> {
    fn into_response(self) -> Response {
        ([(CACHE_CONTROL, "no-store")], Json(self.0)).into_response()
    }
}

/// The answer of a tenant's route that holds a secret shown this once (a code): never cached.
#[derive(Debug)]
pub struct ShowOnce<T: Shown>(pub T);

impl<T: Shown> IntoResponse for ShowOnce<T> {
    fn into_response(self) -> Response {
        Once(self.0).into_response()
    }
}

impl<T: Shown + Described> Answered for ShowOnce<T> {
    const ANSWER: Answer = Show::<T>::ANSWER;
    const FORM: Form = Show::<T>::FORM;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Show::<T>::SCHEMA;

    fn holds() -> &'static str {
        Show::<T>::holds()
    }
}

/// A type that a handler answers, or the output of a handler. Not axum's `Response`, which says
/// nothing of what it holds.
pub trait Answered {
    const ANSWER: Answer;
    const FORM: Form;

    /// Writes the schema of the type that is sent as JSON.
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = None;

    /// The status of the answer.
    #[cfg(feature = "describe")]
    const STATUS: &'static str = "200";

    /// The type that is sent as JSON, by its full name; [`BYTES`] for another form.
    fn holds() -> &'static str;
}

impl<T: Shown + Described> Answered for Show<T> {
    const ANSWER: Answer = Answer::Shown;
    const FORM: Form = Form::Json;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Some(|g| g.subschema_for::<T>());

    fn holds() -> &'static str {
        type_name::<T>()
    }
}

impl<T: Wire> Answered for Json<T> {
    const ANSWER: Answer = Answer::Whole;
    const FORM: Form = Form::Json;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Some(|g| g.subschema_for::<T>());

    fn holds() -> &'static str {
        type_name::<T>()
    }
}

impl<T: Wire> Answered for Once<T> {
    const ANSWER: Answer = Answer::Whole;
    const FORM: Form = Form::Json;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = Some(|g| g.subschema_for::<T>());

    fn holds() -> &'static str {
        type_name::<T>()
    }
}

/// An answer that holds its response, made by its handler.
macro_rules! not_json {
    ($t:ident, $answer:ident, $form:ident) => {
        impl IntoResponse for $t {
            fn into_response(self) -> Response {
                self.0
            }
        }

        impl Answered for $t {
            const ANSWER: Answer = Answer::$answer;
            const FORM: Form = Form::$form;

            fn holds() -> &'static str {
                BYTES
            }
        }
    };
}

not_json!(Stream, Stream, Bytes);
not_json!(Upgrade, Stream, Upgrade);
not_json!(Bytes, Whole, Bytes);

impl<T: Answered> Answered for Result<T, ApiError> {
    const ANSWER: Answer = T::ANSWER;
    const FORM: Form = T::FORM;
    #[cfg(feature = "describe")]
    const SCHEMA: Option<crate::describe::Write> = T::SCHEMA;
    #[cfg(feature = "describe")]
    const STATUS: &'static str = T::STATUS;

    fn holds() -> &'static str {
        T::holds()
    }
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
