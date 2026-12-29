//! The pages of the API's lists, of both sides: the one place where a [`List`] is made, so that each
//! is bounded in its items and in its bytes, whatever it lists
//! (`tests::a_list_is_made_here_only`).
//!
//! Two bounds of [`PAGE_BYTES`] each, as what is stored and what is answered of it are not of one
//! size: a page's read ends at the first ([`rows`]), and the page itself at the second ([`Page`]).
//! At either, its token names the last item given: what was read and not given is on the next page.

use serde::Serialize;
use torngat_api::view::List;
use torngat_store::{Key, Listed, Prefix, Versioned};

use crate::handlers::last_segment;
use crate::{ApiError, AppState};

/// The items of a page, if its request does not say, and the most there are.
pub(crate) const DEFAULT_PAGE: usize = 100;
pub(crate) const MAX_PAGE: usize = 1000;

/// Most bytes of a page's items as JSON, and of the keys and values one read of it takes, unless its
/// first item alone is larger.
///
/// The largest items a customer makes are instances, with their keys and user data: a request is at
/// most [`crate::MAX_BODY`], so that a page has about 15 of the largest. 1,000 items of 4 KiB fit, and
/// most are smaller: who does not store large user data gets as many items as they ask for.
pub(crate) const PAGE_BYTES: usize = 4 << 20;

/// The items that a page asked for with `page_size` has at most.
pub(crate) fn size(page_size: Option<usize>) -> usize {
    page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE)
}

/// Up to `most` of the rows under `prefix` after `after`, within [`PAGE_BYTES`], and whether more
/// follow: a page reads nothing in any other way.
pub(crate) async fn rows(
    st: &AppState,
    prefix: &Prefix,
    after: Option<&Key>,
    most: usize,
) -> Result<Listed, ApiError> {
    // Boxed: the futures of the lists are too deep for the compiler otherwise.
    let mut read = Box::pin(st.seam.list_within(prefix, after, most, PAGE_BYTES)).await?;
    // A page with all it asked for always had a token, one that leads to an empty page too.
    read.more |= read.rows.len() == most;
    Ok(read)
}

/// Those of the rows under `prefix` after `after` that `take` makes something of, by the last segment of
/// their keys, for [`of`] with the same page size; and where the list goes on after them.
///
/// `all`: `take` leaves out none. Else the list reads on until the page is full or there are no more, so
/// that its token names an item that the caller sees, and never one left out: only for a list that is
/// bounded as a whole. Few are looked for among many then, so as many as can be are read at once.
pub(crate) async fn picked<T>(
    st: &AppState,
    prefix: &Prefix,
    mut after: Option<Key>,
    (page_size, all): (Option<usize>, bool),
    mut take: impl FnMut(&str, &Versioned) -> Option<T>,
) -> Result<(Vec<(String, T)>, Option<String>), ApiError> {
    let size = size(page_size);
    let at_once = if all { size } else { MAX_PAGE };
    let mut found = Vec::new();
    let next = loop {
        let read = rows(st, prefix, after.as_ref(), at_once).await?;
        for (key, v) in &read.rows {
            let id = last_segment(key);
            found.extend(take(id, v).map(|item| (id.to_owned(), item)));
        }
        let last = read.rows.into_iter().next_back().filter(|_| read.more);
        match last {
            Some((key, _)) if all => break Some(last_segment(&key).to_owned()),
            // One more than fits says that there is a next page.
            Some((key, _)) if found.len() <= size => after = Some(key),
            _ => break None,
        }
    };
    found.truncate(size + 1);
    Ok((found, next))
}

/// What two lists have together, each read with [`picked`] after one token and for one page: in the order
/// of their ids, and no more than both were read for.
pub(crate) fn merged<T>(
    (mut items, one): (Vec<(String, T)>, Option<String>),
    (more, other): (Vec<(String, T)>, Option<String>),
) -> (Vec<(String, T)>, Option<String>) {
    items.extend(more);
    items.sort_by(|(a, _), (b, _)| a.cmp(b));
    // The list that was read less far may have others after that.
    let next = [one, other].into_iter().flatten().min();
    if let Some(next) = &next {
        items.retain(|(id, _)| id <= next);
    }
    (items, next)
}

/// A page as it is filled.
pub(crate) struct Page<T> {
    size: usize,
    items: Vec<T>,
    bytes: usize,
    /// The token of the last item.
    last: Option<String>,
    /// An item was refused.
    cut: bool,
}

impl<T: Serialize> Page<T> {
    pub(crate) fn new(page_size: Option<usize>) -> Self {
        Self {
            size: size(page_size),
            items: Vec::new(),
            bytes: 0,
            last: None,
            cut: false,
        }
    }

    pub(crate) fn has_all_it_asked(&self) -> bool {
        self.items.len() == self.size
    }

    /// Adds `item`, which a list goes on after with `token`. `false`: it does not fit, and the page
    /// ends before it. The first always fits, so that a list goes on.
    pub(crate) fn push(&mut self, token: impl Into<String>, item: T) -> bool {
        let mut counted = Counted(0);
        // What cannot be written is no answer either, and fails there.
        let _ = serde_json::to_writer(&mut counted, &item);
        // With the comma.
        self.bytes += counted.0 + 1;
        if self.has_all_it_asked() || (self.bytes > PAGE_BYTES && !self.items.is_empty()) {
            self.cut = true;
            return false;
        }
        self.items.push(item);
        self.last = Some(token.into());
        true
    }

    /// The page. `next`: where the list goes on after all that was looked at for it, if it does.
    pub(crate) fn end(self, next: Option<String>) -> List<T> {
        List {
            next_page_token: if self.cut { self.last } else { next },
            items: self.items,
        }
    }
}

/// The page of `items`, each with its token, that a request for `page_size` gets. `next`: where the
/// list goes on after all of them, if it does.
pub(crate) fn of<T: Serialize>(
    page_size: Option<usize>,
    items: impl IntoIterator<Item = (String, T)>,
    next: Option<String>,
) -> List<T> {
    let mut page = Page::new(page_size);
    // Ends at the first that does not fit.
    let _ = items
        .into_iter()
        .all(|(token, item)| page.push(token, item));
    page.end(next)
}

/// What was read for a page, no more than it was asked for, before what it says is complete.
pub(crate) struct Found<T> {
    /// The token of each of `items`.
    tokens: Vec<String>,
    items: Vec<T>,
    next: Option<String>,
}

impl Found<(Key, Versioned)> {
    /// The rows under `prefix` after `after` for a page asked for with `page_size`, each with the token
    /// that `token` makes of its key.
    pub(crate) async fn read(
        st: &AppState,
        prefix: &Prefix,
        after: Option<&Key>,
        page_size: Option<usize>,
        token: impl Fn(&Key) -> String,
    ) -> Result<Self, ApiError> {
        let read = rows(st, prefix, after, size(page_size)).await?;
        let tokens: Vec<_> = read.rows.iter().map(|(key, _)| token(key)).collect();
        Ok(Self {
            next: tokens.last().filter(|_| read.more).cloned(),
            tokens,
            items: read.rows,
        })
    }
}

impl<T> Found<T> {
    pub(crate) fn items(&self) -> &[T] {
        &self.items
    }

    pub(crate) fn items_mut(&mut self) -> &mut [T] {
        &mut self.items
    }

    /// The items, each with its token, and where the list goes on after them.
    pub(crate) fn parts(self) -> (impl Iterator<Item = (String, T)>, Option<String>) {
        (self.tokens.into_iter().zip(self.items), self.next)
    }

    /// Each item as `f` makes it; without those that it makes nothing of, which the list goes on
    /// after as after any other.
    ///
    /// The token is then of the last item read, also when that one is left out, so that the list always
    /// moves on: a page can give nothing. The token shows that item's key. A list that leaves out what
    /// its caller may not see may use it only if the key tells nothing of worth, which
    /// docs/SECURITY-NOTES.md then states; else it needs a token that nobody can read.
    pub(crate) fn filter_map<U>(
        self,
        mut f: impl FnMut(T) -> Result<Option<U>, ApiError>,
    ) -> Result<Found<U>, ApiError> {
        let (read, next) = self.parts();
        let (mut tokens, mut items) = (Vec::new(), Vec::new());
        for (token, item) in read {
            if let Some(item) = f(item)? {
                tokens.push(token);
                items.push(item);
            }
        }
        Ok(Found {
            tokens,
            items,
            next,
        })
    }

    pub(crate) fn map<U>(
        self,
        mut f: impl FnMut(T) -> Result<U, ApiError>,
    ) -> Result<Found<U>, ApiError> {
        self.filter_map(|item| f(item).map(Some))
    }

    /// The page of them.
    pub(crate) fn page(self) -> List<T>
    where
        T: Serialize,
    {
        let (items, next) = self.parts();
        of(Some(MAX_PAGE), items, next)
    }
}

/// `page` with each item as a type that shows less of it.
pub(crate) fn shown<T: Into<V>, V>(page: List<T>) -> List<V> {
    List {
        items: page.items.into_iter().map(Into::into).collect(),
        next_page_token: page.next_page_token,
    }
}

/// How many bytes were written.
struct Counted(usize);

impl std::io::Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
