//! What the customers' API ([`Caller::Tenant`], #571) reads of the platform's images, for its catalog
//! (`/v1/orgs/{org}/catalog/images`, owner's decision Q571 a).
//!
//! They are not on its list of reads: only a get and a list answer them, each record cut to what the
//! catalog shows, so the record gives that program neither the image's source URL (its query can be a
//! signature) nor the node that imported it. A boot disk made from the image can still tell that node:
//! it is filled where the image is, and the record of its instance, which that program reads, names
//! its node. Nothing else reads them for that caller: not a read of prefixes or of a set, a watch, or
//! a condition of a transaction.

use torngat_api::ObjectMeta;
use torngat_api::image::{Image, ImageSource, ImageSpec, ImageStatus};
use torngat_store::{Key, Rows, Versioned};

use crate::record::Record;
use crate::{Caller, List};

/// The platform's images.
const IMAGES: List = List {
    allowed: &["images/images"],
    but: &[],
};

/// Whether `caller` reads the key or the prefix `path` cut only ([`shown`]).
pub(crate) fn cut(caller: Caller, path: &str) -> bool {
    caller == Caller::Tenant && IMAGES.holds_prefix(path)
}

/// Each row as [`shown`].
pub(crate) fn all_shown(rows: Rows) -> Rows {
    let shown = rows.into_iter().map(|(k, v)| {
        let v = shown(&k, v);
        (k, v)
    });
    shown.collect()
}

/// `v`, stored at `key`, with what the catalog shows of it, and the checksum and the volume type,
/// without which it is no image; every other field is as if it were not set. A record that does not
/// decode is empty, which does not decode either.
pub(crate) fn shown(key: &Key, v: Versioned) -> Versioned {
    let cut = |i: Image| Image {
        // Each field by name: one added later does not cross by itself.
        metadata: ObjectMeta {
            name: i.metadata.name,
            scope: i.metadata.scope,
            uid: i.metadata.uid,
            cell: None,
            labels: Default::default(),
            generation: 0,
            etag: None,
            create_time: i.metadata.create_time,
            update_time: None,
            delete_time: i.metadata.delete_time,
        },
        spec: ImageSpec {
            source: ImageSource {
                url: None,
                checksum: i.spec.source.checksum,
            },
            volume_type: i.spec.volume_type,
            description: i.spec.description,
        },
        status: ImageStatus {
            phase: i.status.phase,
            size_bytes: i.status.size_bytes,
            ..Default::default()
        },
    };
    let image = Image::decode(key, &v.value).map(cut);
    let value = image.and_then(|i| serde_json::to_vec(&i));
    Versioned {
        value: value.unwrap_or_default(),
        ..v
    }
}
