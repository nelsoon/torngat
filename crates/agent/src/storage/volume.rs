//! The step of one volume: its deletion, or its device's creation, growth, format and opening,
//! with its key.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use tonic::transport::Channel;
use torngat_api::storage::{
    Grant, LUKS_HEADER_BYTES, StorageDriver, Volume, VolumeMode, VolumePhase,
};
use torngat_proto::storage::v1 as drv;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{VolumeKeyRequest, VolumeReport};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::assigned::org_project;
use super::crypt::{self, Crypt, mapping};
use super::driver::{Attachment, Driver, Drivers, attach_mode};
use super::formats::{self, Formats};
use super::luks2;
use super::pass::{Tools, VolumeState};
use crate::sanitize;

/// Wait after a refused key, doubled up to [`MAX_KEY_WAIT`].
const KEY_WAIT: Duration = Duration::from_secs(5);
const MAX_KEY_WAIT: Duration = Duration::from_secs(300);

impl<D: Drivers, C: Crypt> Tools<D, C> {
    /// Closes the mapping `name`; whether it closed (one that does not is busy).
    pub(super) async fn close(&self, name: &str) -> bool {
        match self.crypt.close(name).await {
            Ok(()) => {
                tracing::info!(mapping = %name, "volume closed");
                true
            }
            Err(e) => {
                tracing::warn!(mapping = %name, error = %e, "cannot close a volume");
                false
            }
        }
    }

    /// What to report on `v`, or `None` if there is nothing to do yet. `use_` is set while it may be
    /// open here: the grant, with the size of the mapping opened for it if there is one.
    pub(super) async fn volume_step(
        &self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
        on: &(drv::Pool, StorageDriver),
        use_: Option<(&Grant, Option<u64>)>,
        state: &mut VolumeState,
    ) -> Option<VolumeReport> {
        let (org, project) = org_project(&v.metadata.scope)?;
        let mut report = VolumeReport {
            org,
            project,
            name: v.metadata.name.to_string(),
            uid: v.metadata.uid.to_string(),
            ..Default::default()
        };
        let r = match v.status.phase {
            VolumePhase::Deleting => self.delete(v, &on.0, on.1, &mut report).await,
            VolumePhase::Placed | VolumePhase::Ready if v.status.granted_bytes > 0 => {
                self.make(client, v, on, use_, state, &mut report).await
            }
            _ => return None,
        };
        if let Err(e) = r {
            tracing::warn!(volume = %v.metadata.uid, error = %e, "volume step failed");
            report.message = sanitize(&e);
        }
        Some(report)
    }

    /// Its mapping was closed before.
    async fn detach(&self, pool: &drv::Pool, kind: StorageDriver, uid: Uuid) -> Result<(), String> {
        let request = drv::DetachVolumeRequest {
            pool: Some(pool.clone()),
            uid: uid.to_string(),
        };
        let detached = self.drivers.get(kind).detach_volume(request).await;
        detached.map(drop).map_err(msg)
    }

    /// Its mapping was closed before.
    async fn delete(
        &self,
        v: &Volume,
        pool: &drv::Pool,
        kind: StorageDriver,
        report: &mut VolumeReport,
    ) -> Result<(), String> {
        no_format_running(v.metadata.uid)?;
        self.detach(pool, kind, v.metadata.uid).await?;
        let (pool, uid) = (Some(pool.clone()), v.metadata.uid.to_string());
        self.drivers
            .get(kind)
            .delete_volume(drv::DeleteVolumeRequest { pool, uid })
            .await
            .map_err(msg)?;
        report.deleted = true;
        Ok(())
    }

    /// Creates and grows the device; opens it while in use, formatting it the first time.
    async fn make(
        &self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
        on: &(drv::Pool, StorageDriver),
        use_: Option<(&Grant, Option<u64>)>,
        state: &mut VolumeState,
        report: &mut VolumeReport,
    ) -> Result<(), String> {
        let (pool, kind, uid) = (Some(on.0.clone()), on.1, v.metadata.uid);
        // Nothing of it is done while a format of it runs (left by a pass that was dropped): its
        // device is not created, grown, detached or formatted again under the format (#235); the
        // only check of it here, as passes run one at a time and a format starts only below.
        // Until it ends, the report says so and keeps what the controller has: the device exists
        // (a format runs on it), and its size is not shown smaller than it is.
        if let Err(why) = no_format_running(uid) {
            report.created = true;
            report.size_bytes = v.status.size_bytes;
            report.formatted = v.status.formatted;
            return Err(why);
        }
        // Not used: detached first, whatever becomes of its size.
        let detached = match use_ {
            Some(_) => Ok(()),
            None => self.detach(&on.0, kind, uid).await,
        };
        report.released = use_.is_none() && detached.is_ok();
        let want = v.status.granted_bytes.saturating_add(LUKS_HEADER_BYTES);
        let mut size = self
            .drivers
            .get(kind)
            .create_volume(drv::CreateVolumeRequest {
                pool: pool.clone(),
                uid: uid.to_string(),
                size_bytes: want,
            })
            .await
            .map_err(msg)?
            .size_bytes;
        if size < want {
            size = self
                .drivers
                .get(kind)
                .grow_volume(drv::GrowVolumeRequest {
                    pool: pool.clone(),
                    uid: uid.to_string(),
                    size_bytes: want,
                })
                .await
                .map_err(msg)?
                .size_bytes;
        }
        let usable = size.saturating_sub(LUKS_HEADER_BYTES);
        report.created = true;
        report.size_bytes = usable;
        report.formatted = v.status.formatted;

        let Some((grant, open)) = use_ else {
            return detached;
        };
        let reads = grant.mode == VolumeMode::Reader;
        let name = mapping(uid);
        if let Some(open) = open {
            // Open, so formatted; the instance sees the mapping's size until it follows.
            report.formatted = true;
            report.open = true;
            report.size_bytes = open.min(usable);
            // One that is only read stays as large as it was opened.
            if open < usable && !reads {
                let key = self.key(client, v, grant, state).await?;
                self.crypt.resize(&name, &key).await?;
                report.size_bytes = usable;
            }
            return Ok(());
        }
        if reads && !v.status.formatted {
            return Err("it is not formatted: there is nothing to read".into());
        }
        let attached = self
            .drivers
            .get(kind)
            .attach_volume(drv::AttachVolumeRequest {
                pool,
                uid: uid.to_string(),
                mode: attach_mode(grant.mode).into(),
                epoch: grant.epoch,
            })
            .await
            .map_err(msg)?;
        let at = Attachment::answered(attached, grant.mode)?;
        let (dev, used_for) = (at.path().to_owned(), grant.used_for);
        if reads {
            // Its header is not looked at first: that could write to it, or end in a format.
            let key = self.key(client, v, grant, state).await?;
            self.crypt.open(&at, &name, used_for, &key).await?;
        } else if v.status.format_started && !v.status.formatted {
            // Its record says this node began formatting it, and it was not reported opened.
            // Opened first, with its key: a format that completed opens, and is never wiped (a
            // stop before the report, a store restored from before `formatted`). One that does not
            // open is wiped and formatted again only if its header, read without writing, has no
            // key slot (a format that was cut: it never held data); anything else is an error on
            // the volume.
            let running = Formats::process()
                .start(uid)
                .map_err(|w| w.message().to_owned())?;
            let key = self.key(client, v, grant, state).await?;
            if let Err(e) = self.crypt.open(&at, &name, used_for, &key).await {
                // Formatted here already: another format would not make it open.
                if state.formatted_here {
                    return Err(e);
                }
                let wipe = match self.crypt.key_slots(&dev).await? {
                    // The same blank rule as a first format: its first 16 MiB are zero, nothing to
                    // wipe (also the first format itself, which comes this way).
                    luks2::Slots::Blank => false,
                    luks2::Slots::NoKeySlot => true,
                    luks2::Slots::KeySlot => {
                        return Err(format!(
                            "{e}: its encryption header has a key slot, or cannot be judged: it \
                             is not formatted again"
                        ));
                    }
                };
                // Before the format: one that keeps failing is not done again at each pass.
                state.formatted_here = true;
                self.format(running, dev.clone(), key.clone(), wipe).await?;
                tracing::info!(volume = %uid, "volume formatted");
                self.crypt.open(&at, &name, used_for, &key).await?;
            }
            state.formatted_here = false;
        } else {
            match self.crypt.header(&dev).await? {
                crypt::Header::Blank if v.status.formatted => {
                    return Err(
                        "the encryption header is gone: the volume is not formatted again".into(),
                    );
                }
                crypt::Header::Blank => {
                    // The key first (the controller makes its record): a store that has the
                    // format record has the key too. Formatted once the controller has stored the
                    // record (read back at a later pass).
                    self.key(client, v, grant, state).await?;
                    report.format_started = true;
                    report.message = "waiting for the controller to store the format record".into();
                    return Ok(());
                }
                crypt::Header::Luks => {
                    let key = self.key(client, v, grant, state).await?;
                    self.crypt.open(&at, &name, used_for, &key).await?;
                }
                crypt::Header::Other => {
                    return Err(
                        "unknown data where the encryption header goes: the volume is not formatted"
                            .into(),
                    );
                }
            }
        }
        // Only once it opened.
        report.formatted = true;
        report.open = true;
        tracing::info!(volume = %uid, "volume opened");
        Ok(())
    }

    /// Formats `dev`, the device of the volume that `running` holds, after wiping its header area
    /// if `wipe` (it is not blank), in a task of its own: a pass that is dropped (a session that
    /// ends) does not cut it, and a daemon stop waits for it.
    async fn format(
        &self,
        running: formats::FormatRunning<'static>,
        dev: PathBuf,
        key: Zeroizing<Vec<u8>>,
        wipe: bool,
    ) -> Result<(), String> {
        let crypt = self.crypt.clone();
        tokio::spawn(async move {
            let _running = running;
            if wipe {
                crypt.wipe(&dev).await?;
            }
            crypt.format(&dev, &key).await
        })
        .await
        .map_err(|e| format!("the format stopped: {e}"))?
    }

    /// The volume's key under `grant`, unless it was refused a short while ago.
    async fn key(
        &self,
        client: &mut ControlClient<Channel>,
        v: &Volume,
        grant: &Grant,
        state: &mut VolumeState,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let uid = v.metadata.uid;
        // The reason stays in the message while the node waits: it is what the operator needs.
        if let Some((until, _, why)) = &state.refused
            && Instant::now() < *until
        {
            return Err(format!("{why} (waiting before asking again)"));
        }
        let Some((org, project)) = org_project(&v.metadata.scope) else {
            return Err("neither a project's nor the platform's volume".into());
        };
        let r = client
            .get_volume_key(VolumeKeyRequest {
                org,
                project,
                name: v.metadata.name.to_string(),
                uid: uid.to_string(),
                epoch: grant.epoch,
            })
            .await;
        match r {
            Ok(r) => {
                state.refused = None;
                let key = Zeroizing::new(r.into_inner().key);
                if key.len() != 32 {
                    return Err("the controller answered with a key of the wrong size".into());
                }
                Ok(key)
            }
            Err(s) => {
                let wait = state
                    .refused
                    .as_ref()
                    .map_or(KEY_WAIT, |(_, w, _)| (*w * 2).min(MAX_KEY_WAIT));
                let why = format!("key refused: {}", s.message());
                state.refused = Some((Instant::now() + wait, wait, why.clone()));
                Err(why)
            }
        }
    }
}

/// A format left running by a pass that was dropped ends before its device is detached, deleted or
/// grown: it is not taken away or changed under it.
fn no_format_running(uid: Uuid) -> Result<(), String> {
    if Formats::process().running(uid) {
        return Err("waits for the format of the volume to end".into());
    }
    Ok(())
}

fn msg(s: tonic::Status) -> String {
    s.message().to_owned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::storage::crypt::FakeCrypt;
    use crate::storage::testing::{GIB, granted, object};
    use torngat_api::storage::VolumeUse;

    /// A driver whose volumes attach as what it is told.
    #[derive(Clone)]
    struct Answers(Option<drv::attach_volume_response::Device>);

    impl Driver for Answers {
        async fn claim_pool(
            &self,
            _: drv::ClaimPoolRequest,
        ) -> Result<drv::ClaimPoolResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn release_pool(
            &self,
            _: drv::ReleasePoolRequest,
        ) -> Result<drv::ReleasePoolResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn get_pool(
            &self,
            _: drv::GetPoolRequest,
        ) -> Result<drv::GetPoolResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn list_volumes(
            &self,
            _: drv::ListVolumesRequest,
        ) -> Result<drv::ListVolumesResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn create_volume(
            &self,
            r: drv::CreateVolumeRequest,
        ) -> Result<drv::CreateVolumeResponse, tonic::Status> {
            Ok(drv::CreateVolumeResponse {
                size_bytes: r.size_bytes,
            })
        }
        async fn grow_volume(
            &self,
            _: drv::GrowVolumeRequest,
        ) -> Result<drv::GrowVolumeResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn delete_volume(
            &self,
            _: drv::DeleteVolumeRequest,
        ) -> Result<drv::DeleteVolumeResponse, tonic::Status> {
            Ok(Default::default())
        }
        async fn attach_volume(
            &self,
            _: drv::AttachVolumeRequest,
        ) -> Result<drv::AttachVolumeResponse, tonic::Status> {
            Ok(drv::AttachVolumeResponse {
                device: self.0.clone(),
            })
        }
        async fn detach_volume(
            &self,
            _: drv::DetachVolumeRequest,
        ) -> Result<drv::DetachVolumeResponse, tonic::Status> {
            Ok(Default::default())
        }
    }

    impl Drivers for Answers {
        type Driver = Self;
        fn get(&self, _: StorageDriver) -> &Self {
            self
        }
    }

    /// A driver's device is used only if it is a block device at an absolute path: with a relative
    /// path, or a kind this agent does not know (read as none), the volume is not looked at. The
    /// control: an absolute path is (here a file that is not there).
    #[tokio::test]
    async fn a_device_that_is_not_a_block_device_at_an_absolute_path_is_refused() {
        use drv::attach_volume_response::Device;
        let v: Volume = object(
            "v1",
            serde_json::json!({"volume_type": "fast", "size_gib": 1}),
            serde_json::json!({"phase": "placed", "granted_bytes": GIB}),
        );
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        let on = (drv::Pool::default(), StorageDriver::Lvm);
        let block = |path: &str| Some(Device::Block(drv::BlockDevice { path: path.into() }));
        let unknown = "the driver answered with an unknown kind of device";
        let grant = granted(VolumeUse::Instance(Uuid::now_v7()));
        for (device, refused) in [
            (block("dev/vg/v1"), true),
            (block(""), true),
            (None, true),
            (block("/nonexistent/v1"), false),
        ] {
            let tools = Tools {
                drivers: Answers(device.clone()),
                crypt: FakeCrypt::default(),
            };
            let r = tools
                .volume_step(
                    &mut client,
                    &v,
                    &on,
                    Some((&grant, None)),
                    &mut VolumeState::default(),
                )
                .await
                .unwrap();
            assert!(!r.open && !r.format_started, "{device:?}");
            assert_eq!(r.message == unknown, refused, "{device:?}: {}", r.message);
        }
    }

    /// The one place a key arrives from the controller holds it in memory that is erased when it
    /// is dropped, and hands it on as such. A source check: that the memory is erased is
    /// `zeroize`'s own promise.
    #[test]
    fn a_received_key_is_kept_in_memory_that_is_erased() {
        // Every file here: a key taken in a new one is seen too.
        let here = concat!(env!("CARGO_MANIFEST_DIR"), "/src/storage");
        let files: Vec<_> = std::fs::read_dir(here)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        let rust = |p: &PathBuf| p.extension().is_some_and(|e| e == "rs");
        assert!(
            files.iter().all(rust),
            "a folder is not looked into: {files:?}"
        );
        let src: String = files
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .map(|src| match src.split_once("#[cfg(test)]\nmod tests {") {
                Some((code, _)) => code.to_owned(),
                None => src,
            })
            .collect();
        assert_eq!(src.matches("get_volume_key(").count(), 1);
        assert_eq!(src.matches("into_inner().key").count(), 1);
        assert!(src.contains("let key = Zeroizing::new(r.into_inner().key);"));
        assert!(src.contains(") -> Result<Zeroizing<Vec<u8>>, String> {"));
    }
}
