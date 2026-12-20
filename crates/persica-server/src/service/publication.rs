//! Coordinate locally pinned signing capabilities with the committed public
//! key ring and client registry. Every read has a revision check. No database
//! connection or publication lock is held for the lifetime of a token request.

use super::{
    ActiveSigningKey, Adapters, Arc, Config, DiscoveryBody, Fault, FileKeys, KeyReloadError,
    KeySyncError, KeysConfig, Lifetime, MetadataCaps, PreparedKeyDirectory, PreparedKeyReload,
    PublicationRevisions, PublishError, PublishedMetadata, Routes, collect_registered_metadata,
    discovery, probe,
};
use crate::keys::ReloadError;
use crate::postgres::PostgresStore;
use carozo::KeyRing;

impl From<PublishError> for KeyReloadError {
    fn from(error: PublishError) -> Self {
        Self::Publish(error)
    }
}

impl From<KeySyncError> for KeyReloadError {
    fn from(error: KeySyncError) -> Self {
        Self::Store(error)
    }
}

impl From<ReloadError> for KeyReloadError {
    fn from(error: ReloadError) -> Self {
        Self::KeyRing(error)
    }
}

fn unavailable() -> KeyReloadError {
    PublishError::from(Fault::unavailable("signing_publication")).into()
}

async fn load_publication(
    directory: &KeysConfig,
    ring: KeyRing,
) -> Result<PreparedKeyReload, KeyReloadError> {
    let directory = directory.clone();
    tokio::task::spawn_blocking(move || PreparedKeyReload::load_replica(&directory, ring))
        .await
        .map_err(|_| unavailable())?
        .map_err(Into::into)
}

/// Only the first successful writer can seed an empty issuer. Concurrent
/// starters discard their proposals and validate the winner's keys locally.
async fn join(
    store: &PostgresStore,
    config: &Config,
    now: carozo::Timestamp,
) -> Result<(FileKeys, PublicationRevisions), KeyReloadError> {
    let mut revisions = store.publication_revisions().await?;
    let lifetime = config.longest_token_lifetime();
    let (version, ring) = if revisions.keys == 0 {
        let directory = config.keys().clone();
        let initial =
            tokio::task::spawn_blocking(move || FileKeys::load_at(&directory, now, lifetime))
                .await
                .map_err(|_| unavailable())?
                .map_err(ReloadError::Key)?;
        match store
            .sync_signing_keys(0, &initial.active(), &initial.public_key_set(), lifetime)
            .await
        {
            Err(KeySyncError::Conflict) => store.signing_keys().await?,
            result => result?,
        }
    } else {
        store.signing_keys().await?
    };
    let files = load_publication(config.keys(), ring).await?.into_live();
    store.record_signing_lifetime(lifetime).await?;
    revisions.keys = version;
    Ok((files, revisions))
}

impl Routes {
    /// Loads the local signing capabilities and returns the same writable
    /// handle to the administrative and signal handlers.
    ///
    /// # Security invariant
    ///
    /// After bootstrap, a replica joins the committed generation. A restart
    /// with obsolete configuration cannot overwrite or retire a key.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyReloadError`] if the store, local files or rendered
    /// documents cannot establish a consistent publication.
    pub async fn from_config(
        config: &Config,
        adapters: Adapters,
    ) -> Result<(Self, Arc<FileKeys>), KeyReloadError> {
        let now = adapters.now();
        let (files, revisions) = if let Some(store) = adapters.store() {
            let (files, revisions) = join(store, config, now).await?;
            (files, Some(revisions))
        } else {
            let directory = config.keys().clone();
            let lifetime = config.longest_token_lifetime();
            let files =
                tokio::task::spawn_blocking(move || FileKeys::load_at(&directory, now, lifetime))
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(ReloadError::Key)?;
            (files, None)
        };
        let files = Arc::new(files);
        let pinned = files.pinned();
        let routes = Self::build(
            config,
            pinned.clone(),
            pinned,
            adapters,
            revisions.map(|rev| (Arc::clone(&files), rev)),
        )
        .await?;
        // A client registration or rotation may have committed between
        // reading the revisions and collecting the last discovery page.
        routes.current().await?;
        Ok((routes, files))
    }

    /// The revision read admits a request to one immutable generation.
    /// No peer notifications, timers, or sticky sessions are required.
    pub(super) async fn current(&self) -> Result<Arc<PublishedMetadata>, KeyReloadError> {
        let Some(store) = self.adapters.store() else {
            return Ok(self.published_snapshot());
        };
        self.at_revision(store.publication_revisions().await?).await
    }

    /// The request timestamp precedes the shared row lock. If a promotion
    /// already owns the row, admit the request only after it commits.
    pub(super) async fn signing_publication(
        &self,
    ) -> Result<(Arc<PublishedMetadata>, Option<Lifetime>), KeyReloadError> {
        let Some(store) = self.adapters.store() else {
            return Ok((self.published_snapshot(), None));
        };
        let (revisions, retention) = store.signing_revisions().await?;
        Ok((self.at_revision(revisions).await?, Some(retention)))
    }

    async fn at_revision(
        &self,
        revisions: PublicationRevisions,
    ) -> Result<Arc<PublishedMetadata>, KeyReloadError> {
        let current = self.published_snapshot();
        if current.revisions == Some(revisions) {
            return Ok(current);
        }
        let directory = self.publish_lock.lock().await;
        self.refresh_locked(&directory).await
    }

    /// Refreshes the administrative listing before returning any identifiers.
    pub(crate) async fn sync_publication(&self) -> Result<(), KeyReloadError> {
        self.current().await.map(|_| ())
    }

    /// Recheck after acquiring the publication lock so an older reader can
    /// never install its result over a newer local commit.
    pub(super) async fn refresh_locked(
        &self,
        directory: &KeysConfig,
    ) -> Result<Arc<PublishedMetadata>, KeyReloadError> {
        let current = self.published_snapshot();
        let Some(store) = self.adapters.store() else {
            return Ok(current);
        };
        let previous = current.revisions.ok_or_else(unavailable)?;
        let files = self.replica.as_deref().ok_or_else(unavailable)?;
        // A changing client registry can cross a page boundary. Bracket
        // the entire scan and bound retries under continuous writes.
        for _ in 0..3 {
            let mut revisions = store.publication_revisions().await?;
            if revisions == previous {
                return Ok(current);
            }
            if revisions.keys < previous.keys || revisions.clients < previous.clients {
                return Err(KeySyncError::Conflict.into());
            }
            let mut next = (*current).clone();
            let prepared = if revisions.keys != previous.keys {
                let (version, ring) = store.signing_keys().await?;
                if version < revisions.keys {
                    return Err(KeySyncError::Conflict.into());
                }
                revisions.keys = version;
                let prepared = load_publication(directory, ring).await?;
                next.bind(files, &prepared).await?;
                Some(prepared)
            } else {
                None
            };
            if revisions.clients != previous.clients {
                self.read_registry(&mut next).await?;
            }
            next.discovery = self.render(&next).await?;
            if store.publication_revisions().await? != revisions {
                continue;
            }
            next.revisions = Some(revisions);
            if let Some(prepared) = prepared {
                files.commit_reload(prepared);
            }
            return Ok(self.install(next));
        }
        Err(KeySyncError::Conflict.into())
    }

    /// Holds the local publication lock across validation and compare-and-swap.
    /// If cancellation races a database commit, the next request observes
    /// the new revision and joins it before using any key.
    pub(super) async fn commit_prepared_keys(
        &self,
        files: &FileKeys,
        prepared: PreparedKeyReload,
        lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        let mut next = (*self.published_snapshot()).clone();
        next.bind(files, &prepared).await?;
        next.discovery = self.render(&next).await?;
        let prepared = if let Some(store) = self.adapters.store() {
            let revisions = next.revisions.as_mut().ok_or_else(unavailable)?;
            let (version, ring) = store
                .sync_signing_keys(
                    revisions.keys,
                    prepared.active().key_id(),
                    prepared.public_key_set(),
                    lifetime,
                )
                .await?;
            revisions.keys = version;
            let committed = prepared.committed(ring)?;
            // SQL defines a stable order for all replicas. Use that order
            // for both documents and preserve the original signing permits.
            next.attach(files, &committed);
            next.discovery = self.render(&next).await?;
            committed
        } else {
            prepared
        };
        files.commit_reload(prepared);
        Ok(self.install(next).active.clone())
    }

    /// Updates discovery after a local client mutation. Durable replicas
    /// also refresh when another process writes the registry.
    ///
    /// # Security invariant
    ///
    /// Registry publication and signing changes share the publication lock.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PublishError`] when the registry or key set is unavailable.
    pub async fn refresh_discovery_scopes(&self) -> Result<(), PublishError> {
        if self.replica.is_some() {
            return self
                .sync_publication()
                .await
                .map_err(|_| Fault::unavailable("publication").into());
        }
        let _guard = self.publish_lock.lock().await;
        let mut next = (*self.published_snapshot()).clone();
        self.read_registry(&mut next).await?;
        next.discovery = self.render(&next).await?;
        self.install(next);
        Ok(())
    }

    async fn read_registry(&self, next: &mut PublishedMetadata) -> Result<(), PublishError> {
        (next.registered_scopes, next.authorization_details_types) = collect_registered_metadata(
            self.adapters.client_admin().as_ref(),
            &self.cimd_authorization_details_types,
        )
        .await?;
        Ok(())
    }

    async fn render(&self, next: &PublishedMetadata) -> Result<DiscoveryBody, PublishError> {
        let set = next.keys.keys().await.map_err(Fault::Unavailable)?;
        let directory = PreparedKeyDirectory(&set);
        discovery::publish(&MetadataCaps {
            issuer: self.endpoint.issuer(),
            keys: &directory,
            scopes: &next.registered_scopes,
            authorization_details_types: &next.authorization_details_types,
            policy: &self.endpoint.policy(),
            mtls_issuer: self.endpoint.mtls_issuer(),
        })
        .await
    }

    fn install(&self, next: PublishedMetadata) -> Arc<PublishedMetadata> {
        let next = Arc::new(next);
        *self.published.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&next);
        next
    }
}

impl PublishedMetadata {
    fn attach(&mut self, files: &FileKeys, prepared: &PreparedKeyReload) {
        let pinned = prepared.pinned(files);
        self.keys = pinned.clone();
        self.signer = pinned;
        self.active = prepared.active().clone();
        self.jwks = prepared.jwks();
    }

    async fn bind(
        &mut self,
        files: &FileKeys,
        prepared: &PreparedKeyReload,
    ) -> Result<(), KeyReloadError> {
        self.attach(files, prepared);
        self.ready = probe(self.signer.as_ref(), self.active.key_id()).await.ok;
        if !self.ready {
            return Err(unavailable());
        }
        Ok(())
    }
}
