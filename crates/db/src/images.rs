// SPDX-License-Identifier: Apache-2.0
//! Images: their records, the tags and the names they had, the names by digest,
//! the lookup by id prefix, the settings of the store and the indexes it keeps.

use super::*;

impl Database {
    pub async fn insert_image(&self, image: &ImageRecord) -> DbResult<()> {
        let image = image.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(manifest_digest) DO NOTHING",
                    rusqlite::params![
                        image.id,
                        image.manifest_digest,
                        image.config_digest,
                        image.manifest,
                        image.config,
                        image.created_at,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn get_image_here(&self, id: &str) -> DbResult<ImageRecord> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, manifest_digest, config_digest, manifest, config, created_at
                     FROM images WHERE id = ?1",
                )?;
                let image = stmt.query_row([&owned], ImageRecord::from_row)?;
                Ok(image)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("image {}", id))
                }
                _ => DbError::Sqlite(e),
            })
    }

    /// The id of the image of a manifest: the one it was recorded with, here
    /// or in a read-only store, or the whole hex of `new` for an image not
    /// stored yet (the manifest's own digest for an image that was pulled;
    /// the configuration's for one that was made here, whose manifest is
    /// only written when it is pushed).  An image keeps the id it was
    /// recorded with.  Two manifests of one configuration made here are given
    /// one id: the image of that configuration, which has the last one.
    pub async fn image_id_for(&self, manifest_digest: &Digest, new: &Digest) -> DbResult<String> {
        match self.get_image_by_digest(manifest_digest).await {
            Ok(image) => Ok(image.id),
            Err(DbError::NotFound(_)) => Ok(new.hex()),
            Err(e) => Err(e),
        }
    }

    pub(super) async fn get_image_by_digest_here(&self, digest: &Digest) -> DbResult<ImageRecord> {
        let digest = *digest;
        self.conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, manifest_digest, config_digest, manifest, config, created_at
                     FROM images WHERE manifest_digest = ?1",
                )?;
                let image = stmt.query_row([&digest], ImageRecord::from_row)?;
                Ok(image)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("image with digest {digest}"))
                }
                _ => DbError::Sqlite(e),
            })
    }

    pub(super) async fn list_images_here(&self) -> DbResult<Vec<ImageRecord>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, manifest_digest, config_digest, manifest, config, created_at
                     FROM images WHERE id != '-rootfs-' ORDER BY created_at DESC",
            )?;
            let images = stmt
                .query_map([], ImageRecord::from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(images)
        })
        .await
    }

    /// The images of this store whose id, or the hexadecimal part of whose
    /// manifest or configuration digest, begins with `prefix` (lowercase
    /// hexadecimal), the newest first: each by a range of an index.
    pub(super) async fn images_by_prefix_here(&self, prefix: &str) -> DbResult<Vec<ImageRecord>> {
        // (hexadecimal digits are all below `g`)
        let ranges: Vec<(String, String)> = ["", "sha256:", "sha512:"]
            .iter()
            .map(|alg| (format!("{alg}{prefix}"), format!("{alg}{prefix}g")))
            .collect();
        self.call(move |conn| {
            let mut stmt = conn.prepare(IMAGES_BY_PREFIX)?;
            let images = stmt
                .query_map(
                    rusqlite::params![
                        ranges[0].0,
                        ranges[0].1,
                        ranges[1].0,
                        ranges[1].1,
                        ranges[2].0,
                        ranges[2].1
                    ],
                    ImageRecord::from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(images)
        })
        .await
    }

    pub async fn delete_image(&self, id: &str) -> DbResult<()> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| delete_image(conn, &owned))
            .await
            .map_err(|e| refusal(e, || format!("image {}", id)))
    }

    /// [`Self::delete_image`] if the image is dangling when `dangling` (no
    /// name, and no image was built on it), or is not when not, as the same
    /// transaction sees it: false when it is the other (a name was given or
    /// taken since it was read), and nothing is removed.
    pub async fn delete_image_if_dangling(&self, id: &str, dangling: bool) -> DbResult<bool> {
        let owned = id.to_string();
        self.conn
            .call(move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let is_dangling: bool = tx.query_row(
                    "SELECT NOT EXISTS (SELECT 1 FROM image_tags WHERE image_id = ?1)
                        AND NOT EXISTS (SELECT 1 FROM image_digest_names WHERE image_id = ?1)
                        AND NOT EXISTS (SELECT 1 FROM build_cache WHERE parent = ?1)",
                    [&owned],
                    |r| r.get(0),
                )?;
                if is_dangling != dangling {
                    return Ok(false);
                }
                delete_image_rows(&tx, &owned)?;
                tx.commit()?;
                Ok(true)
            })
            .await
            .map_err(|e| refusal(e, || format!("image {}", id)))
    }

    /// Remove the name `repository:tag` (whatever image has it).
    pub async fn delete_image_tag(&self, repository: &str, tag: &str) -> DbResult<()> {
        let (repository, tag) = (repository.to_string(), tag.to_string());
        self.call(move |c| delete_image_tag(c, &repository, &tag))
            .await
    }

    pub async fn insert_image_tag(&self, tag: &ImageTag) -> DbResult<()> {
        // a name of this store names an image of this store
        self.import_image(&tag.image_id).await?;
        let tag = tag.clone();
        self.conn
            .call(move |conn| {
                // The name is the image's already and the last one it was
                // given: a write would change nothing and still cost its
                // syncs.
                let unchanged: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM image_tags
                                    WHERE repository = ?1 AND tag = ?2 AND image_id = ?3)
                        AND NOT EXISTS (SELECT 1 FROM manifest_list_names
                                        WHERE repository = ?1 AND tag = ?2)
                        AND COALESCE((SELECT repository = ?1 AND tag = ?2
                                      FROM image_name_history WHERE image_id = ?3
                                      ORDER BY rowid DESC LIMIT 1), 0)",
                    rusqlite::params![tag.repository, tag.tag, tag.image_id],
                    |r| r.get(0),
                )?;
                if unchanged {
                    return Ok(());
                }
                let tx = crate::write_tx(conn)?;
                // A name is an image's or a manifest list's.
                tx.execute(
                    "DELETE FROM manifest_list_names WHERE repository = ?1 AND tag = ?2",
                    rusqlite::params![tag.repository, tag.tag],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO image_tags (repository, tag, image_id)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![tag.repository, tag.tag, tag.image_id],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn get_image_by_tag_here(
        &self,
        repository: &str,
        tag: &str,
    ) -> DbResult<ImageRecord> {
        let (owned_repo, owned_tag) = (repository.to_string(), tag.to_string());
        self.conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT i.id, i.manifest_digest, i.config_digest, i.manifest, i.config, i.created_at
                     FROM images i
                     JOIN image_tags t ON i.id = t.image_id
                     WHERE t.repository = ?1 AND t.tag = ?2",
                )?;
                let image = stmt.query_row([&owned_repo, &owned_tag], ImageRecord::from_row)?;
                Ok(image)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(format!("image {repository}:{tag}"))
                }
                _ => DbError::Sqlite(e),
            })
    }

    pub(super) async fn get_tags_for_image_here(&self, image_id: &str) -> DbResult<Vec<ImageTag>> {
        let image_id = image_id.to_string();
        let image_id_for_log = image_id.clone();
        let result = self.call(move |conn| image_tags(conn, &image_id)).await;

        if let Ok(ref tags) = result {
            tracing::debug!(
                "DB: Found {} tags for image {}",
                tags.len(),
                image_id_for_log
            );
        }
        result
    }

    /// Every name the image had, the last one given first (podman's
    /// NamesHistory); a name `repository@digest` has the tag `@digest`.
    pub async fn get_name_history(&self, image_id: &str) -> DbResult<Vec<ImageTag>> {
        let image_id = image_id.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT repository, tag, image_id FROM image_name_history
                     WHERE image_id = ?1 ORDER BY rowid DESC",
            )?;
            let tags = stmt
                .query_map([&image_id], |row| {
                    Ok(ImageTag {
                        repository: row.get(0)?,
                        tag: row.get(1)?,
                        image_id: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(tags)
        })
        .await
    }

    /// The setting `key` of the store, recorded the first time: what it
    /// already was, or `value` now kept.
    pub async fn store_setting(&self, key: &str, value: &str) -> DbResult<String> {
        let (key, value) = (key.to_string(), value.to_string());
        self.call(move |conn| store_setting(conn, &key, &value))
            .await
    }

    /// Whether an image was removed whose layers were not released yet (a
    /// monitor removes the image of `--rmi` and cannot collect the layers).
    pub async fn gc_pending(&self) -> DbResult<bool> {
        self.call(gc_pending).await
    }

    /// Set or clear [`Self::gc_pending`].
    pub async fn set_gc_pending(&self, pending: bool) -> DbResult<()> {
        self.call(move |conn| set_gc_pending(conn, pending)).await
    }

    /// Keep the bytes of the index `digest` (a pull of an image by the
    /// digest of an index): a start that verifies the image from that digest
    /// hashes them again.  Bytes of one digest are always the same.
    pub async fn set_index(&self, digest: &Digest, bytes: &str) -> DbResult<()> {
        let (key, bytes) = (format!("index:{digest}"), bytes.to_string());
        self.call(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO store_settings (key, value) VALUES (?1, ?2)",
                rusqlite::params![key, bytes],
            )?;
            Ok(())
        })
        .await
    }

    /// Forget the kept indexes that list no image of the store nor one of
    /// `staged` (the manifest digests of the pulls in progress), neither
    /// themselves nor through a kept index they list.  The number forgotten.
    pub async fn forget_unlisted_indexes(&self, staged: Vec<Digest>) -> DbResult<usize> {
        self.call(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut indexes: Vec<(String, String)> = tx
                .prepare("SELECT key, value FROM store_settings WHERE key LIKE 'index:%'")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            let mut listed: Vec<String> = tx
                .prepare("SELECT manifest_digest FROM images")?
                .query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            listed.extend(staged.iter().map(Digest::to_string));
            // (an index that lists a listed digest is kept, and its own
            // digest is then listed: as deep as indexes go)
            while !listed.is_empty() {
                let (kept, rest) = indexes
                    .into_iter()
                    .partition(|(_, v)| listed.iter().any(|d| v.contains(d.as_str())));
                indexes = rest;
                listed = kept
                    .into_iter()
                    .map(|(k, _): (String, String)| k["index:".len()..].to_string())
                    .collect();
            }
            for (key, _) in &indexes {
                tx.execute("DELETE FROM store_settings WHERE key = ?1", [key])?;
            }
            tx.commit()?;
            Ok(indexes.len())
        })
        .await
    }

    /// The bytes kept for the index `digest`, as stored (not checked).
    pub async fn index(&self, digest: &Digest) -> DbResult<Option<String>> {
        self.setting(&format!("index:{digest}")).await
    }

    /// The setting `key` of the store, if it was recorded.
    pub async fn setting(&self, key: &str) -> DbResult<Option<String>> {
        let key = key.to_string();
        self.call(move |conn| {
            let mut stmt =
                conn.prepare_cached("SELECT value FROM store_settings WHERE key = ?1")?;
            let mut rows = stmt.query([&key])?;
            Ok(rows.next()?.map(|r| r.get(0)).transpose()?)
        })
        .await
    }

    /// The bytes of the manifest or of the configuration of an image that
    /// each of `digests` names, or of a kept index (as the store keeps
    /// them), in one call.
    pub async fn image_metadata(&self, digests: &[Digest]) -> DbResult<Vec<Option<String>>> {
        let digests = digests.to_vec();
        Ok(self
            .conn
            .call(move |conn| {
                use rusqlite::OptionalExtension;
                let mut stmt = conn.prepare_cached(
                    "SELECT CASE WHEN manifest_digest = ?1 THEN manifest ELSE config END
                     FROM images WHERE manifest_digest = ?1 OR config_digest = ?1
                     UNION ALL
                     SELECT value FROM store_settings WHERE key = 'index:' || ?1
                     LIMIT 1",
                )?;
                digests
                    .iter()
                    .map(|d| stmt.query_row([d], |r| r.get(0)).optional())
                    .collect::<Result<_, _>>()
                    .map_err(Into::into)
            })
            .await?)
    }

    /// Record the name `repository@digest` of the image `image_id` (another
    /// image that had it loses it).
    pub async fn insert_image_digest_name(
        &self,
        repository: &str,
        digest: &Digest,
        image_id: &str,
    ) -> DbResult<()> {
        self.import_image(image_id).await?;
        let (repository, digest, image_id) =
            (repository.to_string(), *digest, image_id.to_string());
        self.call(move |c| {
            // (already the image's, and the last name it was given: see
            // `insert_image_tag`)
            let unchanged: bool = c.query_row(
                "SELECT EXISTS (SELECT 1 FROM image_digest_names
                                    WHERE repository = ?1 AND digest = ?2 AND image_id = ?3)
                        AND COALESCE((SELECT repository = ?1 AND tag = '@' || ?2
                                      FROM image_name_history WHERE image_id = ?3
                                      ORDER BY rowid DESC LIMIT 1), 0)",
                rusqlite::params![repository, digest, image_id],
                |r| r.get(0),
            )?;
            if unchanged {
                return Ok(());
            }
            c.execute(
                "INSERT OR REPLACE INTO image_digest_names (repository, digest, image_id)
                     VALUES (?1, ?2, ?3)",
                rusqlite::params![repository, digest, image_id],
            )?;
            Ok(())
        })
        .await
    }

    /// The names `repository@digest` of the image, as (repository, digest),
    /// the newest first.
    pub async fn get_digest_names_for_image(
        &self,
        image_id: &str,
    ) -> DbResult<Vec<(String, Digest)>> {
        let image_id = image_id.to_string();
        self.call(move |c| get_digest_names_for_image(c, &image_id))
            .await
    }

    /// The image that has the name `repository@digest`.
    pub async fn get_image_by_digest_name(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> DbResult<ImageRecord> {
        let (repository, digest) = (repository.to_string(), *digest);
        let what = format!("image {repository}@{digest}");
        self.conn
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT i.id, i.manifest_digest, i.config_digest, i.manifest, i.config, i.created_at
                     FROM images i
                     JOIN image_digest_names n ON i.id = n.image_id
                     WHERE n.repository = ?1 AND n.digest = ?2",
                )?;
                Ok(stmt.query_row(rusqlite::params![repository, digest], ImageRecord::from_row)?)
            })
            .await
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    DbError::NotFound(what)
                }
                _ => DbError::Sqlite(e),
            })
    }

    /// Remove the name `repository@digest`.
    pub async fn delete_image_digest_name(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> DbResult<()> {
        let (repository, digest) = (repository.to_string(), *digest);
        self.call(move |c| delete_image_digest_name(c, &repository, &digest))
            .await
    }

    /// Whether the image has a name: a tag, or a `repository@digest`.
    pub async fn image_is_named(&self, image_id: &str) -> DbResult<bool> {
        if !self.get_tags_for_image(image_id).await?.is_empty() {
            return Ok(true);
        }
        Ok(!self.get_digest_names_for_image(image_id).await?.is_empty())
    }
}

/// The images whose id, or manifest or configuration digest (with its
/// algorithm, `?3`/`?4` and `?5`/`?6` the ranges of both), is in a range
/// of its index.
const IMAGES_BY_PREFIX: &str =
    "SELECT id, manifest_digest, config_digest, manifest, config, created_at
                 FROM images
                 WHERE id != '-rootfs-' AND (
                    (id >= ?1 AND id < ?2)
                    OR (manifest_digest >= ?3 AND manifest_digest < ?4)
                    OR (manifest_digest >= ?5 AND manifest_digest < ?6)
                    OR (config_digest >= ?3 AND config_digest < ?4)
                    OR (config_digest >= ?5 AND config_digest < ?6))
                 ORDER BY created_at DESC";

/// The SQL of `Database::delete_image`, for a connection of any kind.
pub fn delete_image(
    conn: &mut rusqlite::Connection,
    owned: &str,
) -> Result<(), velarx_types::SqlError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    delete_image_rows(&tx, owned)?;
    tx.commit()?;
    Ok(())
}

/// [`delete_image`] in the transaction the caller made (or the savepoint).
pub fn delete_image_rows(
    tx: &rusqlite::Connection,
    owned: &str,
) -> Result<(), velarx_types::SqlError> {
    // a container needs its image, and the image it mounts (it has no
    // foreign key: the image of a container may be one that is being
    // pulled)
    if image_in_use(tx, owned)? {
        return Err(already_exists(format!(
            "image {owned} is used by a container"
        )));
    }
    // what was recorded of its pull goes with it (another
    // record of the same manifest keeps it)
    tx.execute(
        "DELETE FROM pulled_images WHERE manifest_digest IN
                (SELECT manifest_digest FROM images WHERE id = ?1)
             AND NOT EXISTS (SELECT 1 FROM images AS o WHERE o.id != ?1
                AND o.manifest_digest = pulled_images.manifest_digest)",
        [&owned],
    )?;
    let rows = tx.execute("DELETE FROM images WHERE id = ?1", [&owned])?;
    if rows == 0 {
        return Err(no_row());
    }
    Ok(())
}

/// The SQL of `Database::delete_image_tag`, for a connection of any kind.
pub fn delete_image_tag(
    c: &mut rusqlite::Connection,
    repository: &str,
    tag: &str,
) -> Result<(), velarx_types::SqlError> {
    c.execute(
        "DELETE FROM image_tags WHERE repository = ?1 AND tag = ?2",
        rusqlite::params![repository, tag],
    )?;
    Ok(())
}

/// The SQL of `Database::gc_pending`, for a connection of any kind.
pub fn gc_pending(conn: &mut rusqlite::Connection) -> Result<bool, velarx_types::SqlError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM store_settings WHERE key = 'gc_pending'")?
        .exists([])?)
}

/// The SQL of `Database::set_gc_pending`, for a connection of any kind.
pub fn set_gc_pending(
    conn: &mut rusqlite::Connection,
    pending: bool,
) -> Result<(), velarx_types::SqlError> {
    if pending {
        conn.execute(
            "INSERT OR IGNORE INTO store_settings (key, value) VALUES ('gc_pending', '1')",
            [],
        )?;
    } else {
        conn.execute("DELETE FROM store_settings WHERE key = 'gc_pending'", [])?;
    }
    Ok(())
}

/// The SQL of `Database::store_setting`, for a connection of any kind.
pub fn store_setting(
    conn: &mut rusqlite::Connection,
    key: &str,
    value: &str,
) -> Result<String, velarx_types::SqlError> {
    conn.execute(
        "INSERT OR IGNORE INTO store_settings (key, value) VALUES (?1, ?2)",
        rusqlite::params![key, value],
    )?;
    Ok(conn.query_row(
        "SELECT value FROM store_settings WHERE key = ?1",
        [&key],
        |r| r.get(0),
    )?)
}

/// The SQL of `Database::get_digest_names_for_image`, for a connection of any kind.
pub fn get_digest_names_for_image(
    c: &mut rusqlite::Connection,
    image_id: &str,
) -> Result<Vec<(String, Digest)>, velarx_types::SqlError> {
    let mut stmt = c.prepare(
        "SELECT repository, digest FROM image_digest_names
             WHERE image_id = ?1 ORDER BY rowid DESC",
    )?;
    let names = stmt
        .query_map([&image_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(names)
}

/// The SQL of `Database::delete_image_digest_name`, for a connection of any kind.
pub fn delete_image_digest_name(
    c: &mut rusqlite::Connection,
    repository: &str,
    digest: &Digest,
) -> Result<(), velarx_types::SqlError> {
    c.execute(
        "DELETE FROM image_digest_names WHERE repository = ?1 AND digest = ?2",
        rusqlite::params![repository, digest],
    )?;
    Ok(())
}

/// The names of the image, the newest first, as podman lists them (the SQL
/// of the tags of an image in this store).
pub fn image_tags(
    conn: &mut rusqlite::Connection,
    image_id: &str,
) -> Result<Vec<ImageTag>, velarx_types::SqlError> {
    let mut stmt = conn.prepare(
        "SELECT repository, tag, image_id FROM image_tags WHERE image_id = ?1
         ORDER BY rowid DESC",
    )?;
    let tags = stmt
        .query_map([image_id], |row| {
            Ok(ImageTag {
                repository: row.get(0)?,
                tag: row.get(1)?,
                image_id: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(tags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::m_digest;
    use crate::testing::image;
    use velarx_types::digest::Algorithm;

    /// The algorithm of an image is the one of its digests: the id of one
    /// named by a sha512 is its 128 hex digits, its record is found by the
    /// digest with the algorithm, and a sha256 of the same bytes is another
    /// image.
    #[tokio::test]
    async fn an_image_named_by_a_sha512_keeps_its_algorithm() {
        let db = Database::open_in_memory().await.unwrap();
        let sha512 = Digest::of(Algorithm::Sha512, b"manifest");
        let sha256 = Digest::of(Algorithm::Sha256, b"manifest");
        assert_eq!(
            db.image_id_for(&sha512, &sha512).await.unwrap(),
            sha512.hex()
        );
        assert_eq!(db.image_id_for(&sha512, &sha512).await.unwrap().len(), 128);
        assert_eq!(db.image_id_for(&sha256, &sha256).await.unwrap().len(), 64);
        db.insert_image(&ImageRecord {
            id: sha512.hex(),
            manifest_digest: sha512,
            config_digest: Digest::of(Algorithm::Sha512, b"config"),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let image = db.get_image_by_digest(&sha512).await.unwrap();
        assert_eq!(image.manifest_digest, sha512);
        assert_eq!(image.config_digest.alg(), Algorithm::Sha512);
        assert_eq!(db.image_id_for(&sha512, &sha512).await.unwrap(), image.id);
        assert!(db.get_image_by_digest(&sha256).await.is_err());
        // (the text kept is the digest with its algorithm)
        db.insert_image_digest_name("r.io/a", &sha512, &image.id)
            .await
            .unwrap();
        assert_eq!(
            db.get_digest_names_for_image(&image.id).await.unwrap(),
            [("r.io/a".to_string(), sha512)]
        );
        // the layers a sha512 names are keyed by it
        let key = velarx_types::LayerKey::parse(&format!("toc:{sha512}")).unwrap();
        assert_eq!(key.digest().alg(), Algorithm::Sha512);
        assert_eq!(key.to_string(), format!("toc:{sha512}"));
        assert_ne!(
            key.file_stem(),
            velarx_types::LayerKey::Toc(sha256).file_stem()
        );
    }

    /// A removal that selects the dangling images (or the others) removes
    /// only an image that is still one: a name or an image built on it, given
    /// or taken after it was read, changes the answer.
    #[tokio::test]
    async fn an_image_is_deleted_only_if_it_is_still_dangling_or_not() {
        let db = Database::open_in_memory().await.unwrap();
        for id in ["abc123", "abd456"] {
            db.insert_image(&image(id)).await.unwrap();
        }
        let tag = ImageTag {
            repository: "localhost/a".into(),
            tag: "1".into(),
            image_id: "abc123".into(),
        };
        db.insert_image_tag(&tag).await.unwrap();
        // named: not dangling
        assert!(!db.delete_image_if_dangling("abc123", true).await.unwrap());
        // an image built on an unnamed one: not dangling
        db.build_cache_put("abd456", "k", "abc123").await.unwrap();
        assert!(!db.delete_image_if_dangling("abd456", true).await.unwrap());
        db.delete_image_tag("localhost/a", "1").await.unwrap();
        // untagged since it was read: not what `dangling=false` selects
        assert!(!db.delete_image_if_dangling("abc123", false).await.unwrap());
        assert!(db.delete_image_if_dangling("abc123", true).await.unwrap());
        assert!(db.get_image("abc123").await.is_err());
    }

    /// The images an id begins are found by their id, or the hexadecimal part
    /// of their manifest or configuration digest, whatever the algorithm,
    /// and by ranges of indexes: the scan of the table is not in the plan.
    #[tokio::test]
    async fn images_are_found_by_the_prefix_of_their_id_or_digests() {
        let db = Database::open_in_memory().await.unwrap();
        let a = image("abc123");
        let b = image("abd456");
        let sha512 = Digest::of(Algorithm::Sha512, b"m");
        let c = ImageRecord {
            id: sha512.hex(),
            manifest_digest: sha512,
            config_digest: Digest::of(Algorithm::Sha512, b"c"),
            created_at: "now".into(),
            ..Default::default()
        };
        for i in [&a, &b, &c] {
            db.insert_image(i).await.unwrap();
        }
        let ids = |v: Vec<ImageRecord>| v.into_iter().map(|i| i.id).collect::<Vec<_>>();
        assert_eq!(ids(db.images_by_prefix("abc").await.unwrap()), ["abc123"]);
        assert_eq!(db.images_by_prefix("ab").await.unwrap().len(), 2);
        assert_eq!(db.images_by_prefix("abc1234").await.unwrap().len(), 0);
        for hex in [a.manifest_digest.hex(), a.config_digest.hex()] {
            assert_eq!(
                ids(db.images_by_prefix(&hex[..12]).await.unwrap()),
                ["abc123"]
            );
        }
        let cfg = c.config_digest.hex();
        assert_eq!(ids(db.images_by_prefix(&cfg[..20]).await.unwrap()), [c.id]);
    }

    /// The indexes of the queries are made at every open, also of a database
    /// of the current version that lacks them, and the repeated ones go: the
    /// real statements are searched, never scanned.
    #[tokio::test]
    async fn the_indexes_are_made_for_a_database_of_the_current_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        db.call(|c| {
            c.execute_batch(
                "DROP INDEX idx_images_config_digest;
                 DROP INDEX idx_layers_blob;
                 DROP INDEX idx_secret_users_container;
                 CREATE INDEX idx_images_manifest_digest ON images(manifest_digest);
                 CREATE INDEX idx_containers_name ON containers(name);
                 CREATE INDEX idx_networks_name ON networks(name);",
            )?;
            Ok(())
        })
        .await
        .unwrap();
        db.close().await.unwrap();
        let db = Database::open(&path).await.unwrap();
        let plans = db
            .call(|c| {
                let mut out = Vec::new();
                for (sql, n) in [
                    (IMAGES_BY_PREFIX, 6),
                    ("DELETE FROM secret_users WHERE container_id = ?1", 1),
                    (
                        "SELECT 1 FROM blob_sources WHERE NOT EXISTS
                         (SELECT 1 FROM layers WHERE blob = blob_sources.digest AND id != ?1)",
                        1,
                    ),
                ] {
                    let params = vec!["x"; n];
                    let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                    let details = stmt
                        .query_map(rusqlite::params_from_iter(params), |r| {
                            r.get::<_, String>(3)
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    out.push(details.join("\n"));
                }
                let names: Vec<String> = c
                    .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                out.push(names.join(" "));
                Ok(out)
            })
            .await
            .unwrap();
        for (plan, index) in plans
            .iter()
            .zip(["idx_images_config_digest", "", "idx_layers_blob"])
        {
            assert!(!plan.contains("SCAN images"), "{plan}");
            assert!(plan.contains(index), "{index}: {plan}");
        }
        assert!(
            plans[1].contains("idx_secret_users_container"),
            "{}",
            plans[1]
        );
        for gone in [
            "idx_images_manifest_digest",
            "idx_containers_name",
            "idx_networks_name",
        ] {
            assert!(!plans[3].contains(gone), "{gone}");
        }
    }

    /// An image a container uses is not removed, nor anything of it.
    #[tokio::test]
    async fn a_refused_image_removal_keeps_its_records() {
        let db = Database::open_in_memory().await.unwrap();
        db.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: m_digest(),
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        db.set_pulled_image(&m_digest(), "example.com/a:1", b"sigs".to_vec())
            .await
            .unwrap();
        db.insert_container(&ContainerRecord {
            id: "c1".into(),
            name: Some("c1".into()),
            image_id: "img".into(),
            config: "{}".into(),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(db.delete_image("img").await.is_err());
        assert_eq!(db.pulled_image(&m_digest()).await.unwrap().len(), 1);
        assert!(db.get_image("img").await.is_ok());
    }

    /// An image keeps every name it had, the last one given first, also a
    /// name that moved to another image; the history goes with the image.
    #[tokio::test]
    async fn the_names_an_image_had_are_kept() {
        let db = Database::open_in_memory().await.unwrap();
        for id in ["old", "new"] {
            db.insert_image(&ImageRecord {
                id: id.into(),
                manifest_digest: Digest::of(Algorithm::Sha256, format!("m{id}").as_bytes()),
                config_digest: Digest::of(Algorithm::Sha256, format!("c{id}").as_bytes()),
                created_at: "now".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        let tag = |repo: &str, tag: &str, id: &str| ImageTag {
            repository: repo.into(),
            tag: tag.into(),
            image_id: id.into(),
        };
        let names = |tags: Vec<ImageTag>| -> Vec<String> {
            tags.into_iter()
                .map(|t| format!("{}:{}", t.repository, t.tag))
                .collect()
        };
        db.insert_image_tag(&tag("a", "1", "old")).await.unwrap();
        db.insert_image_tag(&tag("b", "1", "old")).await.unwrap();
        // (given again: it is the last one given)
        db.insert_image_tag(&tag("a", "1", "old")).await.unwrap();
        assert_eq!(
            names(db.get_name_history("old").await.unwrap()),
            ["a:1", "b:1"]
        );
        // a:1 moves to the new image: the old one keeps it in its history
        db.insert_image_tag(&tag("a", "1", "new")).await.unwrap();
        assert_eq!(names(db.get_tags_for_image("old").await.unwrap()), ["b:1"]);
        assert_eq!(
            names(db.get_name_history("old").await.unwrap()),
            ["a:1", "b:1"]
        );
        assert_eq!(names(db.get_name_history("new").await.unwrap()), ["a:1"]);
        db.delete_image_tag("b", "1").await.unwrap();
        db.delete_image("old").await.unwrap();
        assert!(db.get_name_history("old").await.unwrap().is_empty());
    }

    /// A setting of the store is the value it was first given.
    #[tokio::test]
    async fn a_store_setting_keeps_its_first_value() {
        let db = Database::open_in_memory().await.unwrap();
        assert_eq!(
            db.store_setting("runroot", "/run/a").await.unwrap(),
            "/run/a"
        );
        assert_eq!(
            db.store_setting("runroot", "/run/b").await.unwrap(),
            "/run/a"
        );
    }

    /// The collection forgets a kept index that lists no image of the store,
    /// and keeps one that lists an image or a pull in progress, itself or
    /// through another index.
    #[tokio::test]
    async fn the_indexes_that_list_no_image_are_forgotten() {
        let db = Database::open_in_memory().await.unwrap();
        let image = image("a");
        db.insert_image(&image).await.unwrap();
        let sha = |s: &str| Digest::of(Algorithm::Sha256, s.as_bytes());
        let lists = |d: &Digest| format!(r#"{{"manifests":[{{"digest":"{d}"}}]}}"#);
        let (inner, outer, gone) = (sha("inner"), sha("outer"), sha("gone"));
        db.set_index(&inner, &lists(&image.manifest_digest))
            .await
            .unwrap();
        db.set_index(&outer, &lists(&inner)).await.unwrap();
        db.set_index(&gone, &lists(&sha("other"))).await.unwrap();
        let staged = sha("staged");
        db.set_index(&sha("of a pull"), &lists(&staged))
            .await
            .unwrap();
        assert_eq!(db.forget_unlisted_indexes(vec![staged]).await.unwrap(), 1);
        assert!(db.index(&inner).await.unwrap().is_some());
        assert!(db.index(&outer).await.unwrap().is_some());
        assert!(db.index(&sha("of a pull")).await.unwrap().is_some());
        assert!(db.index(&gone).await.unwrap().is_none());
    }

    /// The manifest and the configuration of an image, and a kept index,
    /// are found by their digests.
    #[tokio::test]
    async fn the_metadata_of_an_image_is_found_by_its_digests() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("db.sqlite")).await.unwrap();
        let image = image("s");
        db.insert_image(&ImageRecord {
            manifest: "manifest s".into(),
            config: "config s".into(),
            ..image.clone()
        })
        .await
        .unwrap();
        let index = Digest::of(Algorithm::Sha256, b"s");
        db.set_index(&index, "an index").await.unwrap();
        let db = &db;
        let found =
            |d: Digest| async move { db.image_metadata(&[d]).await.unwrap().pop().unwrap() };
        assert_eq!(found(image.manifest_digest).await.unwrap(), "manifest s");
        assert_eq!(found(image.config_digest).await.unwrap(), "config s");
        assert_eq!(found(index).await.unwrap(), "an index");
        assert_eq!(found(Digest::of(Algorithm::Sha256, b"p")).await, None);
    }
}
