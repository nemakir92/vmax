//! Provider and Git keys, encrypted under each organisation's data key.
//!
//! The data key is made on first use and stored wrapped by the master key. Keys saved before data
//! keys existed (under the master key) still open, and [`rewrap_all`] moves them across at start-up.

use super::crypto::{DataKey, Vault};
use super::db::{Db, OrgScope};
use anyhow::{anyhow, Result};

/// Stored rows: 0 = under the master key, 1 = under the organisation's data key.
const WRAP_DATA_KEY: i32 = 1;

/// The organisation's data key, made if it has none.
pub fn data_key(db: &Db, vault: &Vault, org: &OrgScope) -> Result<DataKey> {
    if let Some((n, c)) = db.org_dek(org)? {
        return vault.open_data_key(org.id(), &n, &c);
    }
    let (n, c, k) = vault.new_data_key(org.id())?;
    if db.set_org_dek(org, &n, &c)? {
        return Ok(k);
    }
    // Another server made one first: use that.
    let (n, c) = db
        .org_dek(org)?
        .ok_or_else(|| anyhow!("the organisation's data key is missing"))?;
    vault.open_data_key(org.id(), &n, &c)
}

/// Encrypts and stores a key. `owner` 0 is the organisation; `hint` is what people see.
pub fn store(
    db: &Db,
    vault: &Vault,
    org: &OrgScope,
    owner: i64,
    provider: &str,
    secret: &str,
    hint: &str,
) -> Result<()> {
    let (n, c) = data_key(db, vault, org)?.seal(owner, provider, secret)?;
    db.put_key(org, owner, provider, &n, &c, WRAP_DATA_KEY, hint)
}

/// A stored key, decrypted (None when there is none).
pub fn load(
    db: &Db,
    vault: &Vault,
    org: &OrgScope,
    owner: i64,
    provider: &str,
) -> Result<Option<String>> {
    match db.key(org, owner, provider)? {
        None => Ok(None),
        Some(k) if k.wrap == 0 => vault
            .open_secret(owner, provider, &k.nonce, &k.ct)
            .map(Some),
        Some(k) => data_key(db, vault, org)?
            .open(owner, provider, &k.nonce, &k.ct)
            .map(Some),
    }
}

/// Moves every key still under the master key to its organisation's data key. Returns how many
/// moved. Safe to run while the server works and on several servers at once: a key changed in
/// the meantime is left for the next run.
pub fn rewrap_all(db: &Db, vault: &Vault) -> Result<usize> {
    let mut moved = 0;
    for o in db.orgs()? {
        let Some(org) = db.org_by_slug(&o.slug)? else {
            continue;
        };
        let keys = db.unwrapped_keys(&org)?;
        if keys.is_empty() {
            continue;
        }
        let dk = data_key(db, vault, &org)?;
        for (owner, provider, k) in keys {
            let secret = vault.open_secret(owner, &provider, &k.nonce, &k.ct)?;
            let (n, c) = dk.seal(owner, &provider, &secret)?;
            if db.rewrap_key(&org, owner, &provider, &k.nonce, &n, &c, WRAP_DATA_KEY)? {
                moved += 1;
            }
        }
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::{sqlite::Sqlite, Store};

    #[test]
    fn keys_move_to_data_keys_and_stay_in_their_organisation() {
        let d = tempfile::tempdir().unwrap();
        let vault = Vault::open(d.path()).unwrap();
        let db = Sqlite::open(&d.path().join("t.db")).unwrap();
        let a = db.home_org().unwrap();
        let b = db.create_org("Beta", "beta").unwrap();

        // A key stored the old way (under the master key) still opens.
        let (n, c) = vault.seal(0, "anthropic", "sk-old-key").unwrap();
        db.put_key(&a, 0, "anthropic", &n, &c, 0, "…-key").unwrap();
        assert_eq!(
            load(&db, &vault, &a, 0, "anthropic").unwrap().as_deref(),
            Some("sk-old-key")
        );

        // Re-wrapping moves it under the organisation's data key, once.
        assert_eq!(rewrap_all(&db, &vault).unwrap(), 1);
        assert_eq!(rewrap_all(&db, &vault).unwrap(), 0);
        let k = db.key(&a, 0, "anthropic").unwrap().unwrap();
        assert_eq!(k.wrap, WRAP_DATA_KEY);
        assert_ne!(k.ct, c);
        assert_eq!(
            load(&db, &vault, &a, 0, "anthropic").unwrap().as_deref(),
            Some("sk-old-key")
        );

        // New keys use the data key; each organisation has its own.
        store(&db, &vault, &b, 7, "openai", "sk-beta", "…beta").unwrap();
        assert_eq!(
            load(&db, &vault, &b, 7, "openai").unwrap().as_deref(),
            Some("sk-beta")
        );
        assert_ne!(db.org_dek(&a).unwrap(), db.org_dek(&b).unwrap());

        // A ciphertext copied into the other organisation's rows doesn't open there.
        db.put_key(&b, 0, "anthropic", &k.nonce, &k.ct, k.wrap, "copied")
            .unwrap();
        assert!(load(&db, &vault, &b, 0, "anthropic").is_err());
        assert!(load(&db, &vault, &b, 0, "missing").unwrap().is_none());
    }
}
