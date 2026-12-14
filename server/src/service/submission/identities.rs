use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};

use super::address;
use super::changes::{self, ChangeLog, KIND_CREATED, KIND_DESTROYED, KIND_UPDATED, TYPE_IDENTITY};
use super::{Manager, go_json, publish_state};
use crate::database;
use crate::model::{GoTime, IDENTITY_ALIAS, IDENTITY_PRIMARY, IDENTITY_PROVIDER, Identity};
use crate::service::upstream;

/// Identity errors.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("identity not found")]
    NotFound,
    #[error("identity is managed by the upstream")]
    Managed,
    #[error("invalid identity address")]
    Invalid,
    #[error("address not covered by an identity")]
    NotAllowed,
    #[error("account not found")]
    AccountNotFound,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Database(#[from] database::Error),
}

/// A JMAP EmailAddress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: String,
}

/// Creates or changes an identity. `None` fields are left as they are; an
/// empty list clears reply-to or bcc.
#[derive(Debug, Clone, Default)]
pub struct IdentityInput {
    pub email: Option<String>,
    pub name: Option<String>,
    pub reply_to: Option<Vec<Address>>,
    pub bcc: Option<Vec<Address>>,
    pub text_signature: Option<String>,
    pub html_signature: Option<String>,
}

/// How long a provider may take to list its identities.
const SOURCE_TIMEOUT: Duration = Duration::from_secs(30);

/// Stores the identities of upstream accounts in gateway.sqlite.
pub struct Identities {
    db: SqlitePool,
    log: ChangeLog,
    /// Finds the account's upstream when it lists identities itself, and
    /// pushes Identity state changes.
    mgr: Arc<dyn Manager>,
}

const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Base32 (RFC 4648 bit order) in lower case, without padding.
fn base32_lower(b: &[u8]) -> String {
    let mut out = String::with_capacity((b.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &byte in b {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ID_ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ID_ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// prefix + 20 random base32 characters (100 bits).
pub(super) fn new_id(prefix: &str) -> String {
    let mut b = [0u8; 13];
    // The OS generator does not fail on supported platforms.
    let _ = getrandom::fill(&mut b);
    let mut s = base32_lower(&b);
    s.truncate(20);
    format!("{prefix}{s}")
}

/// The JMAP id of a provider identity: stable for the (account, provider key)
/// pair and unique across accounts, since Identity ids are unique in the
/// gateway database while the provider's key (Gmail: derived from the
/// address) is not.
fn provider_identity_id(account_id: &str, key: &str) -> String {
    let sum = Sha256::digest(format!("{account_id}/{key}").as_bytes());
    let mut s = base32_lower(&sum);
    s.truncate(20);
    format!("i{s}")
}

pub(super) fn text(o: &Option<String>) -> &str {
    o.as_deref().unwrap_or_default()
}

fn new_row(account_id: &str, source: &str, email: &str, public_id: String) -> Identity {
    Identity {
        id: 0,
        public_id,
        account_id: account_id.to_owned(),
        source: source.to_owned(),
        provider_key: Some(String::new()),
        email: email.to_owned(),
        name: Some(String::new()),
        reply_to: Some(String::new()),
        bcc: Some(String::new()),
        text_signature: Some(String::new()),
        html_signature: Some(String::new()),
        created_at: None,
        updated_at: None,
    }
}

/// Inserts a new row or writes every column of an existing one (GORM Save).
async fn save(tx: &mut SqliteConnection, row: &mut Identity) -> Result<(), sqlx::Error> {
    let now = GoTime::now();
    row.updated_at = Some(now);
    if row.id == 0 {
        row.created_at = Some(now);
        row.id = sqlx::query_scalar(
            "INSERT INTO identities (public_id, account_id, source, provider_key, email, name, \
             reply_to, bcc, text_signature, html_signature, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&row.public_id)
        .bind(&row.account_id)
        .bind(&row.source)
        .bind(text(&row.provider_key))
        .bind(&row.email)
        .bind(text(&row.name))
        .bind(text(&row.reply_to))
        .bind(text(&row.bcc))
        .bind(text(&row.text_signature))
        .bind(text(&row.html_signature))
        .bind(row.created_at)
        .bind(row.updated_at)
        .fetch_one(tx)
        .await?;
        return Ok(());
    }
    sqlx::query(
        "UPDATE identities SET public_id = ?, account_id = ?, source = ?, provider_key = ?, \
         email = ?, name = ?, reply_to = ?, bcc = ?, text_signature = ?, html_signature = ?, \
         created_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&row.public_id)
    .bind(&row.account_id)
    .bind(&row.source)
    .bind(text(&row.provider_key))
    .bind(&row.email)
    .bind(text(&row.name))
    .bind(text(&row.reply_to))
    .bind(text(&row.bcc))
    .bind(text(&row.text_signature))
    .bind(text(&row.html_signature))
    .bind(row.created_at)
    .bind(row.updated_at)
    .bind(row.id)
    .execute(tx)
    .await?;
    Ok(())
}

async fn delete(tx: &mut SqliteConnection, row: &Identity) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM identities WHERE id = ?")
        .bind(row.id)
        .execute(tx)
        .await?;
    Ok(())
}

impl Identities {
    pub(super) fn new(db: SqlitePool, mgr: Arc<dyn Manager>) -> Self {
        Self {
            log: ChangeLog::new(db.clone()),
            db,
            mgr,
        }
    }

    /// The upstream's (public id, address).
    async fn upstream(&self, account_id: &str) -> Result<(String, String), IdentityError> {
        sqlx::query_as(
            "SELECT public_id, email FROM upstreams WHERE public_id = ? ORDER BY id LIMIT 1",
        )
        .bind(account_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(IdentityError::AccountNotFound)
    }

    /// Returns the account's identities, primary first, creating the primary
    /// identity on first use and following changes of the upstream's address.
    pub async fn list(&self, account_id: &str) -> Result<Vec<Identity>, IdentityError> {
        let (public_id, email) = self.upstream(account_id).await?;
        let (up, _) = self.mgr.lookup(account_id);
        match up.as_deref().and_then(|u| u.as_identity_source()) {
            Some(src) => {
                // The upstream knows its own identities (its own address
                // among them). On failure the stored ones stay.
                match tokio::time::timeout(SOURCE_TIMEOUT, src.identities()).await {
                    Ok(Ok(list)) => {
                        if let Err(e) = self.sync_source(account_id, &list).await {
                            tracing::warn!(account = %account_id, err = %e, "upstream identities");
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(account = %account_id, err = %e, "upstream identities");
                    }
                    Err(_) => {
                        tracing::warn!(account = %account_id, err = "timeout", "upstream identities");
                    }
                }
            }
            None => self.ensure_primary(&public_id, &email).await?,
        }
        Ok(sqlx::query_as(
            "SELECT * FROM identities WHERE account_id = ? \
             ORDER BY CASE source WHEN 'primary' THEN 0 WHEN 'provider' THEN 1 ELSE 2 END, id",
        )
        .bind(account_id)
        .fetch_all(&self.db)
        .await?)
    }

    async fn ensure_primary(&self, account_id: &str, email: &str) -> Result<(), IdentityError> {
        let p: Option<Identity> = sqlx::query_as(
            "SELECT * FROM identities WHERE account_id = ? AND source = ? ORDER BY id LIMIT 1",
        )
        .bind(account_id)
        .bind(IDENTITY_PRIMARY)
        .fetch_optional(&self.db)
        .await?;
        match p {
            None => {
                let mut p = new_row(
                    account_id,
                    IDENTITY_PRIMARY,
                    &email.to_lowercase(),
                    new_id("i"),
                );
                self.write(account_id, async |tx| {
                    save(tx, &mut p).await?;
                    changes::record(tx, account_id, TYPE_IDENTITY, &p.public_id, KIND_CREATED).await
                })
                .await
            }
            Some(p) if p.email.to_lowercase() != email.to_lowercase() => {
                let addr = email.to_lowercase();
                self.write(account_id, async |tx| {
                    sqlx::query("UPDATE identities SET email = ?, updated_at = ? WHERE id = ?")
                        .bind(&addr)
                        .bind(GoTime::now())
                        .bind(p.id)
                        .execute(&mut *tx)
                        .await?;
                    changes::record(tx, account_id, TYPE_IDENTITY, &p.public_id, KIND_UPDATED).await
                })
                .await
            }
            Some(_) => Ok(()),
        }
    }

    /// Runs f in a write transaction and pushes the new Identity state.
    async fn write<F>(&self, account_id: &str, f: F) -> Result<(), IdentityError>
    where
        F: AsyncFnOnce(&mut SqliteConnection) -> Result<(), sqlx::Error>,
    {
        let mut tx = database::begin_immediate(&self.db).await?;
        f(&mut tx).await?;
        tx.commit().await?;
        publish_state(&self.log, &*self.mgr, account_id, TYPE_IDENTITY).await;
        Ok(())
    }

    /// Returns one identity of the account.
    pub async fn get(&self, account_id: &str, id: &str) -> Result<Identity, IdentityError> {
        sqlx::query_as(
            "SELECT * FROM identities WHERE account_id = ? AND public_id = ? ORDER BY id LIMIT 1",
        )
        .bind(account_id)
        .bind(id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(IdentityError::NotFound)
    }

    /// The account's Identity state.
    pub async fn state(&self, account_id: &str) -> Result<String, IdentityError> {
        Ok(self.log.state(account_id, TYPE_IDENTITY).await?)
    }

    /// Registers an alias. admin_ok lets the admin add any address; through
    /// JMAP (Identity/set) the address must already be covered by an identity.
    pub async fn create(
        &self,
        account_id: &str,
        input: &IdentityInput,
        admin_ok: bool,
    ) -> Result<Identity, IdentityError> {
        let addr = normalize_address(input.email.as_deref().ok_or(IdentityError::Invalid)?)?;
        let list = self.list(account_id).await?;
        if !admin_ok && !covered(&list, &addr) {
            return Err(IdentityError::NotAllowed);
        }
        let mut row = new_row(account_id, IDENTITY_ALIAS, &addr, new_id("i"));
        apply(&mut row, input)?;
        self.write(account_id, async |tx| {
            save(tx, &mut row).await?;
            changes::record(tx, account_id, TYPE_IDENTITY, &row.public_id, KIND_CREATED).await
        })
        .await?;
        Ok(row)
    }

    /// Changes the name, reply-to, bcc and signatures of an identity; the
    /// address of an alias may change too.
    pub async fn update(
        &self,
        account_id: &str,
        id: &str,
        input: &IdentityInput,
    ) -> Result<Identity, IdentityError> {
        let mut row = self.get(account_id, id).await?;
        if let Some(email) = &input.email {
            let addr = normalize_address(email)?;
            if addr != row.email {
                if row.source != IDENTITY_ALIAS {
                    return Err(IdentityError::Managed);
                }
                row.email = addr;
            }
        }
        apply(&mut row, input)?;
        self.write(account_id, async |tx| {
            save(tx, &mut row).await?;
            changes::record(tx, account_id, TYPE_IDENTITY, &row.public_id, KIND_UPDATED).await
        })
        .await?;
        Ok(row)
    }

    /// Removes an alias; the primary and provider identities cannot be deleted.
    pub async fn delete(&self, account_id: &str, id: &str) -> Result<(), IdentityError> {
        let row = self.get(account_id, id).await?;
        if row.source != IDENTITY_ALIAS {
            return Err(IdentityError::Managed);
        }
        self.write(account_id, async |tx| {
            delete(tx, &row).await?;
            changes::record(
                tx,
                account_id,
                TYPE_IDENTITY,
                &row.public_id,
                KIND_DESTROYED,
            )
            .await
        })
        .await
    }

    /// Mirrors the identities an upstream lists itself (Gmail send-as,
    /// [`upstream::IdentitySource`]) into provider rows that keep the
    /// upstream's ids. The provider's name, Reply-To and signature fill a new
    /// row; afterwards the gateway's stored values win, so Identity/set edits
    /// stay (an empty name is filled when the provider has one).
    async fn sync_source(
        &self,
        account_id: &str,
        list: &[upstream::Identity],
    ) -> Result<(), IdentityError> {
        let have: Vec<Identity> =
            sqlx::query_as("SELECT * FROM identities WHERE account_id = ? AND source = ?")
                .bind(account_id)
                .bind(IDENTITY_PROVIDER)
                .fetch_all(&self.db)
                .await?;
        // Rows match by the upstream's key within this account (upsert): the
        // same address can be connected by several accounts, and a provider
        // may list an address twice (differing in case).
        let mut by_id: HashMap<String, Identity> = HashMap::new();
        for row in have {
            let key = match text(&row.provider_key) {
                "" => row.public_id.clone(),
                k => k.to_owned(),
            };
            by_id.insert(key, row);
        }
        let mut changes: Vec<(Identity, &str)> = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        for p in list {
            let Ok(addr) = normalize_address(&p.email) else {
                continue;
            };
            if p.id.is_empty() || seen.contains(&p.id.as_str()) {
                continue;
            }
            seen.push(&p.id);
            match by_id.get(&p.id) {
                None => {
                    let mut row = new_row(
                        account_id,
                        IDENTITY_PROVIDER,
                        &addr,
                        provider_identity_id(account_id, &p.id),
                    );
                    row.provider_key = Some(p.id.clone());
                    let input = IdentityInput {
                        name: Some(p.name.clone()),
                        html_signature: Some(p.html_signature.clone()),
                        reply_to: (!p.reply_to.is_empty()).then(|| {
                            vec![Address {
                                name: None,
                                email: p.reply_to.clone(),
                            }]
                        }),
                        ..IdentityInput::default()
                    };
                    if apply(&mut row, &input).is_err() {
                        continue;
                    }
                    changes.push((row, KIND_CREATED));
                }
                Some(row)
                    if row.email != addr || (text(&row.name).is_empty() && !p.name.is_empty()) =>
                {
                    // An empty name was never chosen: Gmail found none when the
                    // row was made (gateway#2), so a name the provider has now
                    // fills it.
                    let mut row = row.clone();
                    row.email = addr;
                    if text(&row.name).is_empty() {
                        row.name = Some(p.name.clone());
                    }
                    changes.push((row, KIND_UPDATED));
                }
                Some(_) => {}
            }
        }
        for (id, row) in &by_id {
            if !seen.contains(&id.as_str()) {
                changes.push((row.clone(), KIND_DESTROYED));
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.write(account_id, async |tx| {
            for (row, kind) in &mut changes {
                if *kind == KIND_DESTROYED {
                    delete(tx, row).await?;
                } else {
                    save(tx, row).await?;
                }
                changes::record(tx, account_id, TYPE_IDENTITY, &row.public_id, kind).await?;
            }
            Ok(())
        })
        .await
    }
}

/// Checks an identity address: a mailbox, or "*@domain".
pub(super) fn normalize_address(addr: &str) -> Result<String, IdentityError> {
    let addr = addr.trim().to_lowercase();
    let Some((local, domain)) = addr.split_once('@') else {
        return Err(IdentityError::Invalid);
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains(['@', ' ', '<', '>', '"'])
        || addr.len() > 254
    {
        return Err(IdentityError::Invalid);
    }
    if local == "*" {
        address::parse_address(&format!("x@{domain}")).map_err(|_| IdentityError::Invalid)?;
        return Ok(addr);
    }
    match address::parse_address(&addr) {
        Ok(a) if a.to_lowercase() == addr => Ok(addr),
        _ => Err(IdentityError::Invalid),
    }
}

const MAX_SIGNATURE: usize = 64 << 10;

fn encode_addresses(list: &[Address]) -> Result<String, IdentityError> {
    if list.is_empty() {
        return Ok(String::new());
    }
    for a in list {
        address::parse_address(&a.email).map_err(|_| IdentityError::Invalid)?;
    }
    Ok(go_json(&list))
}

fn apply(row: &mut Identity, input: &IdentityInput) -> Result<(), IdentityError> {
    if let Some(name) = &input.name {
        if name.len() > 256 {
            return Err(IdentityError::Invalid);
        }
        row.name = Some(name.clone());
    }
    if let Some(list) = &input.reply_to {
        row.reply_to = Some(encode_addresses(list)?);
    }
    if let Some(list) = &input.bcc {
        row.bcc = Some(encode_addresses(list)?);
    }
    if let Some(sig) = &input.text_signature {
        if sig.len() > MAX_SIGNATURE {
            return Err(IdentityError::Invalid);
        }
        row.text_signature = Some(sig.clone());
    }
    if let Some(sig) = &input.html_signature {
        if sig.len() > MAX_SIGNATURE {
            return Err(IdentityError::Invalid);
        }
        row.html_signature = Some(sig.clone());
    }
    Ok(())
}

/// Reports whether addr is allowed by an identity address (exact, or any
/// local part for "*@domain").
pub(super) fn matches(identity: &str, addr: &str) -> bool {
    let identity = identity.to_lowercase();
    let addr = addr.trim().to_lowercase();
    if let Some(domain) = identity.strip_prefix("*@") {
        return addr.split_once('@').is_some_and(|(_, d)| d == domain);
    }
    identity == addr
}

pub(super) fn covered(list: &[Identity], addr: &str) -> bool {
    list.iter().any(|i| matches(&i.email, addr))
}

/// Reads a stored address list (empty: none).
pub fn decode_addresses(s: &str) -> Vec<Address> {
    if s.is_empty() {
        return Vec::new();
    }
    serde_json::from_str(s).unwrap_or_default()
}
