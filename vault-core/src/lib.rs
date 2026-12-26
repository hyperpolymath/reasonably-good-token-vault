// SPDX-License-Identifier: MPL-2.0
//! RGTV core. No network, no files: only the rules a vault must keep.
//!
//! * A secret leaves at one place, [`Vault::with_secret`], and every attempt is recorded.
//! * An agent holds a [`Lease`], never the secret. A lease lives at most [`MAX_TTL`].
//! * Each use shows a new UUIDv8. It works once and says nothing about the lease.
//! * Each use is signed by the machine's own P-256 key, so a copied lease is no use elsewhere.
//! * Read-only and read-write are different stored credentials and different types.
//! * If the owner stops signing heartbeats, the vault wipes its keys and stays shut.
//!
//! A read-only lease cannot ask to write. This does not compile:
//! ```compile_fail
//! fn f(l: &mut vault_core::Lease<vault_core::ReadOnly>, k: &p256::ecdsa::SigningKey) {
//!     l.present_write(k, b"delete");
//! }
//! ```
//! The same call on a read-write lease does:
//! ```
//! fn f(l: &mut vault_core::Lease<vault_core::ReadWrite>, k: &p256::ecdsa::SigningKey) {
//!     l.present_write(k, b"delete");
//! }
//! ```
#![forbid(unsafe_code)]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::marker::PhantomData;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

/// No lease may live longer than three minutes.
pub const MAX_TTL: Duration = Duration::from_secs(180);
/// How many handles ahead the vault will accept, so a lost request does not strand an agent.
const WINDOW: u64 = 8;

/// A clock that must never run backwards, and must keep counting while the machine sleeps.
pub trait Clock {
    fn now(&self) -> Duration;
}

/// A secret value. It is wiped on drop and cannot be printed, copied or compared.
pub struct Secret(Zeroizing<Vec<u8>>);
impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Token,
    ApiKey,
    Password,
    SshKey,
    Certificate,
    Other,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    ReadWrite,
}
/// Where a credential belongs. Every account in every organisation has its own.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot {
    pub org: String,
    pub account: String,
    pub name: String,
    pub kind: Kind,
}

mod sealed {
    pub trait Sealed {}
}
pub trait Scope: sealed::Sealed {
    const ACCESS: Access;
}
#[derive(Debug)]
pub struct ReadOnly;
#[derive(Debug)]
pub struct ReadWrite;
impl sealed::Sealed for ReadOnly {}
impl sealed::Sealed for ReadWrite {}
impl Scope for ReadOnly {
    const ACCESS: Access = Access::Read;
}
impl Scope for ReadWrite {
    const ACCESS: Access = Access::ReadWrite;
}

/// The next handle: a UUIDv8 whose 122 free bits come from HMAC-SHA-256.
fn handle(key: &[u8; 32], counter: u64) -> Uuid {
    // HMAC pads a short key with zeros to 64 bytes. Doing it here leaves no error to handle.
    let mut block = Zeroizing::new([0u8; 64]);
    block[..32].copy_from_slice(key);
    let mut mac = <Hmac<Sha256> as KeyInit>::new((&*block).into());
    mac.update(b"rgtv/handle/v1");
    mac.update(&counter.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let mut half = [0u8; 16];
    half.copy_from_slice(&out[..16]);
    Uuid::new_v8(half)
}

fn signed_bytes(handle: &Uuid, write: bool, op: &[u8]) -> Vec<u8> {
    let mut m = b"rgtv/present/v1".to_vec();
    m.extend_from_slice(handle.as_bytes());
    m.push(u8::from(write));
    m.extend_from_slice(op);
    m
}

/// What the owner's hardware key signs to say "I am still here".
pub fn heartbeat_bytes(beat: u64) -> Vec<u8> {
    [b"rgtv/heartbeat/v1".as_slice(), &beat.to_be_bytes()].concat()
}

/// One use of a lease, as it goes over the wire.
#[derive(Clone, Debug)]
pub struct Presentation {
    pub handle: Uuid,
    pub write: bool,
    pub op: Vec<u8>,
    pub signature: Signature,
}

/// What an agent holds. It is not the secret and cannot be turned into it.
pub struct Lease<S: Scope> {
    key: Zeroizing<[u8; 32]>,
    next: u64,
    scope: PhantomData<S>,
}
impl<S: Scope> Lease<S> {
    fn present(&mut self, machine: &SigningKey, write: bool, op: &[u8]) -> Presentation {
        let h = handle(&self.key, self.next);
        self.next += 1;
        Presentation {
            handle: h,
            write,
            op: op.to_vec(),
            signature: machine.sign(&signed_bytes(&h, write, op)),
        }
    }
    pub fn present_read(&mut self, machine: &SigningKey, op: &[u8]) -> Presentation {
        self.present(machine, false, op)
    }
}
impl Lease<ReadWrite> {
    pub fn present_write(&mut self, machine: &SigningKey, op: &[u8]) -> Presentation {
        self.present(machine, true, op)
    }
}

/// The caller learns only this much. The audit log holds the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused,
    Collapsed,
}

/// One line of the audit log. Each line's hash covers the line before it.
#[derive(Clone, Debug)]
pub struct Entry {
    pub at: Duration,
    pub event: String,
    pub hash: [u8; 32],
}
fn chain(previous: &[u8; 32], at: Duration, event: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(previous);
    h.update(at.as_nanos().to_be_bytes());
    h.update(event.as_bytes());
    h.finalize().into()
}
/// True if no line has been changed, removed from the middle, or reordered.
pub fn audit_intact(log: &[Entry]) -> bool {
    let mut previous = [0u8; 32];
    log.iter().all(|e| {
        let ok = chain(&previous, e.at, &e.event) == e.hash;
        previous = e.hash;
        ok
    })
}

struct Sealed {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}
struct Live {
    agent: String,
    slot: Slot,
    access: Access,
    machine: VerifyingKey,
    key: Zeroizing<[u8; 32]>,
    next: u64,
    expires: Duration,
}

pub struct Vault<C: Clock> {
    clock: C,
    owner: VerifyingKey,
    ttl: Duration,
    lever: Duration,
    last_beat: (u64, Duration),
    master: Option<Zeroizing<[u8; 32]>>,
    store: BTreeMap<(Slot, Access), Sealed>,
    allowed: BTreeSet<(String, Slot, Access)>,
    leases: HashMap<u64, Live>,
    handles: HashMap<Uuid, (u64, u64)>,
    issued: u64,
    log: Vec<Entry>,
}

/// Names the exact place a ciphertext belongs, so it cannot be moved to another.
fn place(slot: &Slot, access: Access) -> Vec<u8> {
    let mut out = b"rgtv/slot/v1".to_vec();
    for part in [&slot.org, &slot.account, &slot.name] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out.push(slot.kind as u8);
    out.push(access as u8);
    out
}

impl<C: Clock> Vault<C> {
    /// `master` should come from the owner's hardware key. `lever` is the longest silence allowed.
    pub fn open(
        master: Zeroizing<[u8; 32]>,
        owner: VerifyingKey,
        ttl: Duration,
        lever: Duration,
        clock: C,
    ) -> Self {
        let now = clock.now();
        Self {
            clock,
            owner,
            ttl: ttl.min(MAX_TTL),
            lever,
            last_beat: (0, now),
            master: Some(master),
            store: BTreeMap::new(),
            allowed: BTreeSet::new(),
            leases: HashMap::new(),
            handles: HashMap::new(),
            issued: 0,
            log: Vec::new(),
        }
    }

    fn note(&mut self, event: String) {
        let at = self.clock.now();
        let previous = self.log.last().map_or([0; 32], |e| e.hash);
        let hash = chain(&previous, at, &event);
        self.log.push(Entry { at, event, hash });
    }
    pub fn log(&self) -> &[Entry] {
        &self.log
    }

    /// Pull the lever: wipe the master key, every lease and every stored credential.
    pub fn collapse(&mut self, why: &str) {
        if self.master.take().is_some() {
            self.leases.clear();
            self.handles.clear();
            self.store.clear();
            self.allowed.clear();
            self.note(format!("collapsed: {why}"));
        }
    }
    /// Every call comes through here first: check the lever, then drop what has expired.
    pub fn tick(&mut self) -> Result<Duration, Error> {
        let now = self.clock.now();
        if self.master.is_some() && now.saturating_sub(self.last_beat.1) >= self.lever {
            self.collapse("no heartbeat");
        }
        if self.master.is_none() {
            return Err(Error::Collapsed);
        }
        self.leases.retain(|_, l| now < l.expires);
        let leases = &self.leases;
        self.handles.retain(|_, (id, _)| leases.contains_key(id));
        Ok(now)
    }
    pub fn is_open(&mut self) -> bool {
        self.tick().is_ok()
    }
    pub fn live_leases(&self) -> usize {
        self.leases.len()
    }

    /// Only the owner's key can hold the lever, and an old heartbeat cannot be played back.
    pub fn heartbeat(&mut self, beat: u64, signature: &Signature) -> Result<(), Error> {
        let now = self.tick()?;
        let fresh = beat > self.last_beat.0;
        if !fresh
            || self
                .owner
                .verify(&heartbeat_bytes(beat), signature)
                .is_err()
        {
            self.note("heartbeat refused".into());
            return Err(Error::Refused);
        }
        self.last_beat = (beat, now);
        Ok(())
    }

    pub fn put(&mut self, slot: Slot, access: Access, secret: Secret) -> Result<(), Error> {
        self.tick()?;
        let master = self.master.as_ref().ok_or(Error::Collapsed)?;
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = XChaCha20Poly1305::new((&**master).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &secret.0,
                    aad: &place(&slot, access),
                },
            )
            .map_err(|_| Error::Refused)?;
        self.note(format!("stored {slot:?} {access:?}"));
        self.store
            .insert((slot, access), Sealed { nonce, ciphertext });
        Ok(())
    }

    pub fn allow(&mut self, agent: &str, slot: &Slot, access: Access) {
        self.allowed.insert((agent.into(), slot.clone(), access));
        self.note(format!("allowed {agent} {slot:?} {access:?}"));
    }
    /// Take everything away from one agent, at once.
    pub fn revoke(&mut self, agent: &str) {
        self.allowed.retain(|(a, _, _)| a != agent);
        self.leases.retain(|_, l| l.agent != agent);
        let leases = &self.leases;
        self.handles.retain(|_, (id, _)| leases.contains_key(id));
        self.note(format!("revoked {agent}"));
    }

    /// A new key for one agent, on one machine, for one account, at one level of access.
    pub fn issue<S: Scope>(
        &mut self,
        agent: &str,
        slot: &Slot,
        machine: VerifyingKey,
    ) -> Result<Lease<S>, Error> {
        let now = self.tick()?;
        let access = S::ACCESS;
        let permitted = self
            .allowed
            .contains(&(agent.to_string(), slot.clone(), access));
        if !permitted || !self.store.contains_key(&(slot.clone(), access)) {
            self.note(format!("lease refused {agent} {slot:?} {access:?}"));
            return Err(Error::Refused);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        self.issued += 1;
        let id = self.issued;
        for n in 0..WINDOW {
            self.handles.insert(handle(&key, n), (id, n));
        }
        self.leases.insert(
            id,
            Live {
                agent: agent.into(),
                slot: slot.clone(),
                access,
                machine,
                key: key.clone(),
                next: 0,
                expires: now + self.ttl,
            },
        );
        self.note(format!("lease {id} {agent} {slot:?} {access:?}"));
        Ok(Lease {
            key,
            next: 0,
            scope: PhantomData,
        })
    }

    /// The only way out. `use_it` runs inside the vault and should return a result, not the secret.
    pub fn with_secret<R>(
        &mut self,
        p: &Presentation,
        use_it: impl FnOnce(&Slot, &[u8], &[u8]) -> R,
    ) -> Result<R, Error> {
        self.tick()?;
        let Some(&(id, n)) = self.handles.get(&p.handle) else {
            self.note("use refused: unknown, expired or already used handle".into());
            return Err(Error::Refused);
        };
        let live = self.leases.get(&id).ok_or(Error::Refused)?;
        let who = format!("lease {id} {}", live.agent);
        if live
            .machine
            .verify(&signed_bytes(&p.handle, p.write, &p.op), &p.signature)
            .is_err()
        {
            self.note(format!(
                "ALERT use refused: wrong machine or altered request, {who}"
            ));
            return Err(Error::Refused);
        }
        if p.write && live.access != Access::ReadWrite {
            self.note(format!(
                "ALERT use refused: write on a read-only lease, {who}"
            ));
            return Err(Error::Refused);
        }
        let (slot, access) = (live.slot.clone(), live.access);
        let sealed = self
            .store
            .get(&(slot.clone(), access))
            .ok_or(Error::Refused)?;
        let master = self.master.as_ref().ok_or(Error::Collapsed)?;
        let opened = XChaCha20Poly1305::new((&**master).into()).decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: &sealed.ciphertext,
                aad: &place(&slot, access),
            },
        );
        let Ok(plain) = opened.map(Zeroizing::new) else {
            self.note(format!("ALERT stored credential damaged or moved, {who}"));
            return Err(Error::Refused);
        };
        // Spend this handle and any it skipped, then open the window again.
        let live = self.leases.get_mut(&id).ok_or(Error::Refused)?;
        for k in live.next..=n {
            self.handles.remove(&handle(&live.key, k));
        }
        for k in (live.next + WINDOW)..=(n + WINDOW) {
            self.handles.insert(handle(&live.key, k), (id, k));
        }
        live.next = n + 1;
        self.note(format!("used {slot:?} {access:?} write={} {who}", p.write));
        Ok(use_it(&slot, &p.op, &plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The padded key must give standard HMAC-SHA-256, not something of our own.
    #[test]
    fn the_handle_is_standard_hmac() {
        let key = [9u8; 32];
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        mac.update(b"rgtv/handle/v1");
        mac.update(&5u64.to_be_bytes());
        let mut half = [0u8; 16];
        half.copy_from_slice(&mac.finalize().into_bytes()[..16]);
        assert_eq!(handle(&key, 5), Uuid::new_v8(half));
    }

    struct Still;
    impl Clock for Still {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
    }

    /// Someone who can edit the store swaps one account's ciphertext into another's place.
    #[test]
    fn a_stored_credential_cannot_be_moved_to_another_account() {
        let (owner, machine) = (
            SigningKey::random(&mut OsRng),
            SigningKey::random(&mut OsRng),
        );
        let hour = Duration::from_secs(3600);
        let key = Zeroizing::new([3u8; 32]);
        let mut v = Vault::open(key, *owner.verifying_key(), hour, hour, Still);
        let slot = |a: &str| Slot {
            org: "o".into(),
            account: a.into(),
            name: "n".into(),
            kind: Kind::Password,
        };
        for a in ["mine", "theirs"] {
            v.put(slot(a), Access::Read, Secret::new(a.into())).unwrap();
        }
        v.allow("agent", &slot("mine"), Access::Read);
        let moved = v.store.remove(&(slot("theirs"), Access::Read)).unwrap();
        v.store.insert((slot("mine"), Access::Read), moved);
        let mut l = v
            .issue::<ReadOnly>("agent", &slot("mine"), *machine.verifying_key())
            .unwrap();
        let p = l.present_read(&machine, b"get");
        assert_eq!(v.with_secret(&p, |_, _, _| ()), Err(Error::Refused));
        assert!(v.log().last().unwrap().event.contains("damaged or moved"));
    }
}
