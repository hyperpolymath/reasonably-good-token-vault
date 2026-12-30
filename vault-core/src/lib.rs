// SPDX-License-Identifier: MPL-2.0
//! RGTV core. No network, no files: only the rules a vault must keep.
//!
//! * A secret leaves at one place, [`Vault::with_secret`], and every attempt is recorded.
//! * An agent holds a [`Lease`], never the secret. A lease lives at most [`MAX_TTL`].
//! * Each use shows a new UUIDv8. It works once and says nothing about the lease.
//! * Each use is signed by the machine's own P-256 key, so a copied lease is no use elsewhere.
//! * Read-only and read-write are different stored credentials and different types.
//! * If the owner stops signing heartbeats, the vault wipes its keys and stays shut.
//! * A heartbeat covers a public random value from [`Drand`], so it cannot be signed in advance.
//! * The last log hash is kept outside by a [`Witness`]. Until it is, no secret is used.
//! * The store is saved only as ciphertext. Only the newest save can be restored, and no agent's
//!   permission comes back with it.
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

use blst::min_sig::{PublicKey, Signature as BeaconSignature};
use blst::BLST_ERROR;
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
/// How old a beacon value may be when a heartbeat signed over it arrives.
pub const PULSE_AGE: Duration = Duration::from_secs(300);
/// The vault's clock may run fast by one part in this many before good heartbeats are refused.
const DRIFT: u32 = 1000;

/// A clock that must never run backwards, and must keep counting while the machine sleeps.
pub trait Clock {
    fn now(&self) -> Duration;
}

/// One published value of a public random beacon. The value is drand's "randomness".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pulse {
    pub round: u64,
    pub value: [u8; 32],
}
/// Wherever beacon signatures come from. The vault trusts nothing here: [`Drand`] checks each one.
///
/// It must answer at once, from signatures already fetched: the lever cannot fall while the vault
/// waits. `None` means not published yet, or out of reach.
pub trait Feed {
    /// The newest round, and its signature.
    fn latest(&self) -> Option<(u64, [u8; 48])>;
    /// The signature of one round.
    fn signature(&self, round: u64) -> Option<[u8; 48]>;
}

/// The public key of drand's "quicknet" beacon, chain hash
/// 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971.
const QUICKNET: [u8; 96] = [
    0x83, 0xcf, 0x0f, 0x28, 0x96, 0xad, 0xee, 0x7e, 0xb8, 0xb5, 0xf0, 0x1f, 0xca, 0xd3, 0x91, 0x22,
    0x12, 0xc4, 0x37, 0xe0, 0x07, 0x3e, 0x91, 0x1f, 0xb9, 0x00, 0x22, 0xd3, 0xe7, 0x60, 0x18, 0x3c,
    0x8c, 0x4b, 0x45, 0x0b, 0x6a, 0x0a, 0x6c, 0x3a, 0xc6, 0xa5, 0x77, 0x6a, 0x2d, 0x10, 0x64, 0x51,
    0x0d, 0x1f, 0xec, 0x75, 0x8c, 0x92, 0x1c, 0xc2, 0x2b, 0x0e, 0x17, 0xe6, 0x3a, 0xaf, 0x4b, 0xcb,
    0x5e, 0xd6, 0x63, 0x04, 0xde, 0x9c, 0xf8, 0x09, 0xbd, 0x27, 0x4c, 0xa7, 0x3b, 0xab, 0x4a, 0xf5,
    0xa6, 0xe9, 0xc7, 0x6a, 0x4b, 0xc0, 0x9e, 0x76, 0xea, 0xe8, 0x99, 0x1e, 0xf5, 0xec, 0xe4, 0x5a,
];
/// The scheme "bls-unchained-g1-rfc9380", which quicknet uses.
const BEACON_DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

/// A drand beacon: its public key, its pace, and a feed. Nobody can know a value before it is
/// published, and nobody but the beacon can make one that passes.
pub struct Drand<F: Feed> {
    key: PublicKey,
    period: Duration,
    feed: F,
}
impl<F: Feed> Drand<F> {
    /// The public beacon: one round every three seconds.
    pub fn quicknet(feed: F) -> Result<Self, Error> {
        Self::new(&QUICKNET, Duration::from_secs(3), feed)
    }
    /// Another beacon of the same scheme. A key that is not a sound one is refused.
    pub fn new(key: &[u8; 96], period: Duration, feed: F) -> Result<Self, Error> {
        let key = PublicKey::key_validate(key).map_err(|_| Error::Refused)?;
        Ok(Self { key, period, feed })
    }
    /// The newest round, if the feed has it and its signature is good.
    pub fn latest(&self) -> Option<Pulse> {
        let (round, signature) = self.feed.latest()?;
        self.check(round, &signature)
    }
    /// One round, if the feed has it and its signature is good.
    pub fn pulse(&self, round: u64) -> Option<Pulse> {
        self.check(round, &self.feed.signature(round)?)
    }
    fn check(&self, round: u64, signature: &[u8; 48]) -> Option<Pulse> {
        let parsed = BeaconSignature::from_bytes(signature).ok()?;
        let message = Sha256::digest(round.to_be_bytes());
        // The first `true` checks that the signature is in the right group. The key was checked
        // when it was given.
        let result = parsed.verify(true, &message, BEACON_DST, &[], &self.key, false);
        (result == BLST_ERROR::BLST_SUCCESS).then(|| Pulse {
            round,
            value: Sha256::digest(signature).into(),
        })
    }
}

/// How long the audit log is, and the hash of its last line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub lines: usize,
    pub hash: [u8; 32],
}
/// Somewhere outside the vault that keeps the newest [`Head`], out of reach of whoever holds the
/// log. Without it, cutting the end off the log does not show.
///
/// It must refuse a head shorter than the newest it has. Keeping every head, not only the newest,
/// also shows a log that was cut and then written on. It must answer promptly: the lever cannot
/// fall while the vault waits.
pub trait Witness {
    /// `lines` are the lines not yet known to be kept, the last of them being line `head.lines`.
    /// Write them beside the vault first, over any left from a try that failed, and only then keep
    /// the head outside. The other way round, a crash in between would lose lines for good and the
    /// vault could never be restored. True only once both are safe.
    fn keep(&mut self, lines: &[Entry], head: Head) -> bool;
    /// The newest head kept, or `None` if out of reach. With none kept yet, an empty [`Head`].
    fn newest(&self) -> Option<Head>;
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

/// Starts a log line that takes back the line before it.
const UNDONE: &str = "refused, so the use or change above did not happen";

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

/// What the owner's hardware key signs to say "I am still here". The beacon value proves that it
/// was signed after that round was published. Sign the latest round.
pub fn heartbeat_bytes(pulse: &Pulse) -> Vec<u8> {
    [
        b"rgtv/heartbeat/v2".as_slice(),
        &pulse.round.to_be_bytes(),
        &pulse.value,
    ]
    .concat()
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
/// True if no line has been changed, removed from the middle, or reordered. It cannot see that the
/// end is missing: use [`audit_complete`] for that.
pub fn audit_intact(log: &[Entry]) -> bool {
    let mut previous = [0u8; 32];
    log.iter().all(|e| {
        let ok = chain(&previous, e.at, &e.event) == e.hash;
        previous = e.hash;
        ok
    })
}
/// True if the log is intact and still holds every line up to a head that was kept outside.
pub fn audit_complete(log: &[Entry], kept: &Head) -> bool {
    let there = log.get(..kept.lines).map(head_of);
    audit_intact(log) && there == Some(*kept)
}
fn head_of(log: &[Entry]) -> Head {
    Head {
        lines: log.len(),
        hash: log.last().map_or([0; 32], |e| e.hash),
    }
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

pub struct Vault<C: Clock, F: Feed, W: Witness> {
    clock: C,
    beacon: Drand<F>,
    witness: W,
    owner: VerifyingKey,
    ttl: Duration,
    lever: Duration,
    /// The round last signed, and when that heartbeat arrived.
    last_beat: (u64, Duration),
    /// The vault's reckoning of when that round came out.
    reckoned: Duration,
    master: Option<Zeroizing<[u8; 32]>>,
    store: BTreeMap<(Slot, Access), Sealed>,
    allowed: BTreeSet<(String, Slot, Access)>,
    leases: HashMap<u64, Live>,
    handles: HashMap<Uuid, (u64, u64)>,
    issued: u64,
    log: Vec<Entry>,
    /// How many lines are known to be kept outside.
    sent: usize,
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

/// What a save is sealed as, so nothing else sealed with the master key can pass for one.
const SAVE: &[u8] = b"rgtv/save/v1";

fn encode(store: &BTreeMap<(Slot, Access), Sealed>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    for ((slot, access), sealed) in store {
        for part in [&slot.org, &slot.account, &slot.name] {
            put(part.as_bytes());
        }
        put(&[slot.kind as u8, *access as u8]);
        put(&sealed.nonce);
        put(&sealed.ciphertext);
    }
    out
}
/// The other way. `None` if anything is out of place.
fn decode(mut bytes: &[u8]) -> Option<BTreeMap<(Slot, Access), Sealed>> {
    fn take<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (length, rest) = from.split_first_chunk::<8>()?;
        let length = usize::try_from(u64::from_be_bytes(*length)).ok()?;
        let (part, rest) = rest.split_at_checked(length)?;
        *from = rest;
        Some(part)
    }
    let mut store = BTreeMap::new();
    while !bytes.is_empty() {
        let mut text = || String::from_utf8(take(&mut bytes)?.to_vec()).ok();
        let (org, account, name) = (text()?, text()?, text()?);
        let &[kind, access] = take(&mut bytes)? else {
            return None;
        };
        let kind = [
            Kind::Token,
            Kind::ApiKey,
            Kind::Password,
            Kind::SshKey,
            Kind::Certificate,
            Kind::Other,
        ]
        .into_iter()
        .find(|k| *k as u8 == kind)?;
        let access = [Access::Read, Access::ReadWrite]
            .into_iter()
            .find(|a| *a as u8 == access)?;
        let sealed = Sealed {
            nonce: take(&mut bytes)?.try_into().ok()?,
            ciphertext: take(&mut bytes)?.to_vec(),
        };
        let slot = Slot {
            org,
            account,
            name,
            kind,
        };
        store.insert((slot, access), sealed);
    }
    Some(store)
}
fn fingerprint(save: &[u8]) -> String {
    let hash = Sha256::digest(save);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

impl<C: Clock, F: Feed, W: Witness> Vault<C, F, W> {
    /// `master` should come from the owner's hardware key. `lever` is the longest silence allowed.
    /// A vault that cannot see the beacon does not open. Only rounds after this one can hold the
    /// lever, so nothing signed before the vault opened counts. A feed that is already behind at
    /// this moment cannot be told from a good one here, and stays that far behind unnoticed.
    pub fn open(
        master: Zeroizing<[u8; 32]>,
        owner: VerifyingKey,
        ttl: Duration,
        lever: Duration,
        clock: C,
        beacon: Drand<F>,
        witness: W,
    ) -> Result<Self, Error> {
        let round = beacon.latest().ok_or(Error::Refused)?.round;
        let now = clock.now();
        Ok(Self {
            clock,
            beacon,
            witness,
            owner,
            ttl: ttl.min(MAX_TTL),
            lever,
            last_beat: (round, now),
            reckoned: now,
            master: Some(master),
            store: BTreeMap::new(),
            allowed: BTreeSet::new(),
            leases: HashMap::new(),
            handles: HashMap::new(),
            issued: 0,
            log: Vec::new(),
            sent: 0,
        })
    }

    /// Record a line without sending it outside, for what must not wait.
    fn note_here(&mut self, event: String) {
        let at = self.clock.now();
        let previous = head_of(&self.log).hash;
        let hash = chain(&previous, at, &event);
        self.log.push(Entry { at, event, hash });
    }
    fn note(&mut self, event: String) {
        self.note_here(event);
        self.keep_log();
    }
    /// Record something before it happens. It may only go ahead if the line is kept outside.
    /// One head covers every line before it, so a line missed earlier is covered too.
    /// Keeping it takes time, so this looks at the clock again and gives the time now.
    fn note_first(&mut self, event: String) -> Result<Duration, Error> {
        self.note(event);
        if self.sent < self.log.len() {
            return Err(self.undone("log not kept outside"));
        }
        self.tick().inspect_err(|_| {
            self.undone("too late");
        })
    }
    fn undone(&mut self, why: &str) -> Error {
        self.note(format!("{UNDONE}: {why}"));
        Error::Refused
    }
    /// Send the head of the log outside, and wait for the answer. Call it after [`Vault::revoke`]
    /// and [`Vault::collapse`]: they do not wait, so until then their last line could be cut off
    /// without showing. True once every line is kept.
    pub fn keep_log(&mut self) -> bool {
        let kept = self
            .witness
            .keep(&self.log[self.sent..], head_of(&self.log));
        if kept {
            self.sent = self.log.len();
        }
        kept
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
            self.note_here(format!("collapsed: {why}"));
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

    /// The vault's own reckoning of when a round came out, by its own clock. It does not ask the
    /// beacon, so a feed that is frozen or replayed slowly cannot make an old round look new.
    fn published(&self, round: u64) -> Duration {
        u32::try_from(round.saturating_sub(self.last_beat.0))
            .ok()
            .and_then(|rounds| self.beacon.period.checked_mul(rounds))
            .map_or(Duration::MAX, |after| self.reckoned.saturating_add(after))
    }
    /// How far the vault's clock may have run ahead of the beacon's since the last heartbeat. That
    /// is when the reckoning was made. The round itself is older, and its age is not drift.
    fn drift(&self, now: Duration) -> Duration {
        now.saturating_sub(self.last_beat.1) / DRIFT
    }
    fn check_beat(&self, round: u64, signature: &Signature, now: Duration) -> Result<(), &str> {
        if round <= self.last_beat.0 {
            return Err("round already used or older");
        }
        let allowed = PULSE_AGE + self.drift(now);
        if now > self.published(round).saturating_add(allowed) {
            return Err("stale round");
        }
        let pulse = self
            .beacon
            .pulse(round)
            .ok_or("no good beacon signature: unreachable, not published or forged")?;
        self.owner
            .verify(&heartbeat_bytes(&pulse), signature)
            .map_err(|_| "wrong key or wrong beacon value")
    }
    /// Only the owner's key can hold the lever, and only with a beacon value that is new to the
    /// vault and not stale: see [`PULSE_AGE`]. If the beacon cannot be reached the heartbeat is
    /// refused and the lever keeps falling.
    pub fn heartbeat(&mut self, round: u64, signature: &Signature) -> Result<(), Error> {
        let now = self.tick()?;
        if let Err(why) = self.check_beat(round, signature, now) {
            let event = format!("heartbeat refused: {why}");
            self.note(event);
            return Err(Error::Refused);
        }
        // Reckon from this round next time, so the allowance for drift does not pile up. Never put
        // it later than that allowance, or a slow feed would gain a little with each heartbeat.
        let latest = self.published(round).saturating_add(self.drift(now));
        self.reckoned = latest.min(now);
        self.last_beat = (round, now);
        Ok(())
    }

    pub fn put(&mut self, slot: Slot, access: Access, secret: Secret) -> Result<(), Error> {
        self.tick()?;
        let master = self.master.as_ref().ok_or(Error::Collapsed)?;
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = XChaCha20Poly1305::new((&**master).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &secret.0,
                    aad: &place(&slot, access),
                },
            )
            .map_err(|_| Error::Refused)?;
        self.note_first(format!("stored {slot:?} {access:?}"))?;
        self.store
            .insert((slot, access), Sealed { nonce, ciphertext });
        Ok(())
    }

    /// Save every stored credential as one block of ciphertext. Names and sizes of accounts are
    /// inside it too. The master key is not, and neither are leases or permissions.
    ///
    /// `write` must put the block in a new place beside the older ones, and return true only once it
    /// is safely there. After `Ok`, remove the older ones. After an error, remove nothing: the log
    /// may already name the new block, and there may be no way to take that back until the outside
    /// copy answers again. [`Vault::restore`] takes whichever block the log names.
    pub fn save(&mut self, write: impl FnOnce(&[u8]) -> bool) -> Result<(), Error> {
        self.tick()?;
        let master = self.master.as_ref().ok_or(Error::Collapsed)?;
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let payload = Payload {
            msg: &encode(&self.store),
            aad: SAVE,
        };
        let sealed = XChaCha20Poly1305::new((&**master).into())
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| Error::Refused)?;
        let save = [&nonce[..], &sealed].concat();
        if !write(&save) {
            self.note("save refused: it could not be written".into());
            return Err(Error::Refused);
        }
        self.note_first(format!("saved {}", fingerprint(&save)))?;
        Ok(())
    }
    /// Fill a vault that was just opened from a save and the log that goes with it.
    ///
    /// The log must reach the newest head kept outside, and the save must be the last one it
    /// names, so an older save or a cut log is refused. A log that ends in a collapse is refused
    /// for good. Permissions are not saved, so a restore cannot bring back one that was revoked:
    /// call [`Vault::allow`] again for each. If this fails, open a new vault before trying again.
    pub fn restore(&mut self, save: &[u8], log: Vec<Entry>) -> Result<(), Error> {
        self.tick()?;
        if !self.log.is_empty() {
            return Err(Error::Refused);
        }
        let newest = self.witness.newest().ok_or(Error::Refused)?;
        if !audit_complete(&log, &newest) || log.iter().any(|e| e.event.starts_with("collapsed")) {
            return Err(Error::Refused);
        }
        // Leave out each line that the next one takes back.
        let next = log.iter().skip(1).map(Some).chain([None]);
        let done: Vec<&str> = log
            .iter()
            .zip(next)
            .filter(|(_, next)| !next.is_some_and(|n| n.event.starts_with(UNDONE)))
            .map(|(e, _)| e.event.as_str())
            .collect();
        let last = done.iter().rposition(|e| e.starts_with("saved "));
        let last = last.ok_or(Error::Refused)?;
        if done[last] != format!("saved {}", fingerprint(save)) {
            return Err(Error::Refused);
        }
        let missing = done[last..].iter().filter(|e| e.starts_with("stored "));
        let missing = missing.count();
        let master = self.master.as_ref().ok_or(Error::Collapsed)?;
        let (nonce, sealed) = save.split_first_chunk::<24>().ok_or(Error::Refused)?;
        let plain = XChaCha20Poly1305::new((&**master).into())
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: SAVE,
                },
            )
            .map_err(|_| Error::Refused)?;
        let store = decode(&plain).ok_or(Error::Refused)?;
        self.sent = newest.lines;
        self.log = log;
        self.note_first(format!(
            "restored {} credentials, {missing} stored after the save are missing",
            store.len()
        ))?;
        self.store = store;
        Ok(())
    }

    pub fn allow(&mut self, agent: &str, slot: &Slot, access: Access) {
        self.allowed.insert((agent.into(), slot.clone(), access));
        self.note(format!("allowed {agent} {slot:?} {access:?}"));
    }
    /// Take everything away from one agent, at once. Call [`Vault::keep_log`] when done.
    pub fn revoke(&mut self, agent: &str) {
        self.allowed.retain(|(a, _, _)| a != agent);
        self.leases.retain(|_, l| l.agent != agent);
        let leases = &self.leases;
        self.handles.retain(|_, (id, _)| leases.contains_key(id));
        self.note_here(format!("revoked {agent}"));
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
        let expires = now + self.ttl;
        if self.note_first(format!("lease {id} {agent} {slot:?} {access:?}"))? >= expires {
            return Err(self.undone("too late"));
        }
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
                expires,
            },
        );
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
            &XNonce::from(sealed.nonce),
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
        self.note_first(format!("used {slot:?} {access:?} write={} {who}", p.write))?;
        if !self.leases.contains_key(&id) {
            return Err(self.undone("too late"));
        }
        Ok(use_it(&slot, &p.op, &plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;

    /// The padded key must give standard HMAC-SHA-256, not something of our own.
    #[test]
    fn the_handle_is_standard_hmac() {
        let key = [9u8; 32];
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
        mac.update(b"rgtv/handle/v1");
        mac.update(&5u64.to_be_bytes());
        let mut half = [0u8; 16];
        half.copy_from_slice(&mac.finalize().into_bytes()[..16]);
        assert_eq!(handle(&key, 5), Uuid::new_v8(half));
    }

    struct Still;
    impl Witness for Still {
        fn keep(&mut self, _: &[Entry], _: Head) -> bool {
            true
        }
        fn newest(&self) -> Option<Head> {
            None
        }
    }
    impl Clock for Still {
        fn now(&self) -> Duration {
            Duration::ZERO
        }
    }

    impl Feed for Still {
        fn latest(&self) -> Option<(u64, [u8; 48])> {
            Some((1000, ROUND_1000))
        }
        fn signature(&self, _: u64) -> Option<[u8; 48]> {
            Some(ROUND_1000)
        }
    }
    /// Published by drand quicknet, and the same from api.drand.sh and drand.cloudflare.com.
    const ROUND_1000: [u8; 48] = [
        0xb4, 0x46, 0x79, 0xb9, 0xa5, 0x9a, 0xf2, 0xec, 0x87, 0x6b, 0x1a, 0x6b, 0x1a, 0xd5, 0x2e,
        0xa9, 0xb1, 0x61, 0x5f, 0xc3, 0x98, 0x2b, 0x19, 0x57, 0x63, 0x50, 0xf9, 0x34, 0x47, 0xcb,
        0x11, 0x25, 0xe3, 0x42, 0xb7, 0x3a, 0x8d, 0xd2, 0xba, 0xcb, 0xe4, 0x7e, 0x4b, 0x6b, 0x63,
        0xed, 0x5e, 0x39,
    ];
    const RANDOMNESS_1000: [u8; 32] = [
        0xfe, 0x29, 0x0b, 0xec, 0xa1, 0x08, 0x72, 0xef, 0x2f, 0xb1, 0x64, 0xd2, 0xaa, 0x44, 0x42,
        0xde, 0x45, 0x66, 0x18, 0x3e, 0xc5, 0x1c, 0x56, 0xff, 0x3c, 0xd6, 0x03, 0xd9, 0x30, 0xe5,
        0x4f, 0xdd,
    ];

    /// The same signature with a point of order 3 added. It fits the key and the round, but gives a
    /// different value, so it must fail the group check.
    const TWISTED_1000: [u8; 48] = [
        0xab, 0xba, 0xa2, 0xcd, 0x35, 0x6c, 0x8b, 0x54, 0x33, 0x08, 0xab, 0xe2, 0xc0, 0x7d, 0x92,
        0xfa, 0xcb, 0x09, 0x22, 0x94, 0xf8, 0x41, 0xb0, 0xc2, 0x95, 0x78, 0x6b, 0x63, 0x51, 0x67,
        0xab, 0xa1, 0x48, 0xd4, 0xe2, 0xe8, 0x6f, 0xed, 0xf3, 0xcf, 0x2c, 0x04, 0xc4, 0x3b, 0x68,
        0xa5, 0xaa, 0xee,
    ];

    /// A real published round passes the real key and gives drand's own "randomness".
    #[test]
    fn a_real_quicknet_round_passes_and_nothing_else_does() {
        let real = Drand::quicknet(Still).unwrap();
        let value = RANDOMNESS_1000;
        assert_eq!(real.latest(), Some(Pulse { round: 1000, value }));
        assert_eq!(real.pulse(1000), real.latest());
        assert_eq!(real.pulse(1001), None, "the same signature, another round");
        for bit in 0..48 * 8 {
            let mut bad = ROUND_1000;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(real.check(1000, &bad), None, "bit {bit} changed");
        }
        assert_eq!(real.check(1000, &TWISTED_1000), None, "wrong group");
        let mut infinity = [0; 48];
        infinity[0] = 0xc0;
        assert_eq!(real.check(1000, &infinity), None);
        assert_eq!(real.check(1000, &[0; 48]), None);
    }
    #[test]
    fn an_unsound_beacon_key_is_refused() {
        let mut infinity = [0; 96];
        infinity[0] = 0xc0;
        let mut altered = QUICKNET;
        altered[95] ^= 1;
        for key in [infinity, altered, [0; 96]] {
            let beacon = Drand::new(&key, Duration::from_secs(3), Still);
            assert_eq!(beacon.err(), Some(Error::Refused));
        }
    }

    /// Someone who can edit the store swaps one account's ciphertext into another's place.
    #[test]
    fn a_stored_credential_cannot_be_moved_to_another_account() {
        let (owner, machine) = (SigningKey::generate(), SigningKey::generate());
        let hour = Duration::from_secs(3600);
        let key = Zeroizing::new([3u8; 32]);
        let mut v = Vault::open(
            key,
            *owner.verifying_key(),
            hour,
            hour,
            Still,
            Drand::quicknet(Still).unwrap(),
            Still,
        )
        .unwrap();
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
