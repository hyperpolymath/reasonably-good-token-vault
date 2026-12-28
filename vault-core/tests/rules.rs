// SPDX-License-Identifier: MPL-2.0
//! One test for each rule, each with an attempt to break it.
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vault_core::*;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct Hand(Arc<AtomicU64>);
impl Clock for Hand {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}
impl Hand {
    fn forward(&self, s: u64) {
        self.0.fetch_add(s, Ordering::SeqCst);
    }
}
struct Bench {
    vault: Vault<Hand>,
    clock: Hand,
    owner: SigningKey,
    machine: SigningKey,
    slot: Slot,
    ro: Vec<u8>,
    rw: Vec<u8>,
}
fn slot(org: &str, account: &str) -> Slot {
    Slot {
        org: org.into(),
        account: account.into(),
        name: "forge".into(),
        kind: Kind::Token,
    }
}
fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    OsRng.fill_bytes(&mut v);
    v
}
fn bench() -> Bench {
    let (clock, owner, machine) = (
        Hand::default(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    let mut master = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *master);
    let day = Duration::from_secs(86_400);
    let mut vault = Vault::open(master, *owner.verifying_key(), MAX_TTL, day, clock.clone());
    let (slot, ro, rw) = (slot("org", "me"), random(40), random(40));
    vault
        .put(slot.clone(), Access::Read, Secret::new(ro.clone()))
        .unwrap();
    vault
        .put(slot.clone(), Access::ReadWrite, Secret::new(rw.clone()))
        .unwrap();
    vault.allow("a1", &slot, Access::Read);
    vault.allow("a1", &slot, Access::ReadWrite);
    Bench {
        vault,
        clock,
        owner,
        machine,
        slot,
        ro,
        rw,
    }
}
impl Bench {
    fn lease<S: Scope>(&mut self) -> Lease<S> {
        self.vault
            .issue("a1", &self.slot, *self.machine.verifying_key())
            .unwrap()
    }
    fn matches(&mut self, p: &Presentation, want: &[u8]) -> Result<bool, Error> {
        self.vault.with_secret(p, |_, _, s| s == want)
    }
}

#[test]
fn read_only_and_read_write_reach_different_credentials() {
    let mut b = bench();
    let (mut r, mut w) = (b.lease::<ReadOnly>(), b.lease::<ReadWrite>());
    let (p, q) = (
        r.present_read(&b.machine, b"get"),
        w.present_write(&b.machine, b"push"),
    );
    let (ro, rw) = (b.ro.clone(), b.rw.clone());
    assert_eq!(b.matches(&p, &ro), Ok(true));
    assert_eq!(b.matches(&q, &rw), Ok(true));
}
#[test]
fn a_read_lease_cannot_write_even_if_the_client_is_rewritten() {
    let mut b = bench();
    let mut r = b.lease::<ReadOnly>();
    let mut p = r.present_read(&b.machine, b"push");
    p.write = true;
    let mut m = b"rgtv/present/v1".to_vec();
    m.extend_from_slice(p.handle.as_bytes());
    m.push(1);
    m.extend_from_slice(b"push");
    p.signature = b.machine.sign(&m);
    assert_eq!(b.matches(&p, b""), Err(Error::Refused));
    assert!(b
        .vault
        .log()
        .last()
        .unwrap()
        .event
        .contains("write on a read-only lease"));
}
#[test]
fn a_handle_works_once_and_older_ones_die_with_it() {
    let mut b = bench();
    let mut l = b.lease::<ReadOnly>();
    let first = l.present_read(&b.machine, b"1");
    let second = l.present_read(&b.machine, b"2");
    assert!(b.matches(&second, b"").is_ok());
    assert_eq!(b.matches(&second, b""), Err(Error::Refused));
    assert_eq!(b.matches(&first, b""), Err(Error::Refused));
    for _ in 0..50 {
        let p = l.present_read(&b.machine, b"n");
        assert!(b.matches(&p, b"").is_ok());
    }
}
#[test]
fn a_stolen_lease_fails_on_another_machine_and_does_not_harm_the_real_one() {
    let mut b = bench();
    let mut l = b.lease::<ReadOnly>();
    let real = l.present_read(&b.machine, b"get");
    let mut stolen = real.clone();
    let thief = SigningKey::generate();
    let mut m = b"rgtv/present/v1".to_vec();
    m.extend_from_slice(real.handle.as_bytes());
    m.push(0);
    m.extend_from_slice(b"get");
    stolen.signature = thief.sign(&m);
    assert_eq!(b.matches(&stolen, b""), Err(Error::Refused));
    let mut altered = real.clone();
    altered.op = b"other".to_vec();
    assert_eq!(b.matches(&altered, b""), Err(Error::Refused));
    assert!(b.matches(&real, b"").is_ok());
}
#[test]
fn a_lease_dies_at_three_minutes_even_if_a_longer_life_is_asked_for() {
    let mut b = bench();
    let hour = Duration::from_secs(3600);
    let key = Zeroizing::new([7u8; 32]);
    let v = Vault::open(
        key,
        *b.owner.verifying_key(),
        hour,
        hour * 24,
        b.clock.clone(),
    );
    b.vault = v;
    b.vault
        .put(b.slot.clone(), Access::Read, Secret::new(random(8)))
        .unwrap();
    b.vault.allow("a1", &b.slot.clone(), Access::Read);
    let mut l = b.lease::<ReadOnly>();
    b.clock.forward(179);
    let p = l.present_read(&b.machine, b"get");
    assert!(b.matches(&p, b"").is_ok());
    b.clock.forward(1);
    let p = l.present_read(&b.machine, b"get");
    assert_eq!(b.matches(&p, b""), Err(Error::Refused));
    assert_eq!(b.vault.live_leases(), 0);
}
#[test]
fn only_what_was_allowed_is_issued_and_revoking_is_immediate() {
    let mut b = bench();
    let m: VerifyingKey = *b.machine.verifying_key();
    assert!(b.vault.issue::<ReadOnly>("a2", &b.slot, m).is_err());
    assert!(b
        .vault
        .issue::<ReadOnly>("a1", &slot("org", "other"), m)
        .is_err());
    let mut l = b.lease::<ReadOnly>();
    b.vault.revoke("a1");
    let p = l.present_read(&b.machine, b"get");
    assert_eq!(b.matches(&p, b""), Err(Error::Refused));
    assert!(b.vault.issue::<ReadOnly>("a1", &b.slot, m).is_err());
}
#[test]
fn the_lever_collapses_the_vault_unless_the_owner_holds_it() {
    let mut b = bench();
    let beat = |k: &SigningKey, n: u64| -> Signature { k.sign(&heartbeat_bytes(n)) };
    let (one, two) = (beat(&b.owner, 1), beat(&b.owner, 2));
    b.clock.forward(86_399);
    assert!(b.vault.heartbeat(1, &one).is_ok());
    b.clock.forward(86_399);
    assert_eq!(b.vault.heartbeat(1, &one), Err(Error::Refused), "replayed");
    assert_eq!(
        b.vault.heartbeat(9, &beat(&b.machine, 9)),
        Err(Error::Refused),
        "not the owner"
    );
    b.clock.forward(1);
    assert_eq!(
        b.vault.heartbeat(2, &two),
        Err(Error::Collapsed),
        "too late"
    );
    assert!(!b.vault.is_open());
    let m = *b.machine.verifying_key();
    assert_eq!(
        b.vault.issue::<ReadOnly>("a1", &b.slot, m).err(),
        Some(Error::Collapsed)
    );
    assert!(b
        .vault
        .put(b.slot.clone(), Access::Read, Secret::new(vec![1]))
        .is_err());
}
#[test]
fn nothing_secret_is_printed_or_logged_and_the_log_shows_tampering() {
    let mut b = bench();
    assert_eq!(
        format!("{:?}", Secret::new(b"hunter2".to_vec())),
        "Secret(hidden)"
    );
    let mut l = b.lease::<ReadOnly>();
    let p = l.present_read(&b.machine, b"get");
    b.matches(&p, b"").unwrap();
    let mut log = b.vault.log().to_vec();
    assert!(!format!("{log:?}").contains(&p.handle.to_string()));
    assert!(audit_intact(&log));
    log[2].event.push('x');
    assert!(!audit_intact(&log));
    let mut cut = b.vault.log().to_vec();
    cut.remove(1);
    assert!(!audit_intact(&cut));
}
#[test]
fn handles_are_uuid_v8_and_never_repeat() {
    let mut b = bench();
    let mut seen = HashSet::new();
    for _ in 0..200 {
        let mut l = b.lease::<ReadOnly>();
        for _ in 0..8 {
            let p = l.present_read(&b.machine, b"");
            assert_eq!(p.handle.get_version_num(), 8);
            assert!(seen.insert(p.handle));
        }
    }
}
#[test]
fn a_new_key_for_every_account_is_cheap() {
    let mut b = bench();
    let m = *b.machine.verifying_key();
    let n = 1000;
    for i in 0..n {
        let s = slot(&format!("org{}", i % 20), &format!("acct{i}"));
        b.vault
            .put(s.clone(), Access::Read, Secret::new(random(40)))
            .unwrap();
        b.vault.allow("a1", &s, Access::Read);
    }
    let start = Instant::now();
    for i in 0..n {
        let s = slot(&format!("org{}", i % 20), &format!("acct{i}"));
        b.vault.issue::<ReadOnly>("a1", &s, m).unwrap();
    }
    println!("{n} fresh leases in {:?}", start.elapsed());
    assert_eq!(b.vault.live_leases(), n);
}
