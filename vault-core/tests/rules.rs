// SPDX-License-Identifier: MPL-2.0
//! One test for each rule, each with an attempt to break it.
use blst::min_sig::SecretKey;
use p256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
/// A made-up beacon with its own clock, so a test can freeze it, slow it or cut it off. It signs
/// with a made-up key, in the way drand does.
#[derive(Clone)]
struct Sky {
    time: Hand,
    up: Arc<AtomicBool>,
    key: Arc<SecretKey>,
}
const PERIOD: u64 = 3;
impl Sky {
    fn new() -> Self {
        Self {
            time: Hand::default(),
            up: Arc::new(AtomicBool::new(true)),
            key: Arc::new(SecretKey::key_gen(&random(32), &[]).unwrap()),
        }
    }
    fn round(&self) -> u64 {
        1000 + self.time.0.load(Ordering::SeqCst) / PERIOD
    }
    /// What the beacon will publish. Only a test can ask before the round is out.
    fn sign(&self, round: u64) -> [u8; 48] {
        let dst = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
        let message = Sha256::digest(round.to_be_bytes());
        self.key.sign(&message, dst, &[]).to_bytes()
    }
    fn pulse(&self, round: u64) -> Pulse {
        let value = Sha256::digest(self.sign(round)).into();
        Pulse { round, value }
    }
    fn cut(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
    }
    /// This beacon's own key, with any feed at all.
    fn read_from<F: Feed>(&self, feed: F) -> Drand<F> {
        let key = self.key.sk_to_pk().to_bytes();
        Drand::new(&key, Duration::from_secs(PERIOD), feed).unwrap()
    }
}
impl Feed for Sky {
    fn latest(&self) -> Option<(u64, [u8; 48])> {
        let round = self.round();
        Some((round, self.signature(round)?))
    }
    fn signature(&self, round: u64) -> Option<[u8; 48]> {
        let out = self.up.load(Ordering::SeqCst) && round <= self.round();
        out.then(|| self.sign(round))
    }
}
/// A made-up outside copy that keeps every head it is given.
#[derive(Clone)]
struct Outside {
    heads: Arc<Mutex<Vec<Head>>>,
    /// The log as the caller writes it, beside the vault.
    disk: Arc<Mutex<Vec<Entry>>>,
    up: Arc<AtomicBool>,
    /// It can still be written to, but not read.
    blind: Arc<AtomicBool>,
    /// It keeps what it is given, but its answer is lost.
    deaf: Arc<AtomicBool>,
    /// How many seconds each answer takes, on this clock.
    delay: Hand,
    clock: Hand,
}
impl Outside {
    fn new(clock: Hand) -> Self {
        Self {
            heads: Arc::default(),
            disk: Arc::default(),
            up: Arc::new(AtomicBool::new(true)),
            blind: Arc::default(),
            deaf: Arc::default(),
            delay: Hand::default(),
            clock,
        }
    }
    fn last(&self) -> Head {
        *self.heads.lock().unwrap().last().unwrap()
    }
    fn cut(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
    }
}
impl Witness for Outside {
    fn keep(&mut self, lines: &[Entry], head: Head) -> bool {
        self.clock.forward(self.delay.now().as_secs());
        let mut disk = self.disk.lock().unwrap();
        disk.truncate(head.lines - lines.len());
        disk.extend_from_slice(lines);
        assert_eq!(disk.len(), head.lines, "no line is missing");
        let mut heads = self.heads.lock().unwrap();
        let shorter = heads.last().is_some_and(|h| head.lines < h.lines);
        let ok = self.up.load(Ordering::SeqCst) && !shorter;
        if ok {
            heads.push(head);
        }
        ok && !self.deaf.load(Ordering::SeqCst)
    }
    fn newest(&self) -> Option<Head> {
        let up = self.up.load(Ordering::SeqCst) && !self.blind.load(Ordering::SeqCst);
        up.then(|| {
            self.heads
                .lock()
                .unwrap()
                .last()
                .copied()
                .unwrap_or_default()
        })
    }
}
struct Bench {
    master: [u8; 32],
    vault: Vault<Hand, Sky, Outside>,
    outside: Outside,
    clock: Hand,
    sky: Sky,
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
const DAY: u64 = 86_400;
fn bench() -> Bench {
    let (clock, owner, machine) = (
        Hand::default(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    let key: [u8; 32] = random(32).try_into().unwrap();
    let master = Zeroizing::new(key);
    let (day, sky, outside) = (
        Duration::from_secs(DAY),
        Sky::new(),
        Outside::new(clock.clone()),
    );
    let mut vault = Vault::open(
        master,
        *owner.verifying_key(),
        MAX_TTL,
        day,
        clock.clone(),
        sky.read_from(sky.clone()),
        outside.clone(),
    )
    .unwrap();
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
        master: key,
        vault,
        outside,
        clock,
        sky,
        owner,
        machine,
        slot,
        ro,
        rw,
    }
}
impl Bench {
    fn forward(&self, s: u64) {
        self.clock.forward(s);
        self.sky.time.forward(s);
    }
    fn sign(&self, round: u64) -> Signature {
        self.owner.sign(&heartbeat_bytes(&self.sky.pulse(round)))
    }
    /// The owner reads the newest round, signs it and sends it.
    fn beat(&mut self) -> Result<(), Error> {
        let round = self.sky.round();
        self.vault.heartbeat(round, &self.sign(round))
    }
    fn last_event(&self) -> &str {
        &self.vault.log().last().unwrap().event
    }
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
        b.sky.read_from(b.sky.clone()),
        Outside::new(b.clock.clone()),
    );
    b.vault = v.unwrap();
    b.vault
        .put(b.slot.clone(), Access::Read, Secret::new(random(8)))
        .unwrap();
    b.vault.allow("a1", &b.slot.clone(), Access::Read);
    let mut l = b.lease::<ReadOnly>();
    b.forward(179);
    let p = l.present_read(&b.machine, b"get");
    assert!(b.matches(&p, b"").is_ok());
    b.forward(1);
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
    b.forward(DAY - 1);
    assert_eq!(b.beat(), Ok(()));
    b.forward(DAY - 1);
    let round = b.sky.round();
    let forged = b.machine.sign(&heartbeat_bytes(&b.sky.pulse(round)));
    assert_eq!(
        b.vault.heartbeat(round, &forged),
        Err(Error::Refused),
        "not the owner"
    );
    b.forward(1);
    assert_eq!(b.beat(), Err(Error::Collapsed), "too late");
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
/// The owner's key signs a year of heartbeats today. None of them holds the lever tomorrow.
#[test]
fn a_heartbeat_signed_early_is_refused() {
    let mut b = bench();
    b.forward(PERIOD);
    let tomorrow = b.sky.round() + (DAY - 60) / PERIOD;
    // Whoever signs early must put something where the value goes: a guess, or a value already out.
    let guess = Pulse {
        round: tomorrow,
        value: [0; 32],
    };
    let reused = Pulse {
        round: tomorrow,
        value: b.sky.pulse(b.sky.round()).value,
    };
    let early = [guess, reused].map(|p| b.owner.sign(&heartbeat_bytes(&p)));
    let no_value = b.owner.sign(&tomorrow.to_be_bytes());
    for s in early.iter().chain([&no_value]) {
        assert_eq!(b.vault.heartbeat(tomorrow, s), Err(Error::Refused));
        assert!(b.last_event().contains("not published"));
    }
    b.forward(DAY - 60);
    assert_eq!(b.sky.round(), tomorrow);
    for s in early.iter().chain([&no_value]) {
        assert_eq!(b.vault.heartbeat(tomorrow, s), Err(Error::Refused));
        assert!(b.last_event().contains("wrong beacon value"));
    }
    assert_eq!(b.beat(), Ok(()), "signed now, the same round is good");
}
#[test]
fn a_repeated_or_older_round_is_refused() {
    let mut b = bench();
    assert_eq!(b.beat(), Err(Error::Refused), "the round it opened on");
    b.forward(2 * PERIOD);
    let round = b.sky.round();
    let (older, this) = (b.sign(round - 1), b.sign(round));
    assert_eq!(b.vault.heartbeat(round, &this), Ok(()));
    for (r, s) in [(round, &this), (round - 1, &older)] {
        assert_eq!(b.vault.heartbeat(r, s), Err(Error::Refused));
        assert!(b.last_event().contains("already used or older"));
    }
}
#[test]
fn a_stale_round_is_refused_and_a_recent_one_is_not() {
    let mut b = bench();
    b.forward(PERIOD);
    let (first, second) = (b.sky.round(), b.sky.round() + 1);
    let held = b.sign(first);
    b.forward(PULSE_AGE.as_secs());
    // Exactly at the limit is still good, so an owner has time to reach for the hardware key.
    let mut same = bench();
    same.forward(PERIOD);
    let s = same.sign(first);
    same.forward(PULSE_AGE.as_secs());
    assert_eq!(same.vault.heartbeat(first, &s), Ok(()));
    b.forward(1);
    assert_eq!(b.vault.heartbeat(first, &held), Err(Error::Refused));
    assert!(b.last_event().contains("stale"));
    let next = b.sign(second);
    assert_eq!(b.vault.heartbeat(second, &next), Ok(()));
}
/// Rounds already published can be signed in bulk too. A feed that plays them back slowly, or
/// stops, must not make them last.
#[test]
fn a_frozen_or_slow_beacon_cannot_keep_the_lever_up() {
    let mut b = bench();
    b.forward(3000);
    let hoard: Vec<_> = (1001..=2000).map(|r| (r, b.sign(r))).collect();
    // The feed stays where it was while time goes on. Every 10 s, spend the oldest signature the
    // vault will still take, which is the way to make them last longest.
    let (mut accepted, mut last_good) = (0, 0);
    for step in 0..200 {
        if hoard.iter().any(|(r, s)| b.vault.heartbeat(*r, s).is_ok()) {
            accepted += 1;
            last_good = step * 10;
        }
        b.clock.forward(10);
    }
    assert!(accepted > 1, "the attack must get started to mean anything");
    assert!(
        last_good <= PULSE_AGE.as_secs() + 10,
        "held for {last_good} s"
    );
    b.clock.forward(DAY);
    assert!(!b.vault.is_open());
}
#[test]
fn an_unreachable_beacon_fails_closed() {
    let mut b = bench();
    b.forward(PERIOD);
    b.sky.cut(false);
    assert_eq!(b.beat(), Err(Error::Refused));
    assert!(b.last_event().contains("unreachable"));
    // A short cut does no harm: the lever is still up, and works again when the beacon is back.
    b.forward(DAY / 2);
    assert!(b.vault.is_open());
    b.sky.cut(true);
    assert_eq!(b.beat(), Ok(()));
    // A long one lets the lever fall, whatever the owner signs.
    b.sky.cut(false);
    for _ in 0..23 {
        b.forward(3600);
        assert_eq!(b.beat(), Err(Error::Refused));
    }
    b.forward(3600);
    assert_eq!(b.beat(), Err(Error::Collapsed));
    b.sky.cut(true);
    assert_eq!(b.beat(), Err(Error::Collapsed), "and it stays down");
}
#[test]
fn a_vault_does_not_open_without_the_beacon() {
    let b = bench();
    b.sky.cut(false);
    let key = Zeroizing::new([7u8; 32]);
    let (owner, day) = (*b.owner.verifying_key(), Duration::from_secs(DAY));
    let v = Vault::open(
        key,
        owner,
        MAX_TTL,
        day,
        b.clock.clone(),
        b.sky.read_from(b.sky.clone()),
        b.outside.clone(),
    );
    assert_eq!(v.err(), Some(Error::Refused));
}
/// Clocks drift. An honest owner must not be shut out, whichever way the vault's clock is wrong,
/// and after a long time an old round must still be refused.
#[test]
fn a_drifting_clock_neither_shuts_the_owner_out_nor_lets_old_rounds_in() {
    for (fast, slow) in [(0, 0), (18, 0), (0, 18)] {
        let mut b = bench();
        for day in 0..200 {
            b.forward(DAY - 60);
            b.clock.forward(fast);
            b.sky.time.forward(slow);
            assert_eq!(b.beat(), Ok(()), "day {day}: {}", b.last_event());
        }
        b.forward(PERIOD);
        let round = b.sky.round();
        let held = b.sign(round);
        b.forward(PULSE_AGE.as_secs() + 30);
        assert_eq!(b.vault.heartbeat(round, &held), Err(Error::Refused));
        assert!(b.last_event().contains("stale"));
    }
}
#[test]
fn an_absurd_round_is_refused_without_a_crash() {
    let mut b = bench();
    let s = b.sign(u64::MAX);
    assert_eq!(b.vault.heartbeat(u64::MAX, &s), Err(Error::Refused));
    assert_eq!(b.vault.heartbeat(0, &s), Err(Error::Refused));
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
#[test]
fn cutting_the_end_off_the_log_shows() {
    let mut b = bench();
    let mut l = b.lease::<ReadOnly>();
    let p = l.present_read(&b.machine, b"get");
    b.matches(&p, b"").unwrap();
    let (log, kept) = (b.vault.log().to_vec(), b.outside.last());
    assert!(audit_complete(&log, &kept));
    for n in 0..log.len() {
        assert!(audit_intact(&log[..n]), "the chain alone sees nothing");
        assert!(!audit_complete(&log[..n], &kept), "cut to {n} lines");
    }
    let mut altered = log.clone();
    altered[1].event.push('x');
    assert!(!audit_complete(&altered, &kept), "changed in the middle");
    // Every line went outside, and an older head still fits the longer log.
    let heads = b.outside.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), log.len());
    assert!(heads.iter().all(|h| audit_complete(&log, h)));
}
/// Cut the end off, then let the vault's own code write a new, valid end that is just as long.
#[test]
fn a_new_end_in_place_of_the_old_one_shows() {
    let (mut b, mut other) = (bench(), bench());
    b.vault.revoke("a1");
    b.vault.keep_log();
    other.vault.revoke("a2");
    let forged = other.vault.log().to_vec();
    assert_eq!(forged.len(), b.vault.log().len());
    assert_eq!(forged[0].hash, b.vault.log()[0].hash, "same start");
    assert!(audit_intact(&forged));
    assert!(!audit_complete(&forged, &b.outside.last()));
}
#[test]
fn nothing_leaves_while_the_log_cannot_be_kept_outside() {
    let mut b = bench();
    let mut l = b.lease::<ReadOnly>();
    let ro = b.ro.clone();
    b.outside.cut(false);
    let p = l.present_read(&b.machine, b"get");
    let mut ran = false;
    let out = b.vault.with_secret(&p, |_, _, _| ran = true);
    assert_eq!(out, Err(Error::Refused));
    assert!(!ran, "the secret was never handed over");
    assert!(b.last_event().contains("did not happen"));
    let m = *b.machine.verifying_key();
    assert!(b.vault.issue::<ReadOnly>("a1", &b.slot, m).is_err());
    assert_eq!(b.vault.live_leases(), 1, "no new lease was made");
    let new = Secret::new(vec![1]);
    assert!(b.vault.put(b.slot.clone(), Access::Read, new).is_err());
    // When it is back, the next head covers what was missed, and the old credential is still there.
    b.outside.cut(true);
    let p = l.present_read(&b.machine, b"get");
    assert_eq!(b.matches(&p, &ro), Ok(true));
    assert!(audit_complete(b.vault.log(), &b.outside.last()));
}
/// Taking away must never wait for the outside copy.
#[test]
fn revoking_and_collapsing_work_without_the_outside_copy() {
    let mut b = bench();
    let _l = b.lease::<ReadOnly>();
    b.outside.cut(false);
    b.vault.revoke("a1");
    assert_eq!(b.vault.live_leases(), 0);
    b.forward(DAY);
    assert!(!b.vault.is_open());
}
/// Late heartbeats are not a drifting clock. If their lateness were counted as drift each time, a
/// beat for every round would let the feed run several per cent slow for ever.
#[test]
fn late_heartbeats_do_not_buy_extra_time() {
    let mut b = bench();
    b.clock.forward(200);
    let mut behind = 200;
    while behind <= PULSE_AGE.as_secs() + 10 {
        for _ in 0..10 {
            b.forward(PERIOD);
            if b.beat().is_err() {
                assert!(b.last_event().contains("stale"));
                assert!(behind >= PULSE_AGE.as_secs() - PERIOD, "too strict");
                return;
            }
        }
        b.clock.forward(2);
        behind += 2;
    }
    panic!("a feed {behind} s behind is still believed");
}
/// The outside copy takes a moment to answer. A lease or the lever may run out in that moment.
#[test]
fn a_secret_is_not_used_if_time_runs_out_while_the_log_is_kept() {
    let ttl = MAX_TTL.as_secs();
    // The lease alone runs out in the first case, the lever as well in the second.
    for (issued_at, want) in [(0, Error::Refused), (DAY - ttl, Error::Collapsed)] {
        let mut b = bench();
        b.forward(issued_at);
        let mut l = b.lease::<ReadOnly>();
        b.forward(ttl - 1);
        let p = l.present_read(&b.machine, b"get");
        b.outside.delay.forward(1);
        let mut ran = false;
        let out = b.vault.with_secret(&p, |_, _, _| ran = true);
        assert_eq!(out, Err(want));
        assert!(!ran);
    }
}
/// The same wait must not hand out a lease that is already dead, or store into a fallen vault.
#[test]
fn nothing_is_issued_or_stored_if_time_runs_out_while_the_log_is_kept() {
    let mut b = bench();
    let m = *b.machine.verifying_key();
    b.outside.delay.forward(MAX_TTL.as_secs());
    let dead = b.vault.issue::<ReadOnly>("a1", &b.slot, m);
    assert_eq!(dead.err(), Some(Error::Refused));
    assert!(b.last_event().contains("did not happen"));
    for store in [false, true] {
        let mut b = bench();
        b.forward(DAY - 1);
        b.outside.delay.forward(1);
        let out = if store {
            let new = Secret::new(vec![1]);
            b.vault.put(b.slot.clone(), Access::Read, new)
        } else {
            b.vault.issue::<ReadOnly>("a1", &b.slot, m).map(|_| ())
        };
        assert_eq!(out, Err(Error::Collapsed));
        assert_eq!(b.vault.live_leases(), 0);
    }
}
/// A slow outside copy must not hold up taking away. The line goes out afterwards.
#[test]
fn revoking_and_collapsing_never_wait_for_a_slow_outside_copy() {
    let mut b = bench();
    let _l = b.lease::<ReadOnly>();
    b.outside.delay.forward(60);
    let (start, sent) = (b.clock.now(), b.outside.last());
    b.vault.revoke("a1");
    b.vault.collapse("test");
    assert_eq!(b.clock.now(), start, "neither waited");
    assert_eq!(b.outside.last(), sent);
    assert!(b.vault.keep_log());
    let log = b.vault.log();
    assert!(log.last().unwrap().event.contains("collapsed"));
    assert!(audit_complete(log, &b.outside.last()));
    assert!(!audit_complete(&log[..log.len() - 1], &b.outside.last()));
}
/// The feed is in the attacker's hands. It answers every question, and makes its answers up.
struct Liar {
    sky: Sky,
    how: fn(&Sky, u64) -> [u8; 48],
    honest_until: u64,
}
impl Feed for Liar {
    fn latest(&self) -> Option<(u64, [u8; 48])> {
        let round = self.sky.round();
        Some((round, self.signature(round)?))
    }
    fn signature(&self, round: u64) -> Option<[u8; 48]> {
        if round <= self.honest_until {
            return self.sky.signature(round);
        }
        Some((self.how)(&self.sky, round))
    }
}
/// The owner's key was used early, over a value the attacker chose. Then the attacker's feed gives
/// the vault that same value on the day. The vault must see that the beacon never signed it.
#[test]
fn a_lying_feed_cannot_bring_an_early_heartbeat_to_life() {
    let ways: [fn(&Sky, u64) -> [u8; 48]; 4] = [
        |_, _| [7; 48],
        // A real signature from this beacon, but of an earlier round.
        |sky, _| sky.sign(999),
        // A signature of the right round, but by some other beacon.
        |_, round| other_beacon().sign(round),
        // A sound signature with one bit changed.
        |sky, round| {
            let mut s = sky.sign(round);
            s[47] ^= 1;
            s
        },
    ];
    for (n, how) in ways.into_iter().enumerate() {
        let (sky, clock, owner) = (Sky::new(), Hand::default(), SigningKey::generate());
        let feed = |honest_until| Liar {
            sky: sky.clone(),
            how,
            honest_until,
        };
        let open = |honest_until| {
            Vault::open(
                Zeroizing::new([7; 32]),
                *owner.verifying_key(),
                MAX_TTL,
                Duration::from_secs(DAY),
                clock.clone(),
                sky.read_from(feed(honest_until)),
                Outside::new(clock.clone()),
            )
        };
        assert!(open(0).is_err(), "way {n}: opened on a forged round");
        let mut vault = open(1000).unwrap();
        let tomorrow = 1000 + (DAY - 60) / PERIOD;
        let value = Sha256::digest(how(&sky, tomorrow)).into();
        let early = owner.sign(&heartbeat_bytes(&Pulse {
            round: tomorrow,
            value,
        }));
        clock.forward(DAY - 60);
        sky.time.forward(DAY - 60);
        assert_eq!(
            vault.heartbeat(tomorrow, &early),
            Err(Error::Refused),
            "way {n}"
        );
        let why = &vault.log().last().unwrap().event;
        assert!(why.contains("no good beacon signature"), "way {n}: {why}");
        clock.forward(60);
        assert!(!vault.is_open(), "way {n}: the lever was held");
    }
}
fn other_beacon() -> Sky {
    Sky {
        key: Arc::new(SecretKey::key_gen(&[9; 32], &[]).unwrap()),
        ..Sky::new()
    }
}
impl Bench {
    /// Save, and give back what was written.
    fn save(&mut self) -> Vec<u8> {
        let mut disk = Vec::new();
        self.vault
            .save(|bytes| {
                disk = bytes.to_vec();
                true
            })
            .unwrap();
        disk
    }
    fn log_on_disk(&self) -> Vec<Entry> {
        self.outside.disk.lock().unwrap().clone()
    }
    /// The machine starts again: a new vault, the owner's key, and what the disk holds.
    fn restart(&mut self, save: &[u8], log: Vec<Entry>) -> Result<(), Error> {
        self.restart_with(self.master, save, log)
    }
    fn restart_with(&mut self, key: [u8; 32], save: &[u8], log: Vec<Entry>) -> Result<(), Error> {
        let mut vault = Vault::open(
            Zeroizing::new(key),
            *self.owner.verifying_key(),
            MAX_TTL,
            Duration::from_secs(DAY),
            self.clock.clone(),
            self.sky.read_from(self.sky.clone()),
            self.outside.clone(),
        )?;
        let out = vault.restore(save, log);
        self.vault = vault;
        out
    }
    /// Whether the vault in use gives out the credential it was made with.
    fn still_works(&mut self) -> bool {
        self.vault.allow("a1", &self.slot, Access::Read);
        let (mut l, ro) = (self.lease::<ReadOnly>(), self.ro.clone());
        let p = l.present_read(&self.machine, b"get");
        self.matches(&p, &ro) == Ok(true)
    }
}
#[test]
fn a_restored_vault_has_the_credentials_but_no_permission_and_no_lease() {
    let mut b = bench();
    let mut old = b.lease::<ReadOnly>();
    let save = b.save();
    // Revoked after the save, so the save cannot know.
    b.vault.revoke("a1");
    let log = b.log_on_disk();
    assert_eq!(b.restart(&save, log), Ok(()));
    let p = old.present_read(&b.machine, b"get");
    assert_eq!(b.matches(&p, b""), Err(Error::Refused), "an old lease");
    let m = *b.machine.verifying_key();
    let again = b.vault.issue::<ReadOnly>("a1", &b.slot, m);
    assert!(again.is_err(), "the revoked agent is still out");
    assert!(b.still_works(), "until the owner allows it again");
    b.vault.allow("a1", &b.slot, Access::ReadWrite);
    let (mut w, rw) = (b.lease::<ReadWrite>(), b.rw.clone());
    let p = w.present_write(&b.machine, b"push");
    assert_eq!(b.matches(&p, &rw), Ok(true));
    // It is one log, before and after.
    assert!(audit_complete(b.vault.log(), &b.outside.last()));
    assert!(audit_intact(&b.log_on_disk()));
}
#[test]
fn a_save_shows_nothing_of_what_is_in_it() {
    let mut b = bench();
    let s = slot("a-very-secret-org", "a-very-secret-account");
    b.vault
        .put(s, Access::Read, Secret::new(b"hunter2-hunter2".to_vec()))
        .unwrap();
    let (one, two) = (b.save(), b.save());
    assert_ne!(one, two, "the same store never looks the same twice");
    let (ro, rw) = (b.ro.clone(), b.rw.clone());
    let hidden: [&[u8]; 7] = [
        b"a-very-secret",
        b"account",
        b"forge",
        b"hunter2",
        &b.master,
        &ro,
        &rw,
    ];
    for part in hidden {
        assert!(!one.windows(part.len()).any(|w| w == part));
    }
}
#[test]
fn an_altered_save_or_the_wrong_key_is_refused() {
    let mut b = bench();
    let save = b.save();
    let log = b.log_on_disk();
    for at in [0, 23, 24, save.len() / 2, save.len() - 1] {
        let mut bad = save.clone();
        bad[at] ^= 1;
        assert_eq!(b.restart(&bad, log.clone()), Err(Error::Refused));
    }
    for cut in [&save[..0], &save[..10], &save[..save.len() - 1]] {
        assert_eq!(b.restart(cut, log.clone()), Err(Error::Refused));
    }
    let wrong = b.restart_with([1; 32], &save, log.clone());
    assert_eq!(wrong, Err(Error::Refused));
    assert_eq!(b.restart(&save, log), Ok(()), "the real one still opens");
}
/// Someone keeps last week's save, with a credential that has been replaced since.
#[test]
fn an_older_save_is_refused_even_with_the_log_cut_to_fit() {
    let mut b = bench();
    let old = b.save();
    let old_log = b.log_on_disk();
    b.ro = random(40);
    let new = Secret::new(b.ro.clone());
    b.vault.put(b.slot.clone(), Access::Read, new).unwrap();
    let save = b.save();
    let log = b.log_on_disk();
    assert_eq!(b.restart(&old, log.clone()), Err(Error::Refused));
    assert_eq!(b.restart(&old, old_log), Err(Error::Refused), "cut log");
    let mut edited = log.clone();
    edited.retain(|e| !e.event.starts_with("saved") || e.hash == old_line(&log).hash);
    assert_eq!(b.restart(&old, edited), Err(Error::Refused), "edited log");
    assert_eq!(b.restart(&save, log), Ok(()));
    assert!(b.still_works());
}
fn old_line(log: &[Entry]) -> &Entry {
    log.iter().find(|e| e.event.starts_with("saved")).unwrap()
}
/// The power goes at the worst moments. One of the two saves on the disk must always open.
#[test]
fn a_crash_during_a_save_never_locks_the_owner_out() {
    // After the new block is written, before the log names it.
    let mut b = bench();
    let old = b.save();
    let (log, heads) = (b.log_on_disk(), b.outside.heads.lock().unwrap().clone());
    let new = b.save();
    *b.outside.heads.lock().unwrap() = heads.clone();
    assert_eq!(b.restart(&new, log.clone()), Err(Error::Refused));
    assert_eq!(b.restart(&old, log), Ok(()));
    assert!(b.still_works());
    // After the line is on the disk, before the head is outside. Nothing proves the line,
    // so the older block is the one that opens.
    let mut b = bench();
    let old = b.save();
    let heads = b.outside.heads.lock().unwrap().clone();
    let new = b.save();
    let log = b.log_on_disk();
    *b.outside.heads.lock().unwrap() = heads;
    assert_eq!(b.restart(&new, log.clone()), Err(Error::Refused));
    assert_eq!(b.restart(&old, log), Ok(()));
    assert!(b.still_works());
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Trouble {
    DiskFull,
    OutsideGone,
    /// It comes back later, and the log is sent again.
    OutsideGoneForAWhile,
    /// It keeps the head, but its answer never arrives.
    AnswerLost,
}
/// The caller keeps both blocks after an error. Whatever went wrong, exactly one of them opens.
#[test]
fn after_a_failed_save_one_of_the_two_blocks_always_opens() {
    use Trouble::*;
    for (trouble, new_opens) in [
        (DiskFull, false),
        (OutsideGone, false),
        (OutsideGoneForAWhile, true),
        (AnswerLost, true),
    ] {
        let mut b = bench();
        let old = b.save();
        let mut new = Vec::new();
        b.outside
            .cut(!matches!(trouble, OutsideGone | OutsideGoneForAWhile));
        b.outside
            .deaf
            .store(trouble == AnswerLost, Ordering::SeqCst);
        let failed = b.vault.save(|bytes| {
            new = bytes.to_vec();
            trouble != DiskFull
        });
        assert_eq!(failed, Err(Error::Refused));
        b.outside.cut(true);
        b.outside.deaf.store(false, Ordering::SeqCst);
        if trouble == OutsideGoneForAWhile {
            assert!(b.vault.keep_log());
        }
        let log = b.log_on_disk();
        let opened = [&old, &new].map(|save| {
            let heads = b.outside.heads.lock().unwrap().clone();
            let out = b.restart(save, log.clone()).is_ok() && b.still_works();
            *b.outside.heads.lock().unwrap() = heads;
            out
        });
        assert_eq!(opened, [!new_opens, new_opens], "{trouble:?}");
    }
}
#[test]
fn a_collapsed_vault_cannot_be_restored() {
    let mut b = bench();
    let save = b.save();
    let before = b.log_on_disk();
    b.vault.collapse("test");
    assert_eq!(b.vault.save(|_| true), Err(Error::Collapsed));
    assert!(b.vault.keep_log());
    let log = b.log_on_disk();
    assert_eq!(b.restart(&save, log), Err(Error::Refused));
    let hidden = b.restart(&save, before);
    assert_eq!(hidden, Err(Error::Refused), "with the collapse cut off");
}
#[test]
fn a_restore_needs_the_beacon_the_outside_copy_and_an_empty_vault() {
    let mut b = bench();
    let save = b.save();
    let log = b.log_on_disk();
    let twice = b.vault.restore(&save, log.clone());
    assert_eq!(twice, Err(Error::Refused), "over a vault in use");
    b.outside.cut(false);
    assert_eq!(b.restart(&save, log.clone()), Err(Error::Refused));
    b.outside.cut(true);
    b.outside.blind.store(true, Ordering::SeqCst);
    let unread = b.restart(&save, log.clone());
    assert_eq!(
        unread,
        Err(Error::Refused),
        "the newest head cannot be read"
    );
    b.outside.blind.store(false, Ordering::SeqCst);
    b.sky.cut(false);
    assert_eq!(b.restart(&save, log.clone()), Err(Error::Refused));
    b.sky.cut(true);
    assert_eq!(b.restart(&save, Vec::new()), Err(Error::Refused), "no log");
    assert_eq!(b.restart(&save, log), Ok(()));
}
#[test]
fn a_restore_says_how_many_credentials_the_save_does_not_have() {
    let mut b = bench();
    let save = b.save();
    for n in ["one", "two"] {
        let s = slot("org", n);
        b.vault.put(s, Access::Read, Secret::new(vec![1])).unwrap();
    }
    let log = b.log_on_disk();
    assert_eq!(b.restart(&save, log), Ok(()));
    let said = "restored 2 credentials; 2 stored since the save may be missing; 0 unproven log lines left out";
    assert_eq!(b.last_event(), said);
}
#[test]
fn odd_names_and_every_kind_survive_a_restart() {
    use Kind::*;
    let mut b = bench();
    let names = [
        "",
        " ",
        "\0",
        "a\nsaved 00",
        "é漢🙂",
        "x".repeat(9000).as_str(),
    ]
    .map(String::from);
    let kinds = [Token, ApiKey, Password, SshKey, Certificate, Other];
    let slots: Vec<Slot> = names
        .into_iter()
        .zip(kinds)
        .map(|(n, kind)| Slot {
            org: n.clone(),
            account: "a".into(),
            name: n,
            kind,
        })
        .collect();
    for (i, s) in slots.iter().enumerate() {
        let secret = Secret::new(vec![i as u8; i]);
        b.vault.put(s.clone(), Access::Read, secret).unwrap();
    }
    let save = b.save();
    let log = b.log_on_disk();
    assert_eq!(b.restart(&save, log), Ok(()));
    for (i, s) in slots.iter().enumerate() {
        b.vault.allow("a1", s, Access::Read);
        let m = *b.machine.verifying_key();
        let mut l = b.vault.issue::<ReadOnly>("a1", s, m).unwrap();
        let p = l.present_read(&b.machine, b"");
        assert_eq!(b.matches(&p, &vec![i as u8; i]), Ok(true), "{s:?}");
    }
}
/// The chain has no key, so anybody can add lines that fit. Lines past the newest head kept outside
/// must not choose the save.
#[test]
fn a_forged_end_of_the_log_cannot_bring_back_an_older_save() {
    let mut b = bench();
    let old = b.save();
    let old_name = old_line(&b.log_on_disk()).event.clone();
    b.vault.revoke("a1");
    let new = b.save();
    let log = b.log_on_disk();
    let takes_back = "refused, so the use or change above did not happen: made up";
    for lines in [vec![old_name.as_str()], vec![takes_back]] {
        let mut forged = log.clone();
        for event in lines {
            let mut h = Sha256::new();
            h.update(forged.last().unwrap().hash);
            h.update(Duration::ZERO.as_nanos().to_be_bytes());
            h.update(event.as_bytes());
            forged.push(Entry {
                at: Duration::ZERO,
                event: event.into(),
                hash: h.finalize().into(),
            });
        }
        assert!(audit_complete(&forged, &b.outside.last()), "it fits");
        assert_eq!(b.restart(&old, forged.clone()), Err(Error::Refused));
        let heads = b.outside.heads.lock().unwrap().clone();
        assert_eq!(b.restart(&new, forged), Ok(()));
        let made_up = |e: &Entry| e.event.contains("made up");
        assert!(!b.vault.log().iter().any(made_up), "nor does it stay");
        *b.outside.heads.lock().unwrap() = heads;
    }
}
