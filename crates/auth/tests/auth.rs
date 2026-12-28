use currawong_auth::{
    generate, publishable, seed_txt, seed_txt_error, sign, sign_message, sign_outbound,
    AuthChecker, KeyStore, StoredKey,
};
use currawong_core::{Direction, MessageId};
use currawong_spool::{Envelope, SpoolState};
use std::net::{IpAddr, Ipv4Addr};
use time::OffsetDateTime;

const DAY: u64 = 24 * 60 * 60;

fn message() -> Vec<u8> {
    b"From: user@example.test\r\n\
To: dest@example.test\r\n\
Subject: hello\r\n\
Date: Wed, 14 Oct 2026 01:00:00 +0000\r\n\
Message-ID: <1@example.test>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
hello\r\n"
        .to_vec()
}

fn envelope(from: &str) -> Envelope {
    Envelope {
        id: MessageId("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()),
        tenant_id: Some("local".into()),
        authenticated_as: None,
        mail_from: from.into(),
        rcpt_to: vec!["dest@example.test".into()],
        received_at: OffsetDateTime::now_utc(),
        remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        helo: "client.example.test".into(),
        attempts: 0,
        next_attempt_at: None,
        state: SpoolState::Incoming,
        direction: Direction::Inbound,
        tls_version: None,
        tls_cipher: None,
        rcpt_status: Vec::new(),
        prepend_headers: Vec::new(),
        dsn_sent: false,
        tls: Default::default(),
        pipeline: "pending".into(),
    }
}

/// An activated key, as after `dkim activate`.
fn key(selector: &str, algorithm: &str) -> StoredKey {
    let mut key = generate("local", "example.test", selector, algorithm).unwrap();
    key.active = true;
    key
}

fn checker_with(keys: &[&StoredKey]) -> AuthChecker {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    for key in keys {
        seed_txt(checker.cache(), &key.dns_name(), &key.public_txt).unwrap();
    }
    seed_txt(checker.cache(), "example.test", "v=spf1 +all").unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=none").unwrap();
    checker
}

fn dkim_results(results: &currawong_core::AuthResults) -> Vec<&str> {
    results
        .dkim
        .iter()
        .map(|item| item.result.as_str())
        .collect()
}

#[tokio::test]
async fn signed_fixture_is_dkim_pass_and_dmarc_pass() {
    let key = key("ed", "ed25519");
    let signed = sign_message(&message(), &key).unwrap();
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(
        checker.cache(),
        "ed._domainkey.example.test",
        &key.public_txt,
    )
    .unwrap();
    seed_txt(
        checker.cache(),
        "example.test",
        "v=spf1 ip4:203.0.113.5 -all",
    )
    .unwrap();
    seed_txt(
        checker.cache(),
        "_dmarc.example.test",
        "v=DMARC1; p=reject; adkim=r; aspf=r",
    )
    .unwrap();
    let results = checker.check(&signed, &envelope("user@example.test")).await;
    assert_eq!(
        results.dkim.first().map(|item| item.result.as_str()),
        Some("pass"),
        "{}",
        results.header
    );
    assert_eq!(results.dmarc.result, "pass", "{}", results.header);
    assert!(
        results.header.to_ascii_lowercase().contains("dkim=pass"),
        "{}",
        results.header
    );
}

#[tokio::test]
async fn spoofed_from_with_reject_policy_fails_dmarc() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(checker.cache(), "attacker.test", "v=spf1 -all").unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=reject").unwrap();
    let results = checker
        .check(&message(), &envelope("spoof@attacker.test"))
        .await;
    assert_eq!(results.dmarc.result, "fail", "{}", results.header);
    assert_eq!(results.dmarc_policy, "reject", "{}", results.header);
}

/// Review finding 1: the attacker's MAIL FROM is echoed into our own header
/// as `smtp.mailfrom=`, so parsing the rendered header for `policy.dmarc=`
/// let `MAIL FROM:<policy.dmarc=none@attacker.test>` downgrade p=reject.
#[tokio::test]
async fn mail_from_cannot_spoof_the_dmarc_policy() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(checker.cache(), "attacker.test", "v=spf1 -all").unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=reject").unwrap();
    let results = checker
        .check(&message(), &envelope("policy.dmarc=none@attacker.test"))
        .await;
    assert_eq!(results.dmarc.result, "fail", "{}", results.header);
    assert_eq!(results.dmarc_policy, "reject", "{}", results.header);
}

/// RFC 7208 section 2.4: bounces are SPF checked as postmaster@HELO.
#[tokio::test]
async fn null_sender_is_checked_against_the_helo_domain() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(
        checker.cache(),
        "client.example.test",
        "v=spf1 ip4:203.0.113.5 -all",
    )
    .unwrap();
    let results = checker.check(&message(), &envelope("")).await;
    assert_eq!(results.spf.result, "pass", "{}", results.header);
    assert!(
        results
            .header
            .contains("smtp.mailfrom=postmaster@client.example.test"),
        "{}",
        results.header
    );
}

#[tokio::test]
async fn sign_round_trip_rsa_and_ed25519() {
    for key in [key("ed", "ed25519"), key("currawong", "rsa")] {
        let signed = sign_message(&message(), &key).unwrap();
        assert!(signed
            .windows(14)
            .any(|window| window.eq_ignore_ascii_case(b"DKIM-Signature")));
        let checker = checker_with(&[&key]);
        let results = checker.check(&signed, &envelope("user@example.test")).await;
        assert_eq!(
            dkim_results(&results),
            vec!["pass"],
            "{} {}",
            key.algorithm,
            results.header
        );
    }
}

#[tokio::test]
async fn sign_dual_signs_with_rsa_and_ed25519() {
    let ed = key("ed", "ed25519");
    let rsa = key("rsa", "rsa");
    let headers = sign(&message(), &[rsa.clone(), ed.clone()]).unwrap();
    assert_eq!(headers.matches("DKIM-Signature:").count(), 2, "{headers}");
    let mut signed = headers.into_bytes();
    signed.extend_from_slice(&message());
    let results = checker_with(&[&ed, &rsa])
        .check(&signed, &envelope("user@example.test"))
        .await;
    assert_eq!(
        dkim_results(&results),
        vec!["pass", "pass"],
        "{}",
        results.header
    );
}

#[test]
fn sign_rsa_keys_are_2048_bit_and_names_are_per_domain() {
    use aws_lc_rs::rsa::KeyPair;
    let key = generate("tenant-a", "Example.Test.", "s1", "rsa").unwrap();
    let private = KeyPair::from_pkcs8(&key.private_key).unwrap();
    assert_eq!(private.public_modulus_len() * 8, 2048);
    assert_eq!(key.domain, "example.test");
    assert_eq!(key.tenant_id, "tenant-a");
    assert_eq!(key.dns_name(), "s1._domainkey.example.test");
    assert!(generate("t", "example.test", "bad selector", "ed25519").is_err());
    assert!(generate("t", "example.test", "s", "dsa").is_err());
}

#[test]
fn sign_debug_output_never_contains_the_private_key() {
    let key = key("ed", "ed25519");
    let printed = format!("{key:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
    let der = format!("{:?}", key.private_key.as_slice());
    assert!(!printed.contains(&der[1..20]), "{printed}");
}

#[test]
fn sign_store_keeps_tenants_apart_and_rejects_duplicate_selectors() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::open(&dir.path().join("keys.sqlite"), &dir.path().join("kek")).unwrap();
    store.insert(&key("s1", "ed25519")).unwrap();
    store.insert(&key("s2", "rsa")).unwrap();
    assert!(store.insert(&key("s1", "ed25519")).is_err());
    let now = currawong_auth_now();
    assert_eq!(
        store
            .signing_keys("local", "example.test", now)
            .unwrap()
            .len(),
        2
    );
    assert!(store
        .signing_keys("other", "example.test", now)
        .unwrap()
        .is_empty());
    let raw = message();
    assert!(sign_outbound(&store, &raw, "other").unwrap().is_empty());
    let headers = sign_outbound(&store, &raw, "local").unwrap();
    assert_eq!(headers.matches("DKIM-Signature:").count(), 2, "{headers}");
}

#[test]
fn sign_missing_kek_is_not_silently_regenerated() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("keys.sqlite");
    let kek = dir.path().join("kek");
    let store = KeyStore::open(&db, &kek).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kek).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    store.insert(&key("s1", "ed25519")).unwrap();
    std::fs::remove_file(&kek).unwrap();
    let err = KeyStore::open(&db, &kek).err().expect("must refuse");
    assert!(err.contains("missing"), "{err}");
    assert!(!kek.exists());
}

/// Re-review finding 9: blobs are bound to their row, legacy blobs are
/// refused and the database is created 0600.
#[test]
fn sign_key_blobs_are_bound_to_their_row() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("keys.sqlite");
    let store = KeyStore::open(&db, &dir.path().join("kek")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&db).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    store.insert(&key("s1", "ed25519")).unwrap();
    store.insert(&key("s2", "ed25519")).unwrap();
    assert_eq!(
        store
            .publishable_keys("local", "example.test", 0)
            .unwrap()
            .len(),
        2
    );
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE dkim_keys SET private_key_enc = (SELECT private_key_enc FROM dkim_keys WHERE selector = 's1') WHERE selector = 's2'",
        [],
    )
    .unwrap();
    let err = store
        .publishable_keys("local", "example.test", 0)
        .unwrap_err();
    assert!(err.contains("another row"), "{err}");
    conn.execute(
        "UPDATE dkim_keys SET private_key_enc = substr(private_key_enc, 5) WHERE selector = 's2'",
        [],
    )
    .unwrap();
    let err = store
        .publishable_keys("local", "example.test", 0)
        .unwrap_err();
    assert!(err.contains("legacy"), "{err}");
}

fn currawong_auth_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// #21: after rotation the new selector signs, and mail signed with the old
/// one still verifies against the records we publish for seven days.
#[tokio::test]
async fn sign_rotation_keeps_old_selector_valid_for_seven_days() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::open(&dir.path().join("keys.sqlite"), &dir.path().join("kek")).unwrap();
    store.insert(&key("2026a", "ed25519")).unwrap();
    let raw = message();
    let mut before = sign_outbound(&store, &raw, "local").unwrap().into_bytes();
    before.extend_from_slice(&raw);
    assert!(String::from_utf8_lossy(&before).contains("s=2026a"));

    // A new selector is pending until activated: it is published, not used.
    let now = currawong_auth_now();
    let next = generate("local", "example.test", "2026b", "ed25519").unwrap();
    assert_eq!(next.state(), "pending");
    store.insert(&next).unwrap();
    let pending = sign_outbound(&store, &raw, "local").unwrap();
    assert!(
        pending.contains("s=2026a") && !pending.contains("s=2026b"),
        "{pending}"
    );
    assert!(store
        .publishable_keys("local", "example.test", now)
        .unwrap()
        .iter()
        .any(|item| item.selector == "2026b" && item.state() == "pending"));
    store.activate(&next.id, now).unwrap();
    // Activation clears the decrypted-key cache straight away.
    let after = sign_outbound(&store, &raw, "local").unwrap();
    assert!(
        after.contains("s=2026b") && !after.contains("s=2026a"),
        "{after}"
    );

    for (offset, old_valid) in [(6 * DAY, true), (8 * DAY, false)] {
        let published = store
            .publishable_keys("local", "example.test", now + offset)
            .unwrap();
        let refs: Vec<&StoredKey> = published.iter().collect();
        let results = checker_with(&refs)
            .check(&before, &envelope("user@example.test"))
            .await;
        let expected = if old_valid { "pass" } else { "permerror" };
        assert_eq!(
            dkim_results(&results).first().copied(),
            Some(expected),
            "day {} {}",
            offset / DAY,
            results.header
        );
        assert!(published.iter().any(|item| item.selector == "2026b"));
    }
}

#[test]
fn sign_retired_selector_stays_publishable_for_seven_days() {
    let dir = tempfile::tempdir().unwrap();
    let store = KeyStore::open(&dir.path().join("keys.sqlite"), &dir.path().join("kek")).unwrap();
    let mut key = key("ed", "ed25519");
    key.created_at = 1_000;
    store.insert(&key).unwrap();
    let now = 2_000;
    store.retire(&key.id, now).unwrap();
    assert!(store
        .publishable_keys("local", "example.test", now + 6 * DAY)
        .unwrap()
        .iter()
        .any(|item| item.selector == "ed"));
    assert!(store
        .signing_keys("local", "example.test", now + 6 * DAY)
        .unwrap()
        .is_empty());
    assert!(store
        .publishable_keys("local", "example.test", now + 8 * DAY)
        .unwrap()
        .is_empty());
    let mut retired = key.clone();
    retired.active = false;
    retired.retired_at = Some(now);
    assert!(publishable(&retired, now + 6 * DAY));
    assert!(!publishable(&retired, now + 8 * DAY));
}

/// ARC seal carries our real results and verifies; a second hop chains on
/// with i=2 and cv=pass.
#[tokio::test]
async fn sign_arc_seal_verifies_and_chains() {
    let sealer = generate("_gateway", "currawong.example.test", "arc", "rsa").unwrap();
    let gateway = checker_with(&[&sealer]);
    let raw = message();
    let first = gateway
        .check_and_seal(&raw, &envelope("user@example.test"), Some(&sealer))
        .await;
    assert!(first.header.contains("ARC-Seal: i=1;"), "{}", first.header);
    assert!(
        first
            .header
            .contains("ARC-Authentication-Results: i=1; currawong.example.test;")
            && first.header.contains("spf=pass"),
        "{}",
        first.header
    );
    let mut hop1 = first.header.into_bytes();
    hop1.extend_from_slice(&raw);

    let next = AuthChecker::offline("mx2.example.test").unwrap();
    seed_txt(next.cache(), &sealer.dns_name(), &sealer.public_txt).unwrap();
    seed_txt(next.cache(), "example.test", "v=spf1 +all").unwrap();
    let second = next
        .check_and_seal(&hop1, &envelope("user@example.test"), Some(&sealer))
        .await;
    assert_eq!(second.arc.result, "pass", "{}", second.header);
    assert!(
        second.header.contains("i=2;") && second.header.contains("cv=pass"),
        "{}",
        second.header
    );
    let mut hop2 = second.header.into_bytes();
    hop2.extend_from_slice(&hop1);
    let third = next.check(&hop2, &envelope("user@example.test")).await;
    assert_eq!(third.arc.result, "pass", "{}", third.header);
}

/// Re-review finding 11: headers added in transit (a second Subject, a Cc
/// or Reply-To that was absent at signing) break the signature.
#[tokio::test]
async fn sign_oversigned_headers_cannot_be_added_in_transit() {
    let key = key("ed", "ed25519");
    let signed = sign_message(&message(), &key).unwrap();
    for added in [
        "Subject: urgent: new bank details\r\n",
        "Reply-To: attacker@evil.test\r\n",
        "Cc: someone@evil.test\r\n",
    ] {
        let text = String::from_utf8(signed.clone()).unwrap();
        let split = text.find("From: user@example.test").unwrap();
        let tampered = format!("{}{added}{}", &text[..split], &text[split..]);
        let results = checker_with(&[&key])
            .check(tampered.as_bytes(), &envelope("user@example.test"))
            .await;
        assert_eq!(
            dkim_results(&results),
            vec!["fail"],
            "{added}: {}",
            results.header
        );
    }
}

#[tokio::test]
async fn malformed_message_still_evaluates_spf() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(
        checker.cache(),
        "example.test",
        "v=spf1 ip4:203.0.113.5 -all",
    )
    .unwrap();
    seed_txt(checker.cache(), "attacker.test", "v=spf1 -all").unwrap();

    // Empty bytes do not parse as an RFC 5322 message, yet SPF depends only on
    // the SMTP envelope and must still run.
    let pass = checker.check(b"", &envelope("user@example.test")).await;
    assert_eq!(pass.spf.result, "pass", "{}", pass.header);
    assert_eq!(pass.spf.detail, "domain=example.test");
    assert!(pass.header.contains("spf=pass"), "{}", pass.header);
    assert_eq!(pass.dmarc.result, "none");

    let fail = checker.check(b"", &envelope("spoof@attacker.test")).await;
    assert_eq!(fail.spf.result, "fail", "{}", fail.header);
    assert_eq!(fail.spf.detail, "domain=attacker.test");
    assert!(fail.header.contains("spf=fail"), "{}", fail.header);
}

#[tokio::test]
async fn bare_postmaster_and_trailing_dot_domains_normalise_for_spf_and_dmarc() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(
        checker.cache(),
        "client.example.test",
        "v=spf1 ip4:203.0.113.5 -all",
    )
    .unwrap();
    seed_txt(
        checker.cache(),
        "example.test",
        "v=spf1 ip4:203.0.113.5 -all",
    )
    .unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=reject").unwrap();

    let mut postmaster_env = envelope("POSTMASTER");
    postmaster_env.helo = "client.example.test.".into();
    let postmaster = checker.check(&message(), &postmaster_env).await;
    assert_eq!(postmaster.spf.result, "pass", "{}", postmaster.header);
    assert_eq!(postmaster.spf.detail, "domain=client.example.test");
    assert!(
        postmaster
            .header
            .contains("smtp.mailfrom=postmaster@client.example.test"),
        "{}",
        postmaster.header
    );

    let trailing = checker
        .check(&message(), &envelope("user@example.test."))
        .await;
    assert_eq!(trailing.spf.result, "pass", "{}", trailing.header);
    assert_eq!(trailing.spf.detail, "domain=example.test");
    assert_eq!(trailing.dmarc.result, "pass", "{}", trailing.header);
}

#[tokio::test]
async fn spf_edge_case_results_and_details() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(checker.cache(), "soft.test", "v=spf1 ~all").unwrap();
    seed_txt(checker.cache(), "neutral.test", "v=spf1 ?all").unwrap();
    seed_txt_error(checker.cache(), "temperr.test");

    for (sender, want_result, want_detail) in [
        ("a@soft.test", "softfail", "domain=soft.test"),
        ("a@neutral.test", "neutral", "domain=neutral.test"),
        ("a@temperr.test", "temperror", "domain=temperr.test"),
        ("a@missing.test", "none", "domain=missing.test"),
    ] {
        let results = checker.check(&message(), &envelope(sender)).await;
        assert_eq!(
            results.spf.result, want_result,
            "{sender}: {}",
            results.header
        );
        assert_eq!(results.spf.detail, want_detail);
    }
}

#[tokio::test]
async fn multiple_dkim_signatures_one_aligned_pass_satisfies_dmarc() {
    let good = key("good", "ed25519");
    let bad = key("bad", "ed25519");
    let wrong_pub = key("bad", "ed25519");
    let raw = message();
    let mut good_sig = sign(&raw, std::slice::from_ref(&good)).unwrap();
    let bad_sig = sign(&raw, std::slice::from_ref(&bad)).unwrap();
    good_sig.push_str(&bad_sig);
    let mut combined = good_sig.into_bytes();
    combined.extend_from_slice(&raw);

    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(checker.cache(), &good.dns_name(), &good.public_txt).unwrap();
    seed_txt(checker.cache(), &bad.dns_name(), &wrong_pub.public_txt).unwrap();
    seed_txt(checker.cache(), "attacker.test", "v=spf1 -all").unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=reject").unwrap();

    let results = checker
        .check(&combined, &envelope("bounce@attacker.test"))
        .await;
    assert_eq!(
        dkim_results(&results),
        vec!["pass", "fail"],
        "{}",
        results.header
    );
    assert_eq!(results.dkim[0].detail, "d=example.test");
    assert!(
        results.dkim[1].detail.starts_with("d=example.test; "),
        "{}",
        results.dkim[1].detail
    );
    assert_eq!(results.dmarc.result, "pass", "{}", results.header);
}

#[tokio::test]
async fn misaligned_third_party_dkim_pass_fails_dmarc_under_reject() {
    let mut third_party = generate("local", "thirdparty.test", "tp", "ed25519").unwrap();
    third_party.active = true;
    let signed = sign_message(&message(), &third_party).unwrap();

    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(
        checker.cache(),
        &third_party.dns_name(),
        &third_party.public_txt,
    )
    .unwrap();
    seed_txt(checker.cache(), "thirdparty.test", "v=spf1 -all").unwrap();
    seed_txt(checker.cache(), "_dmarc.example.test", "v=DMARC1; p=reject").unwrap();

    let results = checker
        .check(&signed, &envelope("sender@thirdparty.test"))
        .await;
    assert_eq!(dkim_results(&results), vec!["pass"], "{}", results.header);
    assert_eq!(results.dkim[0].detail, "d=thirdparty.test");
    assert_eq!(results.dmarc.result, "fail", "{}", results.header);
    assert!(!results.dmarc.detail.is_empty());
    assert_eq!(results.dmarc_policy, "reject");
    assert_eq!(results.dmarc_domain, "example.test");
}

#[tokio::test]
async fn dmarc_subdomain_policy_and_dns_temperror() {
    let checker = AuthChecker::offline("currawong.example.test").unwrap();
    seed_txt(checker.cache(), "attacker.test", "v=spf1 -all").unwrap();
    seed_txt(
        checker.cache(),
        "_dmarc.example.test",
        "v=DMARC1; p=none; sp=reject",
    )
    .unwrap();
    seed_txt_error(checker.cache(), "_dmarc.temperr.test");

    let sub_msg = b"From: user@sub.example.test\r\n\
To: dest@example.test\r\n\
Subject: hi\r\n\
\r\n\
body\r\n";
    let sub = checker
        .check(sub_msg, &envelope("spoof@attacker.test"))
        .await;
    assert_eq!(sub.dmarc.result, "fail", "{}", sub.header);
    assert_eq!(sub.dmarc_policy, "reject", "{}", sub.header);

    let temp_msg = b"From: user@temperr.test\r\n\
To: dest@example.test\r\n\
Subject: hi\r\n\
\r\n\
body\r\n";
    let temp = checker
        .check(temp_msg, &envelope("spoof@attacker.test"))
        .await;
    assert_eq!(temp.dmarc.result, "temperror", "{}", temp.header);
    assert!(!temp.dmarc.detail.is_empty());
}

#[test]
fn new_keys_get_names_of_their_own_and_wait_one_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let (database, kek) = (dir.path().join("dkim.sqlite"), dir.path().join("dkim.kek"));
    let store = KeyStore::open(&database, &kek).unwrap();
    let make = |tenant: &str| {
        let key = generate(tenant, "a.example", "x", "ed25519").unwrap();
        store.insert_new(key, "cw202612").unwrap()
    };
    let first = make("acme").unwrap();
    assert_eq!(first.selector, "cw202612");
    assert!(make("acme").is_none());
    store.activate(&first.id, 1).unwrap();
    // Long retired, and its name is still taken.
    store.retire(&first.id, 2).unwrap();
    let second = make("acme").unwrap();
    assert_eq!(second.selector, "cw202612b");
    assert_eq!(make("globex").unwrap().selector, "cw202612c");
    store.activate(&second.id, 3).unwrap();
    let active = store.active().unwrap();
    let names: Vec<String> = active.iter().map(|key| key.dns_name()).collect();
    assert_eq!(names, ["cw202612b._domainkey.a.example"]);
    assert_eq!(store.signing_keys("acme", "a.example", 4).unwrap().len(), 1);
    store.retire_all("acme", Some("A.example."), 5).unwrap();
    assert!(store
        .signing_keys("acme", "a.example", 6)
        .unwrap()
        .is_empty());
    let other = store.find("globex", "a.example", "cw202612c").unwrap();
    assert_eq!(other.unwrap().state(), "pending");
}

#[test]
fn a_store_whose_key_cannot_be_made_leaves_no_database() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("dkim.sqlite");
    std::fs::write(dir.path().join("file"), b"").unwrap();
    assert!(KeyStore::open(&database, &dir.path().join("file/dkim.kek")).is_err());
    assert!(!database.exists());
}
