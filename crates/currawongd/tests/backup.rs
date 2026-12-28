//! A backup made while the gateway works is enough to start it again after
//! everything but the mail on its way was lost.
#![cfg(unix)]
mod gateway;

use gateway::{gateway, send};
use std::{
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_gateway_starts_again_from_its_backup() {
    let mut gateway = gateway("enabled = false", 1).await;
    let root = gateway.root().to_path_buf();
    let user = [
        "admin",
        "create-user",
        "--email",
        "kit@example.test",
        "--name",
        "Kit",
    ];
    gateway.command(&user).unwrap();
    let key = ["--tenant", "_gateway", "--domain", "example.test"];
    let generate = [&["dkim", "generate", "--selector", "s1"][..], &key].concat();
    gateway.command(&generate).unwrap();
    let records = [&["dkim", "records"][..], &key].concat();
    let published = gateway.command(&records).unwrap();
    assert!(published.contains("s1._domainkey.example.test"));

    let logged = gateway.command(&["admin", "verify-audit"]).unwrap();
    assert!(!logged.contains(" 0 entries"), "{logged}");

    // Mail comes in the whole time.
    let stop = Arc::new(AtomicBool::new(false));
    let (smtp, stopped) = (gateway.smtp, Arc::clone(&stop));
    let sender = tokio::spawn(async move {
        let mut sent = 0;
        while !stopped.load(Ordering::Relaxed) {
            let reply = send(smtp, b"Subject: hello\r\n\r\nhi\r\n").await;
            assert!(reply.unwrap().starts_with("250"));
            sent += 1;
        }
        sent
    });
    gateway.next().await;
    let backup = root.join("backup");
    let to = backup.to_str().unwrap();
    let said = gateway.command(&["backup", to]).unwrap();
    assert!(said.contains(" files, "), "{said}");
    stop.store(true, Ordering::Relaxed);
    assert!(sender.await.unwrap() > 0);

    // Nobody else can read it, and an older backup is never written over.
    let mode = std::fs::metadata(&backup).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let again = gateway.command(&["backup", to]).unwrap_err();
    assert!(again.contains("is there already"), "{again}");
    // The keys are apart from what they protect.
    let below = |part: &str| {
        let relative = root.strip_prefix("/").unwrap();
        backup.join(part).join(relative)
    };
    let (config, data) = (below("config"), below("data"));
    for secret in [
        "currawong.toml",
        "key.pem",
        "state/state.key",
        "state/dkim.kek",
    ] {
        assert!(config.join(secret).is_file(), "{secret}");
        assert!(!data.join(secret).exists(), "{secret}");
    }
    assert!(data.join("state/state.sqlite").is_file());
    assert!(data.join("spool/quarantine/quarantine.sqlite").is_file());
    assert!(!data.join("spool/incoming").exists());

    gateway.stop();
    for lost in ["state", "spool"] {
        std::fs::remove_dir_all(root.join(lost)).unwrap();
    }
    for lost in ["currawong.toml", "cert.pem", "key.pem"] {
        std::fs::remove_file(root.join(lost)).unwrap();
    }
    // A new installation: it starts once, and is ended without tidying up.
    for part in ["currawong.toml", "cert.pem", "key.pem"] {
        std::fs::copy(config.join(part), root.join(part)).unwrap();
    }
    std::fs::create_dir(root.join("state")).unwrap();
    gateway.start_again().await;
    let empty = gateway.command(&["admin", "verify-audit"]).unwrap();
    assert!(empty.contains(" 0 entries"), "{empty}");
    let running = gateway.command(&["restore", to]).unwrap_err();
    assert!(running.contains("stop it first"), "{running}");
    gateway.stop();
    std::fs::remove_file(root.join("currawong.toml")).unwrap();
    let restored = gateway.command(&["restore", to]).unwrap();
    assert!(restored.contains(" files restored, "), "{restored}");
    assert!(restored.ends_with(&logged), "{restored}");
    // Now it is somebody's gateway, and stays that way.
    let in_use = gateway.command(&["restore", to]).unwrap_err();
    assert!(in_use.contains("--replace"), "{in_use}");
    // A damaged database is a reason to restore, and not in the way.
    std::fs::write(root.join("state/state.sqlite"), [7; 9000]).unwrap();
    let damaged = gateway.command(&["restore", to]).unwrap_err();
    assert!(damaged.contains("state.sqlite"), "{damaged}");
    let again = gateway.command(&["restore", to, "--replace"]).unwrap();
    assert!(again.ends_with(&logged), "{again}");
    gateway.start_again().await;
    // The keys open what they sealed, and the log is whole.
    assert_eq!(gateway.command(&records).unwrap(), published);
    let audit = gateway.command(&["admin", "verify-audit"]).unwrap();
    assert_eq!(audit, logged);
    let twice = gateway.command(&user).unwrap_err();
    assert!(twice.contains("kit@example.test"), "{twice}");
    while gateway.delivered.try_recv().is_ok() {}
    assert!(send(smtp, b"Subject: after\r\n\r\nhi\r\n").await.is_some());
    let message = String::from_utf8(gateway.next().await).unwrap();
    assert!(message.contains("Subject: after"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_that_fails_leaves_nothing_behind() {
    let mut gateway = gateway("enabled = false", 1).await;
    let root = gateway.root().to_path_buf();
    let inside = root.join("spool/quarantine/backup");
    // It listens before it has made this.
    std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
    let refused = gateway.command(&["backup", inside.to_str().unwrap()]);
    let refused = refused.unwrap_err();
    assert!(refused.contains("choose a place outside it"), "{refused}");
    assert!(!inside.exists());

    // A database that cannot be copied whole. With the gateway running, or
    // one of these left by it, SQLite would repair the damage.
    gateway.stop();
    for log in ["wal", "shm", "journal"] {
        let _ = std::fs::remove_file(root.join(format!("state/tls.sqlite-{log}")));
    }
    std::fs::write(
        root.join("state/tls.sqlite"),
        [&b"SQLite format 3\0"[..], &[7; 9000]].concat(),
    )
    .unwrap();
    let target = root.join("backup");
    let failed = gateway.command(&["backup", target.to_str().unwrap()]);
    let failed = failed.unwrap_err();
    assert!(failed.contains("tls.sqlite"), "{failed}");
    assert!(!target.exists() && !root.join("backup.part").exists());
}
