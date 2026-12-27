# Packaging

Currawong ships as a container image, a Debian 12 package, an appliance disk image and a Helm chart. `.github/workflows/release.yml` builds and checks all four. What has and has not been run is in `docs/VALIDATION.md`.

Every form runs the same two binaries: `currawongd` and `currawong-parser-worker`, installed side by side in `/usr/bin` because the daemon looks for the worker next to its own executable. Config lives in `/etc/currawong/currawong.toml`, the spool in `/var/spool/currawong`, and SQLite state (greylist, relay credentials, residency reports) in `/var/lib/currawong`.

## Container

```bash
docker build -t currawong:dev .
```

- Built on `rust:1-bookworm`, run on `gcr.io/distroless/cc-debian12:nonroot` as user 65532. No shell, no package manager.
- Exposes 25, 587, 465, 8443 (admin UI, when `[admin]` is on: [admin.md](admin.md); set `listen = "0.0.0.0:8443"` in a container) and 9090 (metrics, `/healthz`, `/readyz`). `CURRAWONG_METRICS__LISTEN=0.0.0.0:9090` is set in the image.
- `HEALTHCHECK` runs `/usr/bin/currawong-healthcheck`, a std-only probe (`packaging/docker/healthcheck.rs`) that exits 0 only on `HTTP 200` from `/healthz`.
- The bundled config is `config/currawong.example.toml`. Mount your own config, plus `cert.pem` and `key.pem`, at `/etc/currawong`. The STARTTLS listeners do not start without them.
- Ports below 1024 bind as non-root because Docker sets `net.ipv4.ip_unprivileged_port_start=0` in the container network namespace. Under Kubernetes the Helm chart sets the same sysctl.
- Volumes: `/var/spool/currawong` and `/var/lib/currawong`. The spool holds accepted mail; keep it on durable storage.

```bash
docker run -d --name currawong -p 25:25 -p 587:587 -p 465:465 -p 127.0.0.1:9090:9090 \
  -v /srv/currawong/etc:/etc/currawong:ro \
  -v currawong-spool:/var/spool/currawong -v currawong-state:/var/lib/currawong \
  currawong:dev
```

## Debian package

```bash
cargo build --release --locked -p currawongd -p currawong-parser-worker -p currawong-setup-tui --features currawongd/ews
cargo deb -p currawongd --no-build
sudo apt install ./target/debian/currawong_*_amd64.deb
```

`--features currawongd/ews` adds Exchange Web Services, which removes delivered mail from mailboxes on an Exchange Server (`docs/integrations/exchange-remediation.md`). Every package has it. Without it, `mailboxes.exchange_ews` in the configuration stops the daemon with an error.

Build on Debian 12 (or in `rust:1-bookworm`) so the binaries link against bookworm's glibc. `--no-build` is needed because `cargo deb` alone only builds `currawongd`, not the worker and wizard binaries from the other crates.

The package (`[package.metadata.deb]` in `crates/currawongd/Cargo.toml`):

- installs `/usr/bin/currawongd`, `/usr/bin/currawong-parser-worker`, `/usr/sbin/currawong-setup`, and `/etc/currawong/currawong.toml` as a conffile;
- creates the `currawong` system user, `/var/spool/currawong` and `/var/lib/currawong` (0750, `currawong:currawong`) and `/etc/currawong` (0750, `root:currawong`);
- generates a self-signed P-256 certificate for `hostname -f` if `/etc/currawong/cert.pem` and `key.pem` are both missing, so the daemon starts;
- enables and starts `currawongd.service` (`packaging/systemd/currawongd.service`).

The unit runs as `currawong` with only `CAP_NET_BIND_SERVICE`, `ProtectSystem=strict` (only the spool and `/var/lib/currawong` are writable), `NoNewPrivileges=yes`, private `/tmp` and `/dev`, kernel and cgroup protection, `MemoryDenyWriteExecute=yes`, `RestrictNamespaces=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` and `SystemCallFilter=@system-service seccomp landlock_create_ruleset landlock_add_rule landlock_restrict_self` minus `@privileged` and friends. `seccomp` and the three Landlock calls are allowed so the parser worker can apply Landlock and install its own, tighter filter. Check the result with `systemd-analyze security currawongd.service`. YARA rules run on wasmtime's Pulley interpreter (yara-x is built with `pulley`), so nothing is mapped executable at run time and `MemoryDenyWriteExecute=yes` can stay; do not remove it for YARA. Rules with loops over large ranges (`for all i in (0..filesize)`) are much slower interpreted, up to about 18 times; string and regular-expression rules are not affected. See the YARA section of `VALIDATION.md`.

`systemctl reload currawongd` sends SIGHUP, which reloads the certificate and key without closing a listener; if the new files do not load, the old certificate stays in use and the error is logged. To use an ACME CA instead of the self-signed certificate, replace `tls.cert` and `tls.key` with a `[tls.acme]` section (see the example config) and keep `cache_dir` under `/var/lib/currawong` so the unit can write it. The HTTP-01 listener on port 80 works with the existing `CAP_NET_BIND_SERVICE`. Open port 80 to the CA as well as 25, 465 and 587.

Then run `sudo currawong-setup` to write a real config.

## IPv6

The listeners take IPv4 connections only, because a listener on an IPv6 address does not start on a host where IPv6 is turned off. To take mail over IPv6 as well:

1. Change `bind = "0.0.0.0:25"` to `bind = "[::]:25"`, and the same for 587 and 465 if your users or devices reach the gateway over IPv6. `[::]` takes both, and IPv4 senders are still seen by their IPv4 address, so trusted networks and allow lists work as before.
2. Restart the gateway. A reload does not change the listeners.
3. Allow the ports over IPv6 in your firewall. The appliance's own firewall already does.
4. Add your own IPv6 ranges wherever the configuration lists your IPv4 ranges, such as the networks allowed to relay.
5. Only then publish an AAAA record for the MX host name. Once it is there, many senders try IPv6 first.

To give IPv4 and IPv6 different settings, or to use one IPv6 address of the host, keep the IPv4 listener and add a second one on the same port with a name of its own:

```toml
[[listeners]]
name = "inbound-v6"
bind = "[2001:db8::25]:25"
mode = "starttls"
role = "inbound"
```

`[::]` works there too. It takes only IPv6 when another listener has an IPv4 address on the same port.

Sending needs no setting. The gateway tries a receiving server's IPv4 addresses first, then its IPv6 addresses. Large receivers refuse mail over IPv6 from an address that has no reverse DNS name or that SPF does not cover, so set up both if the host sends over IPv6.

## Setup wizard

`currawong-setup` (`crates/setup-tui`, ratatui) is a one-screen terminal form. It asks for the gateway hostname, accepted domains, the next hop (Microsoft 365, Google Workspace or Exchange), the networks allowed to relay, whether to use the local clamd, and whether to write a new self-signed certificate. Tab or the arrows move, Space toggles, Enter on Save writes.

On Save it validates every field, renders a short `/etc/currawong/currawong.toml` through the TOML serialiser (so input cannot add keys; everything else keeps its default), writes it to a temporary file created 0640 and owned by group `currawong`, runs `currawongd --check-config` on that file, and only then renames it over the old config. The certificate and key are generated in-process (rcgen, P-256, 825 days) and written the same way, so neither is ever world-readable. It then enables and restarts `currawongd`.

If the gateway does not start, the wizard shows the last errors it logged, since nobody can log in to the appliance to look until setup is done. `currawongd --check-config`, which the wizard runs as root, creates no files.

With `--firstboot --tty NAME` (the appliance) it also sets the system hostname and the root password (passed to `chpasswd` on stdin), writes `/var/lib/currawong/.setup-complete`, and stops the wizard on the other console. Esc does not leave the wizard on first boot. A serial console reports a 0x0 window, so the wizard falls back to 80x24 there.

## Appliance image

`packaging/appliance/` is an [mkosi](https://github.com/systemd/mkosi) (v25 or later) definition: Debian 12, UEFI with systemd-boot, an 8 GiB ext4 root, `clamav-daemon` and `clamav-freshclam`, nftables (SMTP in, everything else dropped), unattended security upgrades, DHCP on wired interfaces, no SSH server and a locked root account.

```bash
# Needs target/debian/currawong_*_amd64.deb from the step above.
sudo mkosi -C packaging/appliance build
raw=packaging/appliance/mkosi.output/currawong-appliance.raw
qemu-img convert -O qcow2 "$raw" currawong-appliance.qcow2                        # Proxmox, KVM
qemu-img convert -O vmdk -o subformat=streamOptimized "$raw" currawong-appliance.vmdk  # VMware
qemu-img convert -O vhdx "$raw" currawong-appliance.vhdx                          # Hyper-V (Gen 2)
```

On first boot `currawong-firstboot@tty1.service` and `currawong-firstboot@ttyS0.service` run `currawong-setup --firstboot` on the VGA console and the serial console, before the login prompts. Whichever console saves first wins; a lock stops two saves at once, and the other console is then released to its login prompt. The serial instance also serves the EC2 serial console and the CI boot test (`packaging/appliance/serial-expect.py`). `currawongd` stays disabled until the wizard has written a config. ClamAV signatures are downloaded by freshclam on first boot. If clamd was enabled in the wizard, mail is deferred until the signatures arrive and clamd is running, not delivered unscanned.

### AMI (ap-southeast-2)

The raw image boots on Nitro instances in UEFI mode. Import it with the VM Import service role (`vmimport`) and a bucket in Sydney:

```bash
aws s3 cp "$raw" s3://BUCKET/currawong-appliance.raw --region ap-southeast-2
aws ec2 import-snapshot --region ap-southeast-2 \
  --disk-container "Format=RAW,UserBucket={S3Bucket=BUCKET,S3Key=currawong-appliance.raw}"
aws ec2 register-image --region ap-southeast-2 --name currawong-appliance \
  --architecture x86_64 --boot-mode uefi --ena-support --root-device-name /dev/xvda \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=SNAPSHOT_ID}"
```

EC2 has no VGA console. Run the wizard on the EC2 serial console (ttyS0), or pre-seed `/etc/currawong/currawong.toml`, `cert.pem`, `key.pem` and `/var/lib/currawong/.setup-complete` in the image and enable `currawongd.service`.

## ClamAV on Debian

Debian's `clamav-daemon` reads files of up to 25 MB, and the gateway takes messages of up to 50 MiB. What clamd refuses to read goes to quarantine. The setup form raises clamd's limits when it turns clamd on. If you configured the gateway by hand, run this once:

```bash
sudo currawong-setup --clamd-limits
```

It changes `StreamMaxLength`, `MaxFileSize` and `MaxScanSize` in `/etc/clamav/clamd.conf` where they are lower than 64, 64 and 256 MB, and restarts clamd. If you raise `limits.max_message_bytes`, raise them further yourself. The log and the **Health** page say when clamd takes less than the gateway.

## Helm chart

`deploy/helm/currawong/` deploys a StatefulSet with a spool PVC and a state PVC, a `LoadBalancer` service with `externalTrafficPolicy: Local` (client IPs matter for DNSBL, greylisting and rate limits), and liveness and readiness probes on `/healthz` and `/readyz`. Pods run as 65532 with a read-only root filesystem, no capabilities and the `RuntimeDefault` seccomp profile.

ClamAV runs in the same pod: `clamd`, reachable from inside the pod only, and `freshclam`, which keeps the signatures current from `database.clamav.net`. The pod is ready about a minute after its start, once clamd has loaded them. It needs about 1.5 GiB of memory for that, and twice as much for a moment when new ones arrive. If you have a clamd already, set `clamav.enabled=false` and put its address in `config`; in `au` residency mode it has to be in an allowed network.

```bash
kubectl create secret tls currawong-tls --cert=cert.pem --key=key.pem
helm install currawong deploy/helm/currawong --set-file config=my-currawong.toml
```

## Back up

```bash
sudo currawongd backup /srv/backup/currawong-$(date +%F)
```

This copies what the configuration names to a new directory that only you can read. The gateway can go on running: each database is copied in one consistent state and checked. If anything cannot be copied the command fails and leaves nothing behind, so a directory with that name is always a whole backup. It does not delete old ones.

| In the backup | What is in it |
| --- | --- |
| `config` | The configuration, certificates, keys, and the secret files and rules that the configuration names |
| `data` | The databases, held mail, the portal's messages and residency reports |

Files are below these at the path they had, such as `config/etc/currawong/currawong.toml`. Not in the backup:

- mail on its way, which would be sent a second time after a restore
- held mail in an S3 bucket
- settings given as `CURRAWONG_` environment variables

In a container, mount a directory that user 65532 can write to and run it there. `docker exec` starts it with the container's own settings:

```bash
docker exec currawong /usr/bin/currawongd backup /backup/currawong-$(date +%F)
```

The gateway makes these keys itself. They are in `config`. Keep that apart from `data`: whoever has both can read what the keys protect.

| Key | Without it |
| --- | --- |
| `state.key` | Stored secrets have to be entered again, and the audit log no longer verifies |
| `dkim.kek` | The gateway does not start while `dkim.sqlite` has keys in it. Move that file aside, make new keys and publish them |
| `portal.key` | Messages held in the portal cannot be opened, and the gateway does not start while there are any |
| `quarantine-link.key` | A new one is made. Links in digests that were already sent stop working |

To restore on a new machine, install the same version or a newer one, stop the gateway, **empty its directories** and copy each one back. A new installation has already made databases there. What is left of them would be read as the latest changes to the old ones, and the gateway would start without its users, tenants and logs, and without an error.

```bash
from=/srv/backup/currawong-2026-12-28
sudo systemctl stop currawongd
sudo find /var/lib/currawong /var/spool/currawong -mindepth 1 -delete
sudo cp -a $from/config/etc/currawong/. /etc/currawong/
sudo cp -a $from/config/var/lib/currawong/. $from/data/var/lib/currawong/. /var/lib/currawong/
sudo cp -a $from/data/var/spool/currawong/. /var/spool/currawong/
sudo chown -R currawong:currawong /var/lib/currawong /var/spool/currawong
sudo chgrp -R currawong /etc/currawong
sudo systemctl start currawongd
```

Leave out a directory that is not there, and add any other that your configuration names. Then run `sudo currawongd admin verify-audit`. It needs the right key and an unchanged log to succeed, and says how many entries it checked: 0 means that the old databases are not in use.
