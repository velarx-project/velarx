<!-- SPDX-License-Identifier: Apache-2.0 -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/velarx-dark.svg">
    <img src="docs/velarx.svg" alt="Velarx" width="300">
  </picture>
</p>

# Velarx

Velarx is a Linux container engine written in Rust for managing containers,
pods, images, volumes, and networks, rootful or rootless, with or without a
daemon.

The name comes from Latin *velox* ("swift") and *arx* ("citadel", fortress);
it is pronounced VEL-arks.

Velarx is experimental software and does not keep compatibility between
versions yet. After an upgrade, start from an empty store (`/var/lib/velarx`,
or `~/.local/share/velarx` rootless).

## Why another container engine?

Velarx targets current Linux kernels and uses small, separated Rust binaries.
Image verification, lazy and peer-to-peer pulls, and process confinement are part
of the base architecture while keeping compatibility with existing container
and Kubernetes tooling:

* **Full container and pod lifecycle.** Pull, build, push, sign, run, exec,
  checkpoint/restore, and manage pods, volumes, networks, secrets, and OCI
  artifacts, both rootful and rootless.
* **End-to-end chain of trust.** Signature policies (`policy.json`, sigstore
  or GPG, when configured), content-addressed storage, read-only EROFS layers,
  and fs-verity (where supported by the filesystem) verify complete images
  from the manifest down to every file read ([docs/STORAGE.md](docs/STORAGE.md)).
* **Fast startup with lazy and peer-to-peer pulls.** Start containers on
  `zstd:chunked` images without waiting to download unused files (`--lazy`),
  and optionally pull layers from nearby nodes over QUIC (`velarx-p2p`)
  before hitting a registry.
* **Sandboxed engine components.** The helpers that talk to registries,
  unpack archives, and expose network frontends run in isolated processes
  confined with Landlock and seccomp; the engine verifies everything they
  produce.
* **No required daemon, familiar ecosystem.** Run standalone commands
  directly or through an optional socket-activated Varlink service, with
  separate frontends for the Docker/Podman REST API (`velarx-api`),
  Kubernetes CRI with NRI (`velarx-cri`), Kubernetes YAML (`velarx-kube`),
  and systemd Quadlets (`velarx-quadlet`).

## Quick start

Pull, run, build, and push images:

```sh
velarx image pull docker.io/library/alpine:latest
velarx run --rm alpine echo hello

velarx image build -t registry.example/app:latest .
velarx image push --compression-format zstd:chunked registry.example/app:latest
```

On another host (or from an empty store), start a container lazily on that
`zstd:chunked` image (fetches only the table of contents up front;
`--lazy=on-demand` fetches only the files the container reads, while `--lazy`
/ `--lazy=progressive` completes the rest in the background):

```sh
velarx run --lazy registry.example/app:latest
velarx image list --lazy
```

Use Velarx with existing tooling:

```sh
# Docker / Podman compatible REST API
velarx-api &

# Socket-activated systemd user services
systemctl --user enable --now velarx-engine.socket velarx-api.socket

# Local Kubernetes YAML
velarx-kube play pod.yaml
velarx-kube generate mypod

# Systemd Quadlets (reads /etc/velarx/systemd or ~/.config/velarx/systemd)
velarx-quadlet install web.container
```

For Kubernetes cluster integration (`velarx-cri` with kubelet, CNI, and NRI)
see [docs/CRI.md](docs/CRI.md). For peer-to-peer layer sharing across nodes
(`velarx-p2p`) see [config.toml.example](config.toml.example) and
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md#the-peer-to-peer-swarm).

`velarx --help` lists all commands; man pages and shell completions are built
with `make man`.

## Components

Velarx is split into small binaries that talk over typed Varlink interfaces
(`interfaces/*.varlink`):

| Binary | Role |
| --- | --- |
| `velarx` | CLI and container engine (`velarx varlink` serves the optional engine daemon) |
| `velarx-client` | Thin CLI client of `velarx varlink` built without engine code |
| `velarx-monitor` | Lightweight per-container owner (logs, attach/exec, restarts, health checks) |
| `velarx-registry` | Confined helper for registry transfers, started automatically by the engine |
| `velarx-dir` | Confined helper for local directory sources and archive transfers |
| `velarx-api` | Docker and Podman compatible REST API frontend |
| `velarx-cri` | Kubernetes CRI gRPC server (with NRI support) |
| `velarx-kube` | Confined frontend for `play`, `down`, `generate`, and `apply` of Kubernetes YAML, and `peers` for giving the nodes of a cluster to the services listed in `[kube] peers` (`velarx-p2p`) as peers, and `certificate` for keeping the certificate of a node one that a signer of the cluster gave |
| `velarx-quadlet` | Quadlet generator and unit manager |
| `velarx-agent` | Runs an AI agent in a sandbox with its secrets and network rules outside ([docs/AGENT.md](docs/AGENT.md)); `velarx-agent-relay` is its part inside the sandbox |
| `velarx-p2p` | Optional libp2p/QUIC peer-to-peer content source and overlay network driver |

The Varlink sockets Velarx binds (the engine's, each monitor's
`monitor.sock`, the store, image fetch, registry fetcher and peer-to-peer
services) carry the `user.varlink` extended attribute of the Varlink
specification: `entrypoint` on the socket file and `listen` on the
listening socket.  It is best effort (Linux 7.0+ and a file system that
keeps extended attributes on sockets) and informational only; the REST
API, CRI and other non-Varlink sockets are not tagged.  A socket that
systemd passes is tagged by systemd, if at all.

## Requirements

* **Linux 6.12+** (6.16+ for rootless containers; 7.1+ for path-based
  Landlock UNIX socket confinement) with cgroup v2, EROFS, overlayfs, and
  Landlock.
* **Userspace:** `crun` 1.30+, `catatonit`, glibc 2.36+. For rootless:
  `pasta` 2026_10_02+ (`passt`), `newuidmap`/`newgidmap`, and `/dev/fuse`.
* **Optional:** systemd (for scopes, resource limits, and socket activation),
  CRIU 4.3+ (checkpoint/restore), and an fs-verity filesystem (`ext4`,
  `btrfs`, or `f2fs`).

## Building and installing

You need a Rust toolchain (see `rust-toolchain.toml`), `pkg-config`,
`python3`, and development packages for SQLite, zstd, and OpenSSL (plus
`protoc` for `velarx-cri`). On Fedora:

```sh
sudo dnf install git make gcc python3 pkgconf-pkg-config sqlite-devel \
    libzstd-devel openssl-devel protobuf-compiler rust cargo
make
make man licenses-binary
sudo make install-files PREFIX=/usr
```

`make help` lists all build and test targets (`make test` runs the quick test
tier; `make srpm` and `make rpm` build RPM subpackages, see
[docs/PACKAGING.md](docs/PACKAGING.md)).

## Configuration

Velarx reads only its own configuration in `/etc/velarx` (system) or
`~/.config/velarx` (user); it does not read the configuration of other tools:

* `config.toml`: engine, storage, networking, pull/push, API, and external
  sources/drivers (see [config.toml.example](config.toml.example)).
* `policy.json`: image signature policy in `containers-policy.json(5)`
  format (without one, images are accepted without signature verification;
  see [docs/SIGNING.md](docs/SIGNING.md)).
* `registries.conf`: registry mirrors and transport settings in
  `containers-registries.conf(5)` format, with stricter host/mirror
  isolation ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)); its
  `credential-helpers` list (`docker-credential-NAME` programs and
  `containers-auth.json`, the auth files) says where `login` keeps
  credentials and where they are looked up.

## Documentation

* [docs/AGENT.md](docs/AGENT.md): agents in a sandbox: the policy, the receipt, the limits
* [docs/STORAGE.md](docs/STORAGE.md): storage architecture, EROFS, fs-verity, and lazy pulls
* [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): trust boundaries, confinement, and peer-to-peer security
* [docs/SIGNING.md](docs/SIGNING.md): sigstore and GPG image signing and verification
* [docs/NETWORK.md](docs/NETWORK.md): container networking and external network drivers
* [docs/USERNS.md](docs/USERNS.md): rootless operation and user namespaces
* [docs/CRI.md](docs/CRI.md): Kubernetes CRI server, kubelet setup, CNI, and NRI
* [docs/PACKAGING.md](docs/PACKAGING.md): building and installing RPMs
* [config.toml.example](config.toml.example): annotated configuration reference
* `interfaces/*.varlink`: Varlink interface definitions

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for building, testing, and submitting
changes. Contributions require the
[Developer Certificate of Origin](https://developercertificate.org/) (`git
commit -s`).

## License

Velarx is licensed under the [Apache License, version 2.0](LICENSE).
