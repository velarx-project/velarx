<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to Velarx

Thank you for helping.  This file is what you need to build the project, run
its tests and send a change.  [README.md](README.md) says what Velarx is and
how to use it; [AGENTS.md](AGENTS.md) has the same rules in the short form
that the coding agents of the project read.

## Build

You need a Rust toolchain, `pkg-config` and the development packages of
sqlite, zstd and openssl (the CRI frontend also needs `protoc`).  To run
containers you need Linux 6.12 or later (6.16 rootless), glibc 2.36 or
later and `crun` 1.30 or later; see "Requirements" in the README.  The
tests also use `varlinkctl` (systemd 255 or later) and `bats`.

```sh
make build-debug          # every binary, debug profile (what the e2e tests run)
make                      # the same, release
make build-client         # the thin client only
make help                 # every target and variable
```

The Makefile is the one entry point.  Use it instead of
a plain `cargo build`: the thin client and the optional services have to be
built with their own flags (`make build-client` is `cargo build -p velarx-bin
--no-default-features --bin velarx-client`).  `cargo build` and `cargo
test` alone build and test the default members of the workspace; the
peer-to-peer service, the REST API frontend and the CRI frontend are built
by `make build-p2p`, `make build-api` and `make build-cri`.

`make setup-env` is optional: it writes a git-ignored `.velarx-dev.mk` that
links with `wild` when it is installed (`make setup-env INSTALL_WILD=1`
installs it with `cargo binstall`), else with `mold`; a release build
prefers `mold`, which merges identical functions.  Builds go through the
`kache` cache when it is installed.

### With Nix

`flake.nix` gives a development shell with what the build and the tests.

```sh
nix develop               # a shell with the tools; then make, cargo as above
nix build .#passt         # pasta alone (./result/bin/pasta)
nix flake update passt-src   # pasta from the latest commit of its repository
nix fmt                   # format the .nix files
```

Rootless containers need the latest release of `pasta`, which is often newer
than the one nixpkgs has, so the shell builds it from the tip of
https://passt.top/passt.  `flake.lock` pins that commit (and nixpkgs): run
`nix flake update passt-src` when a newer pasta is needed and commit the
new `flake.lock`.  Its version is the date and the commit of the tip
(`2026_12_10.f65ebe0`), as upstream names its releases, which is what
velarx compares with the release it needs.

`varlinkctl` is the one of systemd alone: the rest of systemd stays the
system's, the version of the systemd that runs.  `newuidmap` and
`newgidmap` are not in the shell: they need privileges (setuid root or file
capabilities) that nothing of the Nix store has, so they are the system's
(`/usr/bin`, or `/run/wrappers/bin` on NixOS), and the shell says so when
there are none.  The `xz`, `bzip2` and `git` that `ADD` runs are the
system's too (below `/usr`, `/bin` or `/run/current-system/sw/bin`, never
`PATH`): those of the shell are for the tests and the work around them.

The shell sets `TMPDIR` to `/dev/shm/velarx-$UID`, on tmpfs (`VELARX_TMPDIR`
chooses another directory).  Some tests make thousands of files durable:
where `/tmp` is on a disk each `fsync` reaches it, and they take minutes
instead of a fraction of a second.  To run the tests of fs-verity on a file
system that has it, give one in `VELARX_VERITY_DIR` (tmpfs has none).

## The test tiers

| Command | What it runs | When |
| --- | --- | --- |
| `make fmt-check` | `cargo fmt --check` (`make fmt` formats) | every change |
| `cargo test -p PKG`, `make e2e T="..."` | the tests of the area: the packages you touched and the bats files of the area (`tools/tests-for-diff BASE` prints them, `make test-diff BASE=...` runs them) | while you write a series, each commit |
| `make test` | the quick tier: `fmt-check`, `clippy` (every target of the workspace, with `--features fuzzing`), the debug build, then side by side `test-unit` (`cargo test`, velarx-api's tests) and `e2e-rootless` (every bats file but the p2p ones, as your user) | once per series, on its final tree |
| `make check-packages` | `cargo check` of each shipped package on its own, warnings being errors: the debug build is one cargo call, where a package can use what only another one enables | a change to a `Cargo.toml` or to `cfg(feature)` code |
| `make test-full` | everything: the lint tools, `clippy`, one build, then side by side the cargo tests of every package with the tests that wait (`VELARX_SLOW_TESTS=1`) and fs-verity (`VELARX_VERITY_DIR`), the fuzz corpora, the rootless bats files, the p2p ones (`e2e-p2p`, under `P2P_LOCK`) and, with `LEAN=1` only, the Lean proofs (`test-lean`: expensive, so left out by default); then the root bats files (`e2e-root`) | before a push to GitHub, and nightly |
| `make e2e T="..."` | some end to end (bats) files | a change in the area they cover |
| `make licenses-binary` | `THIRD-PARTY-LICENSES.<binary>`: the crates each binary links, with their license texts | a change to the dependencies, a release |
| `make audit` | advisories and licenses of the dependencies (needs `cargo-deny`) | a change to the dependencies |
| `make fuzz FUZZ=name` | one fuzz target (needs `cargo-fuzz`) | a change to a parser |

Useful variants: `make test-unit TESTARGS=pull_tests::` runs one area of the
integration tests, `make test-pkg PKG=velarx-core` one package,
`make test-lint` the lint tests of the sources (licenses, forbidden calls,
no bare issue numbers: name the fact, not `#NNN`; upstream issues are
`owner/repo#NNN` or `podman #NNN`); it fails on a test that keeps its
temporary directory (`tempdir().keep()`, `into_path`, `mem::forget`).
`make test-leaks` runs the library tests of every package (`PKG=name` of one)
in a private `TMPDIR` and fails on the `.tmp*` directories they leave.
`make test-verity VELARX_VERITY_DIR=dir` runs the cargo tests of `make test-unit`
(minutes; `TESTARGS=filter` for fewer) with that directory on a file system
with fs-verity: the tests that need one, spread over several packages and
named for what they check, skip their fs-verity part without it.  The target,
and `make test-full`, fail when `VELARX_VERITY_DIR` is not a directory.
`make test-all` is the old name of `make test-full`.
Binaries and dependency counts are kept small on purpose; there is no size
limit that fails a build: `make bench-startup` prints the stripped sizes, and a
change that is expected to move them says by how much in its commit message.

## One verification per series

A full run takes long, so it is done once per series of commits, on the
tree that is sent, and not again for what did not change:

* While you write the series, run the tests of what you touch: `cargo test
  -p` of the packages and the bats files of the area (`make e2e T="..."`, as
  root `make e2e-root T="..."` for the root ones).  `tools/tests-for-diff
  BASE` prints them for the files changed since BASE; it is a floor, add
  what you know the change touches.  A reviewer runs the same, for the diff
  under review.
* On the final tree of the series, once: `make test`, and `make test-full`
  before a push to GitHub.  Note the tree that passed: `git rev-parse
  HEAD^{tree}`.
* After a rebase, a fixup or an amend, compare the new tree with the one
  that passed.  The same tree hash (a reworded message, a squash, a
  reordering that ends on the same files): nothing runs again.  Otherwise
  `tools/tests-for-diff VERIFIED` (VERIFIED: the commit that passed) gives
  what the difference asks for, and only that runs again; when it says
  `make test` (the difference is in code every bats file runs, or a
  rebase brought in such changes), the quick tier runs again, and
  `make test-full` again only before a push to GitHub.

## The checks before a pull request

The CI of a pull request (`.github/workflows/ci.yml`) runs the lint tools,
the DCO check, the lint of the workflows, clippy, the debug build, the unit
tests and the end to end tier (the `e2e` jobs: the rootless and the p2p bats
files, and the root ones, in a Fedora VM); run these yourself before you push
all the same.  The check to require is `total-success`, which gathers the
result of every job:

```sh
make fmt-check reuse issue-refs docs-check clippy   # format, licenses, bare issue numbers, documents, lints
make build-default PROFILE=debug                    # the build
make test                                           # the quick tier (the thin client too)
make audit                                          # advisories, bans, licenses (needs cargo-deny)
make check-dco BASE=origin/main                     # every commit signed off
```

`make ci` runs most of them, and `make docs-commands` too, which checks the
commands the documents show against the binaries and needs `make
build-debug` first.  On Debian and Ubuntu the system packages are
`build-essential pkg-config libsqlite3-dev libzstd-dev libssl-dev
protobuf-compiler python3 git crun` (the unit tests need the crun binary to
exist, none starts a container).  Run `cargo fetch --locked` once: a lint
test reads `cargo metadata --offline`, which needs the crates of every
platform.  The toolchain is the one `rust-toolchain.toml` pins, which is the
`rust-version` of `Cargo.toml`.  A fast-tier test that needs root, FUSE, a
user namespace or a kernel feature the machine lacks prints `skipped: ...`
and passes; a change to the runtime, the monitor, storage, networking or
the systemd integration also runs the end to end tier (`make e2e`) and says
in its pull request what it ran.  A change to a crate with Lean proofs (the
directories of `tools/verify`) runs `tools/verify/run` for that crate; the
`lean` job runs every proof on such a pull request.

The integration tests are modules of `tests/integration/main.rs`: one
binary, all tests in parallel in one process.  A test must not change the
state of the process (environment, current directory, signals), must not
sleep for a fixed time or poll, and waits for an event (a pidfd, a socket, a
channel).  A test that must wait long runs only with `VELARX_SLOW_TESTS=1`.

## End to end tests

The files of `tests/e2e/bats` run the real binaries, so they need
[`bats`](https://bats-core.readthedocs.io/), the debug binaries, and what
each file says in its header.  Build first, then run them from a copy of the
binaries if another build can replace them meanwhile:

```sh
make build-debug
make e2e-list                                      # the names usable as T=
make e2e T="run-lifecycle kube"                    # rootless, as your user
make e2e T=kube BATS_ARGS="--filter NAME"          # one test of a file
VELARX_BINDIR=/path/to/copy make e2e T=kube        # binaries of a copy
make e2e-root                                      # as root (through sudo)
```

Rootless needs sub ids in `/etc/subuid` and `/etc/subgid`, `newuidmap` and
`newgidmap`, a systemd user session for the files that test the units, and
`/dev/fuse`; the processes of the sub ids run the binaries of the checkout,
so the directories above it are searchable by others (a home directory of
mode 0700 fails `kubeadm-script` and a test of `velarx-content`).  As root
`--userns auto` takes the sub ids of the user `containers` (`composefs`,
`userns/rootfs`).  `make e2e-root` also runs the files that need root (mounts,
fs-verity, cgroups of the system manager); `SUDO=` changes how root is
reached, and it is empty when you already are root.  Without `T` it runs
the files with root tests (`tools/run-bats root`; `tools/run-bats list
root` names them) six at a time: as root a file shares the host, so each
has a default bridge and subnets of its own (`e2e_bridge_toml` of
`tests/e2e/bats/helpers.bash`, in every configuration a root file writes),
units and ports with names and numbers of its own, and
`tests/e2e/run-all.sh` runs the files that cannot share the host (`ALONE`)
with no other file.  A root file that needs a fixed port, unit name or
subnet takes one no other file uses; one that looks at the whole host
(every process of root, every unit) goes in `ALONE`.  `make e2e-rootless`
runs every file but the p2p ones as your user, five at a time, and `make
e2e-p2p` the p2p ones one at a time, holding the lock file `P2P_LOCK`.
The files that pull images need the registries of the tests ([below](#registries-of-the-tests)).
Every file has a work directory, a daemon and a store of its
own under `E2E_TMPDIR` (default `/var/tmp`), so `E2E_JOBS` of them run side
by side; `E2E_LOGDIR` keeps the output of each.

`E2E_TMPDIR` is a directory of a file system without fs-verity, xfs for
one: the stores of the work directories are those where nothing holds the
verity chain, and a file that needs fs-verity makes a store with it itself
(as root on a loop device, rootless in `VELARX_VERITY_DIR`).  On btrfs,
where every file can have fs-verity, the tests of those stores fail
(`system-check`, `sha512-digests`, `signing`, `inline-threshold`,
`verity-digest`, `verity-rootless`); on ext4 `podman diff`, which
`composefs.bats` compares with as root, leaves out the directories above a
changed file.  Where SELinux enforces, a file system made for it is
mounted under `/var/tmp` (`/var/tmp/e2e`) with the label of `/var/tmp` on
its root (`chcon --reference=/var/tmp /var/tmp/e2e`): pasta may not use an
unlabeled directory, so every rootless container with a network fails with
`pasta failed:` and no reason, and elsewhere systemd labels the
directories it makes for the sockets of the units as the policy says of
that path, where it may not make the sockets (`units`, `engine`,
`engine-api`).  Run the files from a cgroup of the user's manager (a terminal
of a desktop session, tmux, `systemd-run --user --scope`), not from a login
session over ssh (`session-N.scope`): a file has a runtime directory of its
own, where the engine finds no manager to ask for a cgroup, and next to a
session scope it may not make one, so its containers get no limits (`spec`,
`api/build-features`); and a root engine started there has the system
manager delegate every controller in the slice of the user, after which the
rootless tests of a refused block IO weight fail until the next boot
(`spec`, `run-podman`).  `tests/e2e/run-all.sh` needs `bc`, `kube.bats`
the PyYAML module of `python3`, and the fs-verity files `setfattr` (the
tests that ask which stubs the overlay follows skip without it).  The files
that drive another tool need a
recent one:
they pass with crun 1.31, the podman remote client 6.2 and crictl 1.37, and
fail with crun 1.30 (`crun-contract`, `run-config`), podman 5.8
(`api/build-features`) and crictl 1.29 (`cri`, `cri-checkpoint`).

`make e2e` runs the debug binaries of `VELARX_BINDIR` (default
`target/debug`) through `tests/e2e/run-all.sh`, which runs the files several at
a time with a timeout (do not use a plain `bats --jobs`). The tests wait for
events, not for time; each file says in its header what it needs.

### Registries of the tests

The files that pull images need two registries, and fail with the command
to run when they do not answer (nothing is skipped).  `tools/test-registries
start` makes and starts both, from nothing, under
`/var/tmp/velarx-test-registries` (a directory argument or
`VELARX_TEST_REGISTRIES` names another; `stop`, `status` and `env` take
the same).  It needs `/usr/bin/registry` (the distribution registry),
`openssl`, `skopeo`, `curl`, the network for the first run, and the debug
build (`VELARX_BINDIR`, default `target/debug`; build first); it runs as
your user:

```
tools/test-registries start
make e2e T="images"
```

`start` writes a throwaway CA and a certificate for `localhost`, starts a
plain HTTP registry on `localhost:5000` and a TLS one on `localhost:5001`,
waits until both answer and fills them: `alpine:chunked` (zstd:chunked
made by `velarx image push`, whose TOCs give the fs-verity digest of every
file; the image of the tests, also in the TLS registry),
`alpine-plain:chunked` (as containers/storage writes it, without those
digests: a layer like that is refused, and the tests of the refusal use
it) and `e2e/alpine:gzip`, all from `VELARX_TEST_ALPINE` (alpine 3.22,
pinned by digest).  Starting twice is harmless, and makes `alpine:chunked`
again with the velarx of the build: its layer states the digest of the
EROFS image velarx makes of it, which changes with the format, so run
`start` again after a change to the format.  `stop` signals only the
processes of its own pid files.

The tests find the registries through `E2E_REGISTRY` (host:port, plain
HTTP, default `localhost:5000`; `E2E_IMAGE` defaults to
`$E2E_REGISTRY/alpine:chunked`), `E2E_TLS_REGISTRY` (the TLS one of the
`--cert-dir` checks, default `localhost:5001`) and `E2E_TLS_CA` (its CA
file, default the one of the default directory).  A second pair, in
another directory and on other ports (`VELARX_TEST_PORT`,
`VELARX_TEST_TLS_PORT`), runs beside the first; `eval
"$(tools/test-registries env DIR)"`, with the same ports set, points the
tests at it.

## Running Upstream Kubernetes and Velarx-cri

`contrib/velarx-cri-local` runs the engine and `velarx-cri` of a build for a
kubelet you start yourself (Kubernetes' `hack/local-up-cluster.sh`), 
and stops them when it ends:

```sh
make build build-cri
contrib/velarx-cri-local --bindir target/release --rm-pods
```

It asks for root through `sudo`, starts both as transient units of the
system manager (`velarx-engine-local.service`, and `velarx-cri-local.socket`
on `/run/velarx/cri.sock`, which starts `velarx-cri` at the first
connection) and follows their journal; Ctrl-C stops them, and
`journalctl -u velarx-engine-local -u velarx-cri-local` keeps what they
logged.  The units get the caller's `PATH` and `SSL_CERT_FILE` (default
`/etc/ssl/certs/ca-certificates.crt`): the environment of a unit has
neither `crun` nor a CA bundle for the OpenSSL of Nix.  `--rm-pods` removes
every pod of the CRI before the stop (without it the containers go on
under their monitors and the next engine follows them again);
`--pod-network` (default `cni:`) and `--sandbox-image` (default
`registry.k8s.io/pause:3.10`) are passed to `velarx-cri`, and
`--cgroup-manager` (default `systemd`) to the engine.  It refuses to
start while `velarx-engine` or `velarx-cri` units of an installation run.
Then, in a checkout of Kubernetes:

```sh
sudo -E env PATH="$PATH" \
  CONTAINER_RUNTIME_ENDPOINT=unix:///run/velarx/cri.sock \
  IMAGE_SERVICE_ENDPOINT=unix:///run/velarx/cri.sock \
  CGROUP_DRIVER=systemd \
  hack/local-up-cluster.sh
```

`CGROUP_DRIVER` is the script's `--cgroup-manager`.

## Rules of the code

* Every source file starts with
  `SPDX-License-Identifier: Apache-2.0`
  and every `*.md` with the same line as an HTML comment (a unit test fails
  without it).  Do not copy code under a license that is not compatible with
  Apache-2.0 (GPL, LGPL); code of another origin keeps its notice and is
  listed in [NOTICE](NOTICE).
* `unsafe` lives in `crates/sys` only (the workspace forbids it elsewhere),
  and the peer-to-peer stack only in `crates/p2p`; lint tests fail otherwise.
* No warnings and no unused symbols: find out why a symbol is unused before
  deleting it.
* Comments only where they are strictly necessary, and no history in them.
  Code that fails after a long time must be easy to debug: errors name what
  failed and on what.
* No backward compatibility with older versions (stores, databases, wire
  formats, configuration): change a format and its readers together.  What
  is not implemented is an error, never silently ignored.
* No polling and no fixed sleeps.  Every knob is a setting of `config.toml`
  and is in `config.toml.example`.
* OCI images are the only ones written (Docker schema 2 ones are read).  Do not add the `regex` crate (`regex-lite` is used).
* Do not commit test generated data.  Add a `.md` file only when it is
  strictly necessary: findings, designs and status go to the issue tracker.

## Commits and sign-off

* One logical change per commit, committed when it is complete.  Do not
  batch unrelated changes.  Every commit builds and passes the tests of
  its area; the series passes `make test` on its final tree (see "One
  verification per series").
* Run `make fmt` before you commit.
* A short subject that says what the commit does, and a body that says why.
* Velarx has no contributor license agreement.  It uses the [Developer
  Certificate of Origin, version 1.1](https://developercertificate.org/):
  every commit has a line

      Signed-off-by: Your Name <you@example.com>

  which `git commit -s` adds from `user.name` and `user.email`.  Forgot it?
  `git commit --amend -s` for the last commit, `git rebase --signoff
  origin/main` for several.  `make check-dco BASE=origin/main` checks the
  commits you made; CI refuses a pull request with an unsigned commit. A
  server that hosts the repository can refuse unsigned pushes with
  `tests/dco-pre-receive.sh` as its `pre-receive` hook (its header says how).
* The copyright of a contribution stays with its author.

## Pull requests

Rebase on the main branch before you open the pull request.  Say what was
wrong or missing, what the change does, how you tested it, and what you
could not test (a root-only file, a kernel feature your machine lacks).
Check `git diff --stat origin/main...HEAD`: it must show only the files of
your change.
