<!-- SPDX-License-Identifier: Apache-2.0 -->
# Agents in a sandbox

`velarx-agent` runs an AI agent, or any program you do not trust with your
machine, on one host and with no service to set up:

```sh
velarx-agent run policy.toml -- python3 agent.py
```

The sandbox is a rootless container with no network, no capability and none
of the secrets of the policy.  Its only way out is one process on the host, the
broker, which lets the calls of the policy through, adds the secrets to them and
records each one.  The run ends with a signed receipt.

The agent can read all that is in its workspace, and send it to the services of
the policy: keep no `.env` file, key or password there, also not in `.git/config`.

## The policy

```toml
# By digest, and verified down to each file (docs/STORAGE.md), unless
# allow_tag and allow_unverified say otherwise.
image = "registry.example.com/agent@sha256:..."
# "gvisor" (the default), "gvisorkvm" (with /dev/kvm) or "container", which
# shares the host's kernel.
wall = "gvisor"
# Where runsc is, when it is in no directory of the system (/usr/local/bin, /usr/bin).
#runsc = "/opt/gvisor/runsc"
# The one directory of the host the agent may change, as /workspace.
workspace = "/home/me/project"
memory = "1g"
pids = 512

[[service]]
name = "github"
upstream = "https://github.com"
allow = ["GET /me/project.git/info/refs?", "POST /me/project.git/git-upload-pack"]

[[service]]
name = "model"
upstream = "https://api.example.com"
secret_file = "/home/me/.secrets/model"
secret_header = "authorization"
secret_prefix = "Bearer "
allow = ["POST /v1/messages"]
```

The agent is user 0 of the sandbox, with no capability: outside it is your own
user, and what the image keeps for another user is closed to it.  Of your
environment velarx gets only what it needs to find its store and to pull the
image (your proxy, `REGISTRY_AUTH_FILE`, `DOCKER_CONFIG`, `SSL_CERT_*`,
`VELARX_SIGNATURE_POLICY`, `VELARX_REGISTRIES_CONF`), and the agent none of it.
`PATH` is not used: programs of the host come from the directories of the system.

A rule is a method and a path: `*` is one segment, a last `**` the rest, and
a `?` at the end lets a query through.  What no rule allows is refused.  A
service gets a few request headers; `headers` names more.  `timeout` is how
many seconds an answer may take to begin (300).

In the sandbox a service is at `$VELARX_AGENT_URL/NAME/`.  `git` finds the
services by their own addresses (`git clone https://github.com/me/project.git`
works as it is), and `pip` uses the one that has `python_index = true`; the
links of that index to other services of the policy are rewritten.

## The receipt

It has the image and its digest, the hash of the policy, the command and its
exit code, each call (also the refused ones), and each file that is new,
changed or deleted, in the workspace and in the container.  It is in
`~/.local/state/velarx-agent`, signed with a key made at the first run
(`~/.config/velarx-agent/key.pem`).  `velarx-agent verify RECEIPT` checks it
with that key.

A file is changed when its content or its mode is: a new time, or a new extended
attribute or ACL, does not show.

What could not be looked at has a line that starts with `NOT RECORDED`.  A
file that cannot be read, or that is too large to hash, has its size and the
time of its last change instead of a hash.

A workspace is refused when it cannot be recorded in full, has a socket, a
FIFO or a setuid file, or overlaps the workspace of another run; when another
file system is mounted in it, or a file in it is a hard link to one outside (as
`uv` and `pnpm` make them: a copy can stay); when other users can enter it,
unless its file system is mounted `nosuid`; and when the receipts or velarx's own
store is in it, or a secret file, a login of a registry, the policy, the key or
gVisor.

A run that is interrupted, or whose receipt cannot be written, has none; the record of its calls, which is
not signed, is `ID.calls` beside the receipts.

## What it does not do

* What the agent writes to `/dev/shm`, to the few files velarx makes for a
  container (`/etc/hosts`) and, in gVisor, to `/tmp` is not in the receipt,
  which says so.
* A file made and deleted during the run is not in the receipt, and neither
  is code that an interpreter reads from a call.
* An answer that has the secret in it is stopped; one that has it encoded is
  not.
* An allowed service sees all that the agent sends it.
* There is no limit of the disk or of the CPU.
* SELinux does not separate the sandbox (`label=disable`).
* If the broker itself is killed, the sandbox is not removed: `velarx ps`
  shows it as `agent-ID`.
