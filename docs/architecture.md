# how access works

Use a dedicated Google account and a host whose network you can share with the guest. Only use this with people you trust. Check the [Colab usage rules](https://research.google.com/colaboratory/faq.html) before starting a job.

## what a guest can do

The guest can run arbitrary programs as the Linux user `colab`. Everyone with a key to one share has the same home directory, processes, files and runtime keys. Different shares have different volumes, but all shares using the same Google login draw from the same balance. A guest may see or affect other runtimes on that account. There is no per-guest spending limit.

The broker gives the guest a **Google bearer token**. The guest can copy it and use every permission it grants outside the sandbox, including Cloud access. Check the granted scopes with `colab-share auth --status --json`. A new login omits Drive unless you request `--allow-drive`. Imports must have the Colab scope. Imports with Drive access require explicit permission. An import does not narrow the existing grant.

## what stops when

| host action | effect |
| --- | --- |
| `pause` or TTL expiry | The broker refuses new tokens and refreshes. SSH stays open. |
| `keys rm` or `invite --rotate-key` | The removed key cannot open a new SSH connection. Existing sessions and multiplexed connections keep working. |
| `down` | Removes the local containers and broker credentials. Keeps the guest home for the same guest. |
| `down --purge` | Also deletes the volumes, SSH keys and share record. |

None of these actions ends a Google runtime or invalidates a bearer token Google already issued. Stop your own runtime from the guest shell before taking down the share. Never reuse a retained home with someone else.

## where credentials live

The host stores its login under `~/.config/colab-share`. Each active broker gets a read-only copy. The broker runs as uid 65532 with a read-only root and no Linux capabilities. Its guest API listens on port 8787 on the share network. Docker publishes its admin port on host loopback only. Admin requests require a separate secret.

The sandbox runs OpenSSH with public keys only. It mounts the host key and authorized keys read-only. The Python keyring backend uses the share secret to request short-lived credentials and directs Google auth refreshes back to the broker. The guest never needs the host refresh token. The guest shell has no effective capabilities. SSH forwarding is off, but programs in the sandbox can still make outbound connections to reachable services, including the host and LAN. Use an isolated VM and network policy if you need to restrict egress.

An invite can contain the guest private key. Exchange it privately and verify its source. It pins the SSH host key supplied by the sender. Anyone who can replace the whole invite can replace the pin too. With plain SSH, compare the fingerprint against the host's output over a trusted channel.

## network routes

`tailscale` binds to the host's Tailscale IPv4 address. `ssh` and `both` can publish a port on all interfaces. Set `--transport ssh --bind 127.0.0.1` for local tests. `tailscale-node` runs a separate userspace Tailscale device that forwards port 22 to the sandbox on port 2222. It shares a network namespace with the sandbox and publishes no host SSH port. Review the device's tailnet permissions before sharing it.
