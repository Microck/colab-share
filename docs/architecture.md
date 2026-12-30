# how access works

Only share with people you trust, from a host whose network they can use. A dedicated Google account adds another layer of separation, but the guest never holds its login. Check the [Colab usage rules](https://research.google.com/colaboratory/faq.html) before starting a job.

## what a guest can do

The guest can run arbitrary programs as the Linux user `colab`. Everyone with a key to one share has the same home directory, processes, files and runtime keys. Different shares have different volumes, but all shares using the same Google login draw from the same balance. With `--limit`, a guest sees only the units their share has left and the runtimes it started. Without it, they see the account's balance and total number of runtimes.

**The guest never gets a Google token.** The Colab CLI in the sandbox sends its account calls to the broker, which adds the token and calls Colab. The broker allows only these requests.

| request | limit |
| --- | --- |
| read the compute balance | shows only this share's units when it has a limit |
| list runtimes | shows only runtimes this share started |
| start a runtime | refused once the share's units are used up |
| stop a runtime | only runtimes this share started |

It refuses everything else, including Google Cloud, Drive and Colab's request to sign a runtime in as the host. It builds each request itself, never follows redirects and drops Google's response headers.

Colab gives each runtime its own access token. The CLI needs that token to run code and move files, so the guest can copy it and use it outside the sandbox. It opens that one runtime, not the Google account.

A new login omits Drive unless you request `--allow-drive`. Imports must have the Colab scope, and imports with Drive access require explicit permission. The guest cannot use Drive or Cloud permissions either way.

## what stops when

| host action | effect |
| --- | --- |
| `pause` | The broker refuses every Colab account call. SSH stays open. An open runtime keeps running, and the guest can use it until its runtime token expires. |
| the timer ends | The broker refuses every Colab account call and stops the share's runtimes. A web link closes and drops its connections. Plain SSH stays open. |
| the units run out | The broker stops the share's runtimes and refuses new ones. The sandbox stays open. |
| `keys rm` or `invite --rotate-key` | The removed key cannot open a new SSH connection. Existing sessions and multiplexed connections keep working. |
| `down` | Blocks the guest, waits for any allocation in progress, stops the share's runtimes, then removes the containers and broker credentials. Keeps the guest home for the same guest. |
| `down --purge` | Also deletes the volumes, SSH keys and share record. |

If `down` cannot reach Colab, it still closes the share, then exits with an error that names the runtimes to check. Never reuse a retained home with someone else.

## how the unit limit works

Colab reports one hourly rate for the whole account, with a list of what is running. While a share has runtimes, the broker reads both every minute. It also reads them just before and after it starts a runtime, so the rise in the rate is the cost of that runtime. If only your own runtimes change, the difference counts as yours.

If yours and the guest's change between two readings, or yours change before the cost of the guest's new runtime shows up, the broker can't tell them apart. It counts the whole rate against the share until one side changes again, so a limit can stop a share early in that case. It does the same if a guest's runtime still looks free after three minutes.

The broker checks again at the moment the units should run out. If Colab doesn't answer, it keeps counting at the last known rate and tries again every minute. If it can't learn what a new runtime costs within five minutes, it stops the share's runtimes. If your machine sleeps, nothing can stop the runtimes until it wakes. The count is an estimate built from Colab's hourly rate, so it can differ slightly from your bill.

A runtime that costs no compute units, such as one on a free account, doesn't use up the limit. Use `--ttl` as well.

## the web link

`--web` adds two containers. One serves the terminal page and passes SSH traffic to the sandbox. The other runs `cloudflared` with a Cloudflare quick tunnel. Neither has a Google login or a key, and neither publishes a port on your machine.

The guest's key is in the part of the link after the `#`, which browsers don't send to the server. The page uses it to run SSH in the browser, and checks the sandbox's host key from the invite. Cloudflare carries the connection but sees only encrypted SSH. It does deliver the page itself, so you are trusting it not to change the page.

The address alone lets someone see the page, the share's name, when it closes and how many units are left. It doesn't let them in. The full link does, so treat it like a password. `invite --rotate-key` replaces it for new connections.

## where credentials live

The host stores its login under `~/.config/colab-share`. Each active broker gets a read-only copy. The broker runs as uid 65532 with a read-only root and no Linux capabilities. Its guest API listens on port 8787 on the share network. Docker publishes its admin port on host loopback only. Admin requests require a separate secret.

The sandbox runs OpenSSH with public keys only. It mounts the host key and authorized keys read-only. A small change to the pinned Colab CLI sends its account calls to the broker, using a secret that belongs to this share. The broker keeps a list of the runtimes the share started in its own volume, so the list survives a restart. The guest shell has no effective capabilities. SSH forwarding is off, but programs in the sandbox can still make outbound connections to reachable services, including the host and LAN. Use an isolated VM and network policy if you need to restrict egress.

An invite can contain the guest private key. Exchange it privately and verify its source. It pins the SSH host key supplied by the sender. Anyone who can replace the whole invite can replace the pin too. With plain SSH, compare the fingerprint against the host's output over a trusted channel.

## network routes

`tailscale` binds to the host's Tailscale IPv4 address. `ssh` and `both` can publish a port on all interfaces. Set `--transport ssh --bind 127.0.0.1` for local tests. `tailscale-node` runs a separate userspace Tailscale device that forwards port 22 to the sandbox on port 2222. It shares a network namespace with the sandbox and publishes no host SSH port. Review the device's tailnet permissions before sharing it.
