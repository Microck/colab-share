<p align="center">
  <img src=".github/assets/colab-share.svg" width="136" alt="">
</p>

<h1 align="center">colab-share</h1>

<p align="center">run the Colab CLI in a sandbox through a browser or over SSH.</p>

---

`colab-share` runs a small Linux container on your machine. your guest can copy a script over, run it on Colab and pick up the results later. they can open it from a link in their browser or use plain SSH. your Google login never enters the container. a separate broker on the host makes the Colab calls for them.

## a note on Google's terms

strictly speaking, Google's [Colab terms of service](https://colab.research.google.com/pro/terms) prohibit providing direct or indirect access to Colab to third parties.

an SSH connection alone doesn't tell you who's behind the keyboard. the SSH server runs on your own machine. you could just as easily be connecting from your laptop while away from home as letting a friend connect.

whether Google can distinguish between those scenarios is unclear. the broker keeps your Google login on the host, but letting a friend run jobs on your account still falls under that restriction.

use responsibly and at your own discretion. check [Colab's usage rules](https://research.google.com/colaboratory/faq.html#disallowed-activities) before you start.

**only grant access to people you trust.** a guest can reach services on your network. read [how access works](docs/architecture.md) before issuing an invite.

<p align="center">
  <img src=".github/assets/how-it-works.png" alt="The guest connects over SSH to a sandbox on your machine, which has no Google token. A separate broker keeps your login and starts or stops the guest's Colab runtimes. The guest's code goes straight from the sandbox to the runtime.">
</p>

## install

the host needs Docker with BuildKit or Podman. guests who open a browser link don't need to install anything.

install from [npm](https://www.npmjs.com/package/colab-share) on macOS or Linux (x64 and arm64) or Windows (x64).

```sh
npm install -g colab-share
colab-share --version
```

to try it without a global install, run `npx colab-share --help`.

if you prefer Go, use Go 1.27.2 or newer.

```sh
go install github.com/Microck/colab-share/cmd/colab-share@latest
```

you can also download a binary from the [latest release](https://github.com/Microck/colab-share/releases/latest).

## on the host

if you already use `colab --auth adc`, import your application default credentials. the grant needs the `colaboratory` scope. the guest can only use it to check the balance and to list, start and stop runtimes from their share.

```sh
colab-share doctor
colab-share auth --import-adc
colab-share auth --status --json
```

for a fresh login, install the [Colab CLI](https://pypi.org/project/google-colab-cli/) and run this. it prints a Google link and asks for the code you get back.

```sh
colab-share auth
```

a fresh login leaves out Drive. importing a grant that already includes Drive requires `--allow-drive`.

### share a link

start a share called `alex` that can spend 20 compute units and closes after 4 hours. the first run builds the images, which takes a few minutes.

```sh
colab-share up alex --web --limit 20 --ttl 4h
```

send the printed link privately. it contains the guest's key, so **anyone with the full link can use the share.** it goes through a free [Cloudflare quick tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/trycloudflare/), so neither of you needs a Cloudflare account and no port is opened on your machine.

Cloudflare can take [20 minutes or more](https://github.com/cloudflare/cloudflared/issues/1835) to publish a new link. `colab-share status alex` shows when it works. quick tunnels also have no uptime guarantee. if the tunnel restarts, the address changes and `colab-share invite alex` prints the new link.

### or use SSH

this starts the share on your tailnet instead. send the printed connect command privately because the invite contains an SSH private key.

```sh
colab-share up alex --transport tailscale --ttl 4h
```

if alex already has an SSH key, add `--pubkey alex.pub` or `--github USERNAME` to that command. send them the printed SSH command and host fingerprint instead. they only need OpenSSH.

without Tailscale, use `--transport ssh --bind LAN_IP` with an address your guest can reach. leaving the transport on `auto` can publish SSH on every interface. see [network routes](docs/architecture.md#network-routes).

## as the guest

if you got a link, open it. you'll see a terminal with Colab ready. drop a file on the page to put it in `work/`, and use **Files** to download your results. if the connection drops, the page reconnects and your terminal keeps running.

you can also use the link from your own terminal. `colab-share connect "https://...#cs1_..."` needs OpenSSH, but not Tailscale.

if you got a `colab-share connect` command, run it once. the CLI saves the connection, so you can use its name next time.

```sh
colab-share connect cs1_...
```

check the balance before starting a job. a GPU spends the host's compute units. if the host set a limit, `colab usage` shows what you have left. use a unique session name and stop only your own runtime.

```sh
colab usage
colab sessions
colab new -s alex-train --gpu T4
echo 'print("hello from Colab")' | colab exec -s alex-train
```

### scripts and files

from your own machine, you can pipe a script into an existing runtime or run one command without opening an interactive shell.

```sh
colab-share connect alex -- colab usage
colab-share connect alex -- colab exec -s alex-train < train.py
```

for file transfers, save an OpenSSH alias. if your SSH config doesn't already load it, add `Include config.d/*.conf` at the top of `~/.ssh/config`.

```sh
colab-share connect alex --save-only --ssh-config
scp train.py colab-share-alex:work/
ssh colab-share-alex 'colab exec -s alex-train -f work/train.py'
ssh colab-share-alex 'colab download -s alex-train /content/results.csv work/results.csv'
scp colab-share-alex:work/results.csv .
```

`work/` lives in the SSH container. use `colab download` there to bring results back from the runtime before you stop it. for long jobs, use `tmux` in the container and reconnect with `tmux attach`.

for independent jobs, use a separate `--config` path on every Colab command for that job. an assignment displayed as `[?]` belongs to another job in the same share.

```sh
colab --config ~/work/experiment.json sessions
```

your runtimes stop when the timer ends or your compute units run out, and files left on them are lost. the Colab CLI warns you when about 15 minutes are left.

when the results are on your machine, release the runtime. `colab whoami` and `colab drivemount` don't work here because they need the host's Google login.

```sh
colab-share connect alex -- colab stop -s alex-train
```

## host controls

| command | what it does |
| --- | --- |
| `colab-share status alex` | shows sessions, expiry and the compute units used |
| `colab-share pause alex` | blocks Colab account calls, including new runtimes |
| `colab-share resume alex` | allows them again if the share hasn't expired |
| `colab-share ttl alex 30m` | sets a new deadline 30 minutes from now |
| `colab-share limit alex 30` | lets the share spend 30 compute units in total, including what it has used |
| `colab-share invite alex --rotate-key` | replaces the invite key for new logins |
| `colab-share keys ls alex` | lists keys you can remove with `keys rm alex FINGERPRINT` |
| `colab-share down alex` | stops the share's Colab runtimes and removes the containers, keeping the home directory |
| `colab-share down alex --purge` | also deletes the share's files and keys |

when the timer ends or the compute units run out, the share's runtimes stop. your own keep running. your machine has to be on for this, so don't let it sleep while a guest's runtime is running.

**pausing doesn't stop a running job.** it blocks account calls, but a guest can keep using a runtime that's already open. use `down` to stop everything. if it can't reach Colab, it still closes the share and names the runtimes you need to check. purge the home directory before switching guests.

## development

`make build` writes `bin/colab-share`. run `make test-unit` for the Go tests or `make test` for the full suite. the integration test uses real containers, OpenSSH and the Colab CLI against local OAuth and Colab fixtures. it opens a real Cloudflare quick tunnel, but needs no Google login or GPU.
