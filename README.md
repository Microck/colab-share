<p align="center">
  <img src=".github/assets/colab-share.svg" width="136" alt="">
</p>

<h1 align="center">colab-share</h1>

<p align="center">give someone you trust an SSH shell with the Colab CLI already signed in.</p>

---

`colab-share` runs a small Linux container on your machine. your guest can copy a script over, run it on Colab and pick up the results later. they can use plain SSH. the Google refresh token stays with a separate broker on the host.

**use a dedicated account.** the guest gets a usable Google access token with the permissions you grant, including Cloud access. they can spend compute units, affect other runtimes and reach services on your network. read [how access works](docs/architecture.md) and [Colab's usage rules](https://research.google.com/colaboratory/faq.html) before sharing.

## install

the host needs Docker with BuildKit or Podman. to build the CLI, use Go 1.27.2 or newer.

```sh
go install github.com/Microck/colab-share/cmd/colab-share@latest
```

## on the host

if you already use `colab --auth adc`, import your application default credentials. the grant needs the `colaboratory` scope. check which permissions the guest will get before starting a share.

```sh
colab-share doctor
colab-share auth --import-adc
colab-share auth --status --json
```

for a fresh login, point `COLAB_SHARE_OAUTH_CONFIG` at the [Colab CLI](https://pypi.org/project/google-colab-cli/)'s installed client config. if it's installed in your Python environment, you can get the path like this.

```sh
export COLAB_SHARE_OAUTH_CONFIG="$(python3 -c 'from importlib.resources import files; print(files("colab_cli") / "oauth_config.json")')"
colab-share auth
```

a fresh login leaves out Drive. importing a grant that already includes Drive requires `--allow-drive`.

start a share called `alex` on your tailnet. the first run builds both images. send the printed connect command privately because the invite contains an SSH private key.

```sh
colab-share up alex --transport tailscale --ttl 4h
```

if alex already has an SSH key, add `--pubkey alex.pub` or `--github USERNAME` to that command. send them the printed SSH command and host fingerprint instead. they only need OpenSSH.

without Tailscale, use `--transport ssh --bind LAN_IP` with an address your guest can reach. leaving the transport on `auto` can publish SSH on every interface. see [network routes](docs/architecture.md#network-routes).

## as the guest

run the command from the host once. the CLI saves the connection, so you can use its name next time.

```sh
colab-share connect cs1_...
```

inside the shell, check the balance and active assignments before starting a job. a GPU spends the host's compute units. use a unique session name and stop only your own runtime.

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

for independent jobs, use a separate `--config` path on every Colab command for that job. an assignment displayed as `[?]` can belong to someone else.

```sh
colab --config ~/work/experiment.json sessions
```

when the results are on your machine, release the runtime.

```sh
colab-share connect alex -- colab stop -s alex-train
```

## host controls

| command | what it does |
| --- | --- |
| `colab-share status alex` | shows SSH sessions, broker activity and expiry |
| `colab-share pause alex` | blocks new token requests |
| `colab-share resume alex` | allows requests again if the share hasn't expired |
| `colab-share ttl alex 30m` | sets a new deadline 30 minutes from now |
| `colab-share invite alex --rotate-key` | replaces the invite key for new logins |
| `colab-share keys ls alex` | lists keys you can remove with `keys rm alex FINGERPRINT` |
| `colab-share down alex` | closes SSH and removes the containers, keeping the home directory |
| `colab-share down alex --purge` | also deletes the share's files and keys |

**the timer only stops new tokens.** existing tokens can still work until Google expires them. stopping a share leaves Colab runtimes running. stop the runtime first and purge the home directory before switching guests.

## development

`make build` writes `bin/colab-share`. run `make test-unit` for the Go tests or `make test` for the full suite. the integration test uses real containers, OpenSSH and the Colab CLI against local OAuth and Colab fixtures. it needs no Google login or GPU.
