#!/bin/sh
set -eu

mkdir -p /run/sshd /run/colab-share
chmod 0755 /run/sshd /run/colab-share

if [ ! -r /etc/colab-share/private/hostkey/ssh_host_ed25519_key ]; then
  echo "colab-share: missing mounted SSH host key" >&2
  exit 1
fi
cp /etc/colab-share/private/hostkey/ssh_host_ed25519_key /run/colab-share/ssh_host_ed25519_key
chown root:root /run/colab-share/ssh_host_ed25519_key
chmod 0600 /run/colab-share/ssh_host_ed25519_key

# Write broker config into container tmpfs so non-interactive SSH commands work
# even without shell startup scripts or inherited environment variables.
python3 - <<"PY"
import json, os
cfg = {
    "broker_url": os.environ.get("COLAB_SHARE_BROKER_URL", "http://broker:8787"),
    "broker_token": os.environ.get("COLAB_SHARE_BROKER_TOKEN", ""),
}
with open("/run/colab-share/broker.json", "w", encoding="utf-8") as fh:
    json.dump(cfg, fh)
os.chmod("/run/colab-share/broker.json", 0o644)
PY

printf "COLAB_SHARE_NAME=%s\n" "${COLAB_SHARE_NAME:-sandbox}" > /run/colab-share/meta.env
chmod 0644 /run/colab-share/meta.env

# Ensure guest home directory and Colab SSH key exist on the persistent volume.
chown colab:colab /home/colab
# The persistent home may contain guest-created links. Initialize it as the guest.
runuser -u colab -- sh -eu <<'GUEST'
mkdir -p /home/colab/.ssh /home/colab/.config/colab-cli /home/colab/work
chmod 0700 /home/colab/.ssh /home/colab/.config/colab-cli

if [ ! -f /home/colab/.ssh/id_ed25519 ]; then
  ssh-keygen -q -t ed25519 -N "" -C "colab-share-runtime" -f /home/colab/.ssh/id_ed25519
  chmod 0600 /home/colab/.ssh/id_ed25519
  chmod 0644 /home/colab/.ssh/id_ed25519.pub
fi

if [ ! -f /home/colab/.bash_profile ]; then
  cat <<"EOF" > /home/colab/.bash_profile
export PATH="/usr/local/bin:/usr/bin:/bin"
export PYTHON_KEYRING_BACKEND="colab_share_keyring.BrokerKeyring"
[ -f ~/.bashrc ] && . ~/.bashrc
[ -r /etc/profile.d/colab-share-motd.sh ] && . /etc/profile.d/colab-share-motd.sh
cd ~/work 2>/dev/null || true
EOF
fi

if [ ! -f /home/colab/.bashrc ]; then
  cat <<"EOF" > /home/colab/.bashrc
export PATH="/usr/local/bin:/usr/bin:/bin"
export PYTHON_KEYRING_BACKEND="colab_share_keyring.BrokerKeyring"
PS1='colab@sandbox:\w\$ '
EOF
fi
GUEST

exec /usr/sbin/sshd -D -e -f /etc/colab-share/sshd_config
