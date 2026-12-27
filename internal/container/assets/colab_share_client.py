"""Send google-colab-cli's account calls to the host's broker.

The sandbox never holds a Google token. The CLI authenticates to the broker with
the share's own secret, and the broker adds the Google token before it calls
Colab. Calls to a running runtime still go straight to it, with the token Colab
issued for that runtime.
"""

import json
import sys

import requests

from colab_cli import auth
from colab_cli.client import Client, ColabEnvironment

BROKER_CONFIG_PATH = "/run/colab-share/broker.json"


def refuse(message: str):
    # Print first. `colab sessions` catches SystemExit and would hide the reason.
    print(f"[colab-share] {message}", file=sys.stderr)
    raise SystemExit(1)


class BrokerSession(requests.Session):
    def __init__(self, secret: str):
        super().__init__()
        self.last_notice = None
        self.headers["Authorization"] = f"Bearer {secret}"
        # Proxy settings or a .netrc in the guest's home must not change this route.
        self.trust_env = False

    def request(self, method, url, **kwargs):
        # The broker gives up on a slow allocation after 150 seconds.
        kwargs.setdefault("timeout", 180)
        try:
            response = super().request(method, url, **kwargs)
        except requests.ConnectionError:
            refuse("Could not reach the host's broker. The host may have stopped this share.")
        notice = response.headers.get("X-Colab-Share-Notice")
        if notice and notice != self.last_notice:
            self.last_notice = notice
            print(f"[colab-share] {notice}", file=sys.stderr)
        # Exit here because the CLI would hide the host's reason in a traceback.
        if response.headers.get("X-Colab-Share-Denied"):
            refuse(f"Request refused: {response.json()['error_description']}")
        return response

    @property
    def credentials(self):
        # `colab whoami` asks for the raw Google token.
        refuse("The host keeps the Google token, so this command is unavailable.")


def connect(state) -> None:
    with open(BROKER_CONFIG_PATH, encoding="utf-8") as fh:
        config = json.load(fh)
    url = config["broker_url"]
    session = BrokerSession(config["broker_token"])
    environment = ColabEnvironment(domain=url, api=url, public_api=url)
    state._client = Client(environment, session)
    # Commands that skip the shared client must not start a Google login here.
    auth.get_credentials = lambda *args, **kwargs: session
