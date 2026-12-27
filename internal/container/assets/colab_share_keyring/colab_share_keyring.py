"""Broker-backed Python keyring backend for colab-share sandboxes.

google-colab-cli stores and reads its OAuth2 credentials via the keyring
library under service "google-colab-cli", username "oauth_token". Inside a
colab-share sandbox, this backend intercepts those lookups and asks the host
isolated broker container for a short-lived Google OAuth2 access token.

The host refresh_token never enters the sandbox container. Instead, the
returned authorized_user JSON points token_uri at the broker /token endpoint
with the per-share broker token as refresh_token, so both short CLI calls and
multi-hour Python scripts refresh cleanly while respecting host pause and TTL.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Optional

from jaraco.classes import properties
from keyring.backend import KeyringBackend

SERVICE_NAME = "google-colab-cli"
USERNAME = "oauth_token"
BROKER_CONFIG_PATH = "/run/colab-share/broker.json"
BROKER_CLIENT_ID = "colab-share-broker"

_PATCHED_GOOGLE_AUTH = False


def _ensure_broker_token_uri_hook() -> None:
    """Preserve broker token_uri on broker-issued Credentials.

    google.oauth2.credentials.Credentials.from_authorized_user_info hardcodes
    token_uri to https://oauth2.googleapis.com/token. Wrapping only credentials
    tagged with BROKER_CLIENT_ID lets long-running Python scripts auto-refresh
    past the 1-hour access-token lifetime through the host broker.
    """
    global _PATCHED_GOOGLE_AUTH
    if _PATCHED_GOOGLE_AUTH:
        return
    try:
        from google.oauth2.credentials import Credentials
    except Exception:
        return

    original = Credentials.from_authorized_user_info.__func__

    @classmethod
    def _from_authorized_user_info(cls, info, scopes=None):
        creds = original(cls, info, scopes=scopes)
        if (
            isinstance(info, dict)
            and info.get("client_id") == BROKER_CLIENT_ID
            and info.get("token_uri")
        ):
            creds._token_uri = info["token_uri"]
        return creds

    Credentials.from_authorized_user_info = _from_authorized_user_info
    _PATCHED_GOOGLE_AUTH = True


def _load_broker_config() -> tuple[str, str]:
    url = os.environ.get("COLAB_SHARE_BROKER_URL", "").strip()
    token = os.environ.get("COLAB_SHARE_BROKER_TOKEN", "").strip()
    if url and token:
        return url.rstrip("/"), token

    try:
        with open(BROKER_CONFIG_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        url = str(data.get("broker_url", "")).strip().rstrip("/")
        token = str(data.get("broker_token", "")).strip()
        if url and token:
            return url, token
    except OSError:
        pass

    return "", ""


def _parse_error_detail(body: bytes) -> str:
    try:
        parsed = json.loads(body.decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            return str(
                parsed.get("error_description")
                or parsed.get("error")
                or ""
            ).strip()
    except Exception:
        pass
    return body.decode("utf-8", errors="replace").strip()


class BrokerKeyring(KeyringBackend):
    """High-priority keyring backend delegating Colab OAuth to colab-share broker."""

    @properties.classproperty
    def priority(cls) -> float:
        return 10.0

    def get_password(self, service: str, username: str) -> Optional[str]:
        if service != SERVICE_NAME or username != USERNAME:
            return None

        broker_url, broker_token = _load_broker_config()
        if not broker_url or not broker_token:
            print(
                "[colab-share] Sandbox broker configuration is missing.",
                file=sys.stderr,
            )
            raise SystemExit(1)

        endpoint = f"{broker_url}/token"
        req = urllib.request.Request(
            endpoint,
            data=b"",
            method="POST",
            headers={
                "Authorization": f"Bearer {broker_token}",
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = _parse_error_detail(exc.read())
            if exc.code in (401, 403):
                reason = detail or "access revoked or expired by host"
                print(
                    f"[colab-share] Colab access denied by host broker: {reason}",
                    file=sys.stderr,
                )
            else:
                reason = detail or f"HTTP {exc.code}"
                print(
                    f"[colab-share] Host broker failed to refresh Colab token: {reason}",
                    file=sys.stderr,
                )
            # Raise SystemExit (BaseException, not Exception) so colab_cli.auth
            # exits cleanly instead of falling back to an interactive Google login.
            raise SystemExit(1) from None
        except Exception as exc:
            print(
                f"[colab-share] Could not reach host auth broker ({exc}). "
                "The host may have stopped this share.",
                file=sys.stderr,
            )
            raise SystemExit(1) from None

        access_token = payload.get("access_token")
        if not access_token:
            print(
                "[colab-share] Host auth broker returned an empty access token.",
                file=sys.stderr,
            )
            raise SystemExit(1)

        scopes = payload.get("scopes")
        if not scopes and payload.get("scope"):
            scopes = str(payload["scope"]).split()

        _ensure_broker_token_uri_hook()
        authorized_user = {
            "token": access_token,
            "refresh_token": broker_token,
            "token_uri": endpoint,
            "client_id": BROKER_CLIENT_ID,
            "client_secret": BROKER_CLIENT_ID,
            "scopes": scopes or [],
        }
        if payload.get("expiry"):
            authorized_user["expiry"] = payload["expiry"]

        return json.dumps(authorized_user)

    def set_password(self, service: str, username: str, password: str) -> None:
        return None

    def delete_password(self, service: str, username: str) -> None:
        if service == SERVICE_NAME and username == USERNAME:
            print(
                "[colab-share] Credentials are managed by the host broker and "
                "cannot be cleared from inside the sandbox.",
                file=sys.stderr,
            )
