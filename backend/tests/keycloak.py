"""A real identity provider for the tests of single sign-on: Keycloak, from an unpacked release.

It runs only where HONEYBEE_KEYCLOAK_HOME says where that release is, on this machine, over HTTPS, with
people who do not exist. Which release CI fetches is in ``.github/workflows/ci.yml``.
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx

from honeybee.security import totp
from tests.tls_helpers import make_pki

HOME = os.environ.get("HONEYBEE_KEYCLOAK_HOME")
REALM = "acme"
CLIENT_ID = "honeybee"
CLIENT_SECRET = "s3cret/+:&=% from the provider"
PASSWORD = "a-passphrase-for-the-provider-31"
OPERATOR = ("operator", "the-operator-of-keycloak-77")
CONSOLE = "https://console.acme.example"

_FORM = re.compile(r'<form[^>]*\baction="([^"]+)"[^>]*>(.*?)</form>', re.DOTALL)
_FIELD = re.compile(r'<input[^>]*\bname="([^"]+)"')


def person(name: str, *groups: str, verified: bool = True, otp: str | None = None) -> dict[str, Any]:
    credentials: list[dict[str, Any]] = [{"type": "password", "value": PASSWORD}]
    if otp is not None:
        about = {"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"}
        secret = {"value": otp}
        credentials.append(
            {"type": "otp", "secretData": json.dumps(secret), "credentialData": json.dumps(about)}
        )
    return {
        "username": name, "email": f"{name}@acme.example", "emailVerified": verified, "enabled": True,
        "firstName": name.title(), "lastName": "Example", "groups": [f"/{g}" for g in groups],
        "credentials": credentials,
    }  # fmt: skip


def realm(*people: dict[str, Any]) -> dict[str, Any]:
    """What docs/deployment.md tells the administrator of a Keycloak to set up."""

    def writes(name: str, mapper: str, **config: str) -> dict[str, Any]:
        config = {"id.token.claim": "true", **config}
        return {"name": name, "protocol": "openid-connect", "protocolMapper": mapper, "config": config}

    return {
        "realm": REALM, "enabled": True, "sslRequired": "all",
        "groups": [{"name": name} for name in ("secops", "it", "sales")],
        "users": list(people),
        "clients": [{
            "clientId": CLIENT_ID, "secret": CLIENT_SECRET, "publicClient": False,
            "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
            "redirectUris": [f"{CONSOLE}/v1/auth/sso/*"],
            "attributes": {"pkce.code.challenge.method": "S256"},
            "protocolMappers": [
                writes("groups", "oidc-group-membership-mapper", **{"claim.name": "groups", "full.path": "false"}),
                writes("how they signed in", "oidc-amr-mapper"),
            ],
        }],
    }  # fmt: skip


class Keycloak:
    def __init__(self, url: str, ca_file: Path) -> None:
        self.url, self.ca_file = url, ca_file
        self.issuer = f"{url}/realms/{REALM}"
        self.context = ssl.create_default_context(cafile=str(ca_file))

    def admin(self, method: str, path: str, body: Any = None) -> Any:
        """What an administrator of the realm does, through Keycloak's own API."""
        with httpx.Client(verify=self.context, base_url=self.url, timeout=30) as client:
            name, password = OPERATOR
            form = {
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": name,
                "password": password,
            }
            token = client.post("/realms/master/protocol/openid-connect/token", data=form)
            token.raise_for_status()
            headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
            r = client.request(method, f"/admin/realms/{REALM}{path}", json=body, headers=headers)
            r.raise_for_status()
            return r.json() if r.content else None

    def user_id(self, name: str) -> str:
        [found] = self.admin("GET", f"/users?exact=true&username={name}")
        return str(found["id"])

    def put_into(self, name: str, *groups: str) -> None:
        """This person is in these groups now, and in no other."""
        user = self.user_id(name)
        for group in self.admin("GET", f"/users/{user}/groups"):
            self.admin("DELETE", f"/users/{user}/groups/{group['id']}")
        for group in self.admin("GET", "/groups"):
            if group["name"] in groups:
                self.admin("PUT", f"/users/{user}/groups/{group['id']}")


class AtTheProvider:
    """Somebody's browser on the provider's own pages."""

    def __init__(self, keycloak: Keycloak) -> None:
        self.client = httpx.Client(verify=keycloak.context, timeout=30)
        self.forms = 0  # that they have filled in
        self.page = ""  # the last one

    def sign_in(self, url: str, name: str, otp: str | None = None) -> dict[str, str] | None:
        """Follows the link that the console has given. What the browser brings back to the console, or
        None if the provider does not let go of it."""
        r = self.client.get(url)
        for _ in range(10):
            if r.next_request is not None:
                if str(r.next_request.url).startswith(CONSOLE):
                    return dict(parse_qsl(urlsplit(str(r.next_request.url)).query))
                r = self.client.send(r.next_request)
                continue
            self.page = r.text
            form = _FORM.search(r.text)
            if form is None or r.status_code != 200:
                return None
            says = {"username": name, "password": PASSWORD}
            if otp is not None:
                secret = base64.b32encode(otp.encode()).decode()
                says["otp"] = totp.code_at(secret, int(time.time()) // totp.STEP_SECONDS)
            wanted = [field for field in _FIELD.findall(form[2]) if field in says]
            if not wanted or (self.forms and "username" in wanted and "password" in wanted):
                return None  # it asks again
            self.forms += 1
            r = self.client.post(html.unescape(form[1]), data={field: says[field] for field in wanted})
        raise AssertionError("the provider sends the browser round in circles")


@contextmanager
def running(directory: Path, *people: dict[str, Any]) -> Iterator[Keycloak]:
    """A server of its own, from a copy: it writes into its folder."""
    assert HOME is not None
    pki = make_pki(directory / "pki", "localhost")
    home = directory / "keycloak"
    shutil.copytree(HOME, home)
    (home / "data" / "import").mkdir(parents=True)
    (home / "data" / "import" / f"{REALM}-realm.json").write_text(
        json.dumps(realm(*people)), encoding="utf-8"
    )
    port, unused = _free_port(), _free_port()
    url = f"https://localhost:{port}"
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "JAVA_HOME", "LANG")}
    env |= dict(zip(("KC_BOOTSTRAP_ADMIN_USERNAME", "KC_BOOTSTRAP_ADMIN_PASSWORD"), OPERATOR, strict=True))
    log = directory / "keycloak.log"
    with log.open("wb") as out:
        server = subprocess.Popen(  # noqa: S603 - the release that this machine was given for it
            [str(home / "bin" / "kc.sh"), "start-dev", "--import-realm", "--http-host=127.0.0.1",
             f"--http-port={unused}", f"--https-port={port}", f"--hostname={url}",
             f"--https-certificate-file={pki.cert_file}", f"--https-certificate-key-file={pki.key_file}"],
            stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True,
        )  # fmt: skip
        try:
            keycloak = Keycloak(url, pki.ca_file)
            _wait(server, keycloak, log)
            yield keycloak
        finally:
            os.killpg(server.pid, 15)
            try:
                server.wait(20)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, 9)
                server.wait()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait(server: subprocess.Popen[bytes], keycloak: Keycloak, log: Path) -> None:
    until = time.monotonic() + 240
    with httpx.Client(verify=keycloak.context, timeout=5) as client:
        while time.monotonic() < until:
            assert server.poll() is None, log.read_text(errors="replace")[-4000:]
            try:
                if client.get(f"{keycloak.issuer}/.well-known/openid-configuration").status_code == 200:
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.5)
    raise AssertionError(f"Keycloak did not start: {log.read_text(errors='replace')[-4000:]}")
