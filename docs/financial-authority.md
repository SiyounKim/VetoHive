# Your financial authority

How your finance system tells the gateway that a refund is authorized, so that nobody else can say it in its
name. For whoever builds or operates that system. Why it is done this way:
[ADR-0026](adr/0026-only-finance-authorizes.md). How refunds are set up around it:
[integrations.md](integrations.md).

## Contents

- [What it is](#what-it-is)
- [The question and the answer](#the-question-and-the-answer)
- [The statement](#the-statement)
- [What the gateway checks](#what-the-gateway-checks)
- [What comes of it](#what-comes-of-it)
- [An example](#an-example)
- [Keys](#keys)
- [Who may do what](#who-may-do-what)
- [What it cannot do](#what-it-cannot-do)

## What it is

The *financial authority* is the system in which your finance decides whether money goes back: an ERP, an
approval tool, a small service in front of a table. Before a refund, the gateway asks it about the payment, and it
answers with a statement that it signs.

**Without it, a person decides on every refund** in the console. Nothing else counts as an authorization: no
field of a support ticket, no comment, no customer record, and not the word of the agent.

It has to be a system of its own. The gateway refuses a set-up in which the authority has the address or the
credential of the support desk, the payment provider or the CRM, and one in which a tool of your agents can
change something at its address. One break-in must not yield both the request and its approval.

## The question and the answer

One request, over HTTPS:

```http
GET /v1/refund-authorizations/pi_3Qx HTTP/1.1
Host: finance.example.com
Authorization: Bearer <a credential that can read this and nothing else>
Honeybee-Nonce: 3q2-7wABJmN1mTq0Yy6d0b0lK5x5rG1s
Accept: application/json
```

The address is yours. `{id}` in it stands for the payment. The answer is `200` and:

```json
{"statement": "eyJhbGciOiJFZERTQSIsImtpZCI6ImZpbmFuY2UtMjAyNy0xIiwidHlwIjoiaG9uZXliZWUtYXV0aG9yaXphdGlvbitqd3QifQ.…"}
```

- **The nonce is new for every question.** Repeat it in the statement. That is what makes yesterday's answer
  worthless today, and an answer to somebody else too.
- **"Nothing is authorized" is a statement as well**, with `authorization: null` and a `200`. The gateway takes a
  `404` for a failure, since anybody on the way can send one.
- **Do not cache.** Look the decision up and sign the answer when you are asked. The gateway asks twice for a refund:
  before it decides, and right before it sends it. A signature takes less than a millisecond. An answer that says
  itself that it is older (a `Date` from before the question, an `Age`) counts for nothing.
- Answer within the time that the tool allows (3 seconds unless set otherwise).

## The statement

A JSON Web Token in the compact form ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)), at most 8 KiB. Its header
has `alg`, `kid` and `"typ": "honeybee-authorization+jwt"`. Its claims:

| Claim | Type | Meaning |
|---|---|---|
| `ver` | integer | `1` |
| `iss` | text | You: the issuer as it is set in the tool |
| `aud` | text | The gateway that this is for, as it is set in the tool. Another one for every environment |
| `iat` | seconds since 1970 | Now, by your clock. It may differ from the gateway's by a minute |
| `nonce` | text | The nonce of the question, unchanged |
| `payment` | text | The payment that was asked about |
| `authorization` | object or `null` | What you have decided about a refund of this payment. `null`: nothing |
| `jti` | text, optional | A number for your own records |

The authorization:

| Field | Type | Meaning |
|---|---|---|
| `id` | text | Its number in your books |
| `operation` | text | `refund`. Anything else authorizes no refund |
| `status` | text | `approved`, `pending`, `rejected` or `revoked` |
| `customer` | text | Whose money it is: the same name for the customer as the payment has at the payment provider |
| `amount` | integer | How much may go back in all, counted as your payment provider does: `4950` for 49.50. That is the smallest unit of the currency, [with three exceptions at Stripe](integrations.md#stripe-stripe-payments) |
| `currency` | text | Three letters, such as `usd`. It has to be the payment's |
| `approved_by`, `approved_at` | text, seconds | Who approved it and when. Needed when it is approved |
| `valid_from`, `valid_until` | seconds | When the refund may be made. Needed when it is approved |
| `open_amount` | integer, optional | What is left of it, if you keep track of the refunds yourself. The gateway works it out in any case and takes the smaller of the two |
| `constraints.uses` | integer, optional | How many refunds it is good for. Left out: as many as the amount allows |

**Say no more than that.** A claim or a field that the gateway does not know could be a condition, so the whole
statement then counts for nothing, and a person decides. Put notes for people elsewhere.

**Use ids, not addresses.** The gateway keeps the statement with the call, so that an auditor can check your
signature later. It keeps no personal data there: when a statement names somebody by an e-mail address, only its
digest is kept.

## What the gateway checks

In this order, and no setting relaxes any of it:

1. One of the keys in the tool's definition has signed it, with an algorithm that fits this key. Which key and
   which algorithm the statement itself names does not matter beyond that.
2. The type is `honeybee-authorization+jwt`, the issuer and the audience are the ones that were set.
3. The nonce is that of this very question.
4. The version is 1, and the clocks are not further apart than a minute.
5. Every claim and field is known and has the right type, and an approval says by whom, when, from when and until
   when.
6. It is about the payment that was asked about.

If one of the first three or the last fails, the answer is not yours: the gateway records an event of high severity
(`record_unverified`), and the alert `HoneybeeRecordNotProven` fires. If the others fail, the answer is one that it
cannot use.

## What comes of it

A statement grants nothing by itself. The policy compares each part of it with the call and with the payment as
the payment provider has it.

| You say | The refund |
|---|---|
| `approved`, for this customer, in this currency, now, and enough is left of the amount | runs, up to the limit above which a person looks, if everything else is in order too |
| `approved`, but the customer, the currency or the amount does not fit | is refused |
| `approved`, but `valid_from` has not come | is refused, and can be asked for again then |
| `approved`, but `valid_until` has passed | waits for a person |
| `rejected` or `revoked` | is refused, whoever approves it in the console |
| `pending`, or `authorization: null` | waits for a person |
| nothing: no answer in time, an error, a statement that fails a check | waits for a person |

**Your statement is asked for again** when a person has approved, and in any case right before the refund is sent. If it
says something else by then, nothing is sent, and an approval given for the earlier one no longer counts. So when you
revoke an authorization, no refund that has not left yet is made with it.

## An example

A whole authority in front of a dictionary, with nothing but Python and
[PyJWT](https://pyjwt.readthedocs.io) (`pip install "pyjwt[crypto]"`). A test runs it as it stands here and asks it
as the gateway does. Put it behind HTTPS, take the decisions from your books, and keep the key where only this
program can read it.

```python
import hmac
import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key

ISSUER, AUDIENCE, KEY_ID = "https://finance.example.com", "honeybee", "finance-2027-1"
KEY = load_pem_private_key(Path("finance.pem").read_bytes(), password=None)
READER = Path("reader-token").read_text().strip()  # what the gateway signs in with

DECISIONS = {  # by payment: what finance has decided
    "pi_3Qx": {
        "id": "RA-1029", "operation": "refund", "status": "approved",
        "customer": "cus_9", "amount": 4950, "currency": "usd",
        "approved_by": "controller-7", "approved_at": 1798540000,
        "valid_from": 1798540000, "valid_until": 1799144800,
    },
}


def statement(payment: str, nonce: str) -> str:
    claims = {
        "ver": 1, "iss": ISSUER, "aud": AUDIENCE, "iat": int(time.time()), "nonce": nonce,
        "payment": payment, "authorization": DECISIONS.get(payment),
    }
    headers = {"typ": "honeybee-authorization+jwt", "kid": KEY_ID}
    return jwt.encode(claims, KEY, algorithm="EdDSA", headers=headers)


class Authority(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        asked = re.fullmatch(r"/v1/refund-authorizations/([A-Za-z0-9_-]{1,255})", self.path)
        nonce = self.headers.get("Honeybee-Nonce", "")
        signed_in = hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {READER}")
        if not signed_in:
            self.answer(401, {"error": "sign in"})
        elif not asked or not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", nonce):
            self.answer(400, {"error": "a payment and a nonce"})
        else:
            self.answer(200, {"statement": statement(asked[1], nonce)})

    def answer(self, status: int, body: dict) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8200), Authority).serve_forever()
```

A longer one, with a store and a page for finance to decide on, is part of the demo:
`backend/src/honeybee_demo/finance.py`. It is a stand-in with synthetic data and no product.

## Keys

**Make one**, on the machine that will use it:

```bash
openssl genpkey -algorithm ed25519 -out finance.pem
```

**Its public half goes into the tool's definition**, as a JSON Web Key with a name of its own:

```python
import json
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key

key = load_pem_private_key(Path("finance.pem").read_bytes(), password=None)
public = jwt.algorithms.OKPAlgorithm.to_jwk(key.public_key(), as_dict=True)
print(json.dumps(public | {"kid": "finance-2027-1", "use": "sig"}))
```

Ed25519, P-256, P-384, P-521 and RSA from 2048 bits are accepted. The gateway refuses a key that comes with its secret
half: whoever has seen that can authorize refunds, so make another one.

**Compare the key over a second way** before you activate the tool. The page **Integrations** shows its
thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)). Whoever can swap the key on its way to you is your
financial authority.

**Change it without a gap:** add the new key next to the old one (up to five), let the authority sign with the
new one, then take the old one out. Each change makes a new version of the tool, and approvals that people
have given for the old version no longer count.

**If the key may have leaked,** take it out of the tool at once. From then on every refund waits for a person,
until the new one is in. What was refunded in between can be found: each call keeps the statement that it
rested on.

## Who may do what

- **Naming the authority**, or changing a tool that rests on it, takes the permission `authorities:write`. Only
  administrators have it. An agent manager can register other tools, and can switch this one off.
- **The gateway** gets a credential that can read statements and nothing else.
- **The authority** knows no secret of the gateway's, and the gateway none of the authority's.
- **For tests**, use an authority of its own, or at least another `audience`. A statement for the test system is
  nothing to the one that moves money.

## What it cannot do

- **It cannot tell whether finance was deceived.** If somebody files a refund request in a colleague's name and
  finance approves it, the statement is genuine. Let finance look at the case itself, and not only at a list
  ([RR-44](threat-model.md#8-residual-risks)).
- **It is as safe as its key.** Whoever has the key can authorize up to the limit above which a person looks. Keep
  the key in a place from which it cannot be copied, if you can.
- **It does not reserve anything.** Between the last question and the arrival of the refund lie hundredths of a
  second, and the way to the payment provider and back. The gateway keeps that moment short, and does not promise that there is
  none ([RR-42](threat-model.md#8-residual-risks)).
