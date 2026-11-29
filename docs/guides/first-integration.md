# Your first relying system

This guide carries on from the [quickstart](../../README.md#quickstart): a
development server on `127.0.0.1:8080`–`8082` and the operator CLI signed
in as the first operator. It sets up a tenant with
a role and a person, and writes a small relying system in Python that asks
Konklav whether that person may do something. Then it takes the role away
and watches the answer change within a second or two, without the relying
system calling back.

You need `jq` for the shell steps, and Python 3.12 or later.

## 1. Declare the actions

Konklav knows nothing about your application until you tell it which
[actions](../nomenclature.md#catalog-and-facts) exist. The catalog holds
them. Replace it with two actions:

```sh
konklav api PUT /v1/catalog --data '{
  "actions": [{"name": "document:read"}, {"name": "document:write"}]
}'
```

`PUT /v1/catalog` replaces the whole catalog; on a deployment that already
has one, read it first with `konklav api GET /v1/catalog` and add to it.

## 2. Create a tenant and a role

A [tenant](../nomenclature.md#tenancy) is the boundary roles and
memberships live in. Give it a key, so you can name it by `acme` instead of
its UUID:

```sh
konklav tenants create --key acme
```

A [role](../nomenclature.md#authorization) is a set of policies, each
allowing or denying an action:

```sh
konklav roles put acme editor --data '{
  "policies": [
    {"action": "document:read", "effect": "allow"},
    {"action": "document:write", "effect": "allow"}
  ]
}'
```

## 3. Add a person

Create a human [subject](../nomenclature.md#principals-and-people), give it
a password, and make it a member of `acme`:

```sh
BEA=$(konklav subjects create --kind human --json | jq -r .id)

konklav api POST /v1/subjects/$BEA/credentials --data '{
  "kind": "password", "identifier": "bea@example.com",
  "password": "a long passphrase for bea"
}' > /dev/null

MEMBERSHIP=$(konklav api PUT /v1/memberships/$(uuidgen | tr A-Z a-z) \
  --data "{\"subject\": \"$BEA\", \"tenant\": \"acme\"}" | jq -r .id)
```

Every create on the control plane takes an id you choose, so repeating a
step with the same id changes nothing. Here `uuidgen` picks one.

In a real deployment people usually arrive through an
invite (`konklav invites create`, which a [delivery worker](../../examples/README.md#the-delivery-worker) sends) or an
[identity provider](../architecture/oidc-and-federation.md) instead.

## 4. Grant the role and check it

Bea is a member but holds no role yet:

```sh
konklav explain $BEA document:write --tenant acme
```

```text
document:write: not granted

(none)
```

Assign `editor` within her membership, and ask again:

```sh
ASSIGNMENT=$(konklav assignments add --membership $MEMBERSHIP --role editor --json | jq -r .id)
konklav explain $BEA document:write --tenant acme
```

```text
document:write: granted at tenant

ASSIGNMENT                                     LEVEL   POLICY          EFFECT
editor (01a22759-5bc7-77e9-a1e2-d7ac620bfb7c)  tenant  document:write  allow
```

## 5. Give the relying system an identity

A [relying system](../nomenclature.md#systems-and-boundaries) signs in to
Konklav as a [service principal](../nomenclature.md#principals-and-people),
with a secret key, to read entitlements and follow the change feed:

```sh
SERVICE=$(konklav subjects create --kind service --json | jq -r .id)
export KONKLAV_RELYING_KEY=$(konklav api POST /v1/subjects/$SERVICE/credentials \
  --data '{"kind": "secret_key"}' | jq -r .secret_keys.a)
```

The secret is shown only here. A secret key has two slots, `a` and `b`, so
you can rotate one while the other is in use.

## 6. Write the relying system

Install the relying SDK's Python binding, at the same version as the
server:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install konklav-relying httpx
```

Save this as `app.py`:

```python
import asyncio
import os

import httpx
from konklav_relying import RelyingClient

SUBJECT_URL = "http://127.0.0.1:8080"
RELYING_URL = "http://127.0.0.1:8081"


async def sign_in(email: str, password: str, tenant: str) -> str:
    """Signs a person in and selects a tenant, as your login flow would."""
    async with httpx.AsyncClient(base_url=SUBJECT_URL) as http:
        login = await http.post("/v1/login/password", json={"identifier": email, "password": password})
        login.raise_for_status()
        identity = login.json()["access_token"]
        selected = await http.post(
            "/v1/login/tenant",
            json={"tenant": tenant},
            headers={"authorization": f"Bearer {identity}"},
        )
        selected.raise_for_status()
        return selected.json()["access_token"]


async def main() -> None:
    key_id, secret = os.environ["KONKLAV_RELYING_KEY"].split(".", 1)
    relying = RelyingClient(
        relying_url=RELYING_URL,
        subject_url=SUBJECT_URL,
        key_id=key_id,
        secret=secret,
        issuer="http://127.0.0.1:8080",
        audience="konklav-dev",
    )
    await relying.start()
    try:
        token = await sign_in("bea@example.com", "a long passphrase for bea", "acme")
        for _ in range(60):
            decision = await relying.decide(token, {"tenant": ["document:write"]})
            print("document:write is", decision["decision"])
            await asyncio.sleep(2)
    finally:
        await relying.stop()


asyncio.run(main())
```

What it does:

- `RelyingClient` signs in as the service principal, fetches Konklav's
  signing keys and follows the [change feed](../reference/events.md).
- `sign_in` stands in for your application's login: it signs Bea in and
  moves her session into `acme`, which gives a token naming the tenant. A
  real browser application would use the
  [login page](../../items/login/README.md) or its own sign-in screen, and
  bind the session to a [DPoP key](../architecture/proof-of-possession.md).
- `decide` verifies the token offline and checks the
  [requirements](../nomenclature.md#authorization), here `document:write` in
  the token's tenant, against an entitlement set it caches. It calls
  Konklav only when its cache can't be trusted, and then fails closed.

Run it:

```sh
python app.py
```

```text
document:write is allow
document:write is allow
```

## 7. Take the role away

In the shell where you ran steps 1 to 5, remove the assignment while
`app.py` is running:

```sh
konklav assignments remove $ASSIGNMENT
```

Within a second or two, `app.py` prints:

```text
document:write is deny
```

Nothing called the relying system. Removing the assignment emitted
`entitlements.changed` on the change feed, the client dropped Bea's cached
entitlement set, and its next decision used the new one. Ending a session,
disabling a subject or suspending a tenant reaches relying systems the same
way.

## Where next

- **A complete application:** the [notes app](../../examples/notes-app/README.md)
  does all of this in a browser, with DPoP-bound tokens, route policies,
  rate limits and an admin page.
- **Route policies:** [`konklav-fastapi`](../../items/py-fastapi/README.md)
  and [`konklav-axum`](../../items/axum/README.md) state each route's
  requirements next to the route.
- **In Rust:** the [native Rust client](../../items/relying-client/README.md).
- **Scripting the setup:** the steps above as one all-or-nothing batch, with
  [`konklav-control-plane`](../../items/py-control-plane/README.md), as in
  [`examples/python/read_your_writes.py`](../../examples/python/read_your_writes.py),
  or as a [bootstrap set](../../items/bootstrap/README.md).
- **How decisions work:** [entitlements and decisions](../architecture/entitlements-and-decisions.md).
- **Looking things up:** the [reference](../reference/README.md).
