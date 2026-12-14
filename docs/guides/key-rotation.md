# Rotating signing keys

Konklav signs two kinds of token, each with keys from files named in its
configuration:

- **Access tokens** with an Ed25519 key, `tokens.signing_key_file`.
- **ID tokens**, when Konklav is an OpenID provider, with a P-256 key,
  `oidc_provider.id_token_key_file`, and optionally an RSA key,
  `oidc_provider.rsa_key_file`.

Both kinds of key are published at `/.well-known/jwks.json`. Relying systems
and OpenID clients fetch that document and cache it, so a planned rotation
publishes the new key first, waits until clients have seen it, and only then
signs with it. The old key stays published until no token it signed is
still in use. Each setting is described in the
[configuration reference](../reference/configuration.md).

This guide covers planned rotation. To withdraw a key at once because it
leaked, revoke it instead: `POST /v1/signing-keys/{kid}/revoke` on the
control plane takes it out of JWKS at once, and tokens it signed stop
verifying.

## Access-token keys

1. Generate the next key, and its public half:

   ```sh
   openssl genpkey -algorithm ed25519 -out access-next.pem
   openssl pkey -in access-next.pem -pubout -out access-next.pub.pem
   ```

2. Publish it. Add the public key to `tokens.published_key_files` and
   restart every instance:

   ```styx
   tokens {
       signing_key_file "/run/secrets/access-current.pem"
       published_key_files ("/run/secrets/access-next.pub.pem")
   }
   ```

   JWKS now lists both keys. A published key needs only its public half,
   so the private key of the next key can stay off the servers until it
   signs.

3. Wait until every relying system has fetched JWKS again. Konklav serves it
   with `Cache-Control: max-age=60`, and the relying SDKs refetch it when a
   token names a key they don't know, so a few minutes is enough unless a
   relying system caches it for longer.

4. Sign with the new key. Point `signing_key_file` at the new private key,
   drop it from `published_key_files`, and restart every instance:

   ```styx
   tokens {
       signing_key_file "/run/secrets/access-next.pem"
   }
   ```

   Konklav records when the old key stopped signing and keeps it in JWKS
   for `tokens.access_ttl_seconds` after that, so tokens it signed stay
   valid until they expire. Nothing else needs configuring for that. Restart
   all instances close together: an instance that still signs with the old
   key after the others switched makes tokens that outlive its time in JWKS.

5. Delete the old private key once the restart is done.

## ID-token keys

Konklav doesn't record ID-token keys in its database, so the previous key
stays published only while `oidc_provider.published_key_files` lists it.

1. Generate the next P-256 key, and its public half:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out id-next.pem
   openssl pkey -in id-next.pem -pubout -out id-next.pub.pem
   ```

   For an RSA key, use `-algorithm RSA -pkeyopt rsa_keygen_bits:3072`.

2. Publish it, and restart every instance:

   ```styx
   oidc_provider {
       id_token_key_file "/run/secrets/id-current.pem"
       published_key_files ("/run/secrets/id-next.pub.pem")
   }
   ```

3. Wait until your OpenID clients have fetched JWKS again. Many libraries
   cache it for hours and refetch only when a token names an unknown key;
   wait at least as long as the longest cache you know of.

4. Sign with the new key, and publish the old one in its place:

   ```sh
   openssl pkey -in id-current.pem -pubout -out id-previous.pub.pem
   ```

   ```styx
   oidc_provider {
       id_token_key_file "/run/secrets/id-next.pem"
       published_key_files ("/run/secrets/id-previous.pub.pem")
   }
   ```

   Restart every instance.

5. Stop publishing the old key. ID tokens expire after
   `tokens.access_ttl_seconds`, but clients also send them back as
   `id_token_hint` when they sign someone out, long after they expired. A
   hint signed by a key that is no longer published is ignored, and that
   sign-out doesn't end the session. So keep the old key published for as
   long as sessions last, `tokens.session_lifetime_seconds`, if your
   clients rely on sign-out through Konklav; otherwise for at least
   `tokens.access_ttl_seconds`. Then remove it from `published_key_files`,
   restart, and delete the old private key.

The RSA key rotates the same way: point `rsa_key_file` at the new key and
publish the old RSA public key in `published_key_files`.
