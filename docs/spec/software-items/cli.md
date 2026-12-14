# Operator CLI Software Item

Stable implementation contracts owned by `konklav-cli`, the operator CLI,
whose binary is `konklav`.

## Packaging

r[item.cli.independent]
`konklav-cli` MUST NOT depend on `konklav-server`, `konklav-store` or the
relying SDK. It reaches Konklav only through the subject-facing and
control-plane surfaces, with the transport types of `konklav-api`.

r[item.cli.same-version]
The CLI MUST carry the version of the Konklav release it was built with,
and say so in `konklav --version`. It is supported only against a server of
that version.

## Sessions

r[item.cli.dpop-every-request]
Every session the CLI starts MUST be bound to a DPoP key it made, and every
request it sends with that session's access or refresh token MUST carry a
DPoP proof for the exact method and URL it sends to.

r[item.cli.secrets-in-keyring]
The CLI MUST keep a profile's DPoP private key and refresh token in the
operating system's credential store, never in its configuration file. It
MAY keep them in a file readable only by the user when the user asks for
that explicitly, and MUST then say so when it writes them.

r[item.cli.no-token-output]
The CLI MUST NOT print or log access tokens, refresh tokens, DPoP keys or
secret keys. Output of `konklav api` MUST be the response only.

r[item.cli.logout]
`konklav logout` MUST revoke the session at Konklav, then delete the
profile's local key and refresh token even when revocation failed, and say
when it did.

## Browser login

r[item.cli.loopback]
Browser login MUST listen only on `127.0.0.1`, on a port the operating
system picks, MUST accept a single callback whose `state` matches the
request, and MUST stop listening once it has one or after its timeout.

## Output

r[item.cli.exit-codes]
The CLI MUST exit with 0 on success, 1 on an error Konklav answered (with
its problem, and any details its error body carries, printed to standard
error) or when the operator declined a confirmation, 2 on a usage error, 3
when it is not signed in or its session has ended, 4 when it couldn't reach
Konklav, and 5 when a local resource, such as the credential store, the
configuration directory or a file, failed. A token Konklav refuses even
after a refresh MUST count as the session having ended, whatever the
command.

r[item.cli.json]
Every command that prints a result MUST offer `--json`, which prints the
result as JSON on standard output and nothing else there.

r[item.cli.all-pages]
Every command that lists a paged collection MUST offer `--all`, which
follows each page's `next` until there is none. With `--json` it MUST print
the rows of every page as one JSON array.

## Safety

r[item.cli.confirm]
A command that removes, revokes, ends, disables, suspends or replaces
something MUST ask for confirmation on the terminal before it sends the
change, naming what it will change, unless `--yes` is given. Without a
terminal and without `--yes`, it MUST fail with a usage error before it
sends anything, so that a script never waits for an answer. Erasing a
subject MUST ask for the subject's id to be typed back.

r[item.cli.deprecated-forms]
When a command's arguments or flags are renamed, the old form MUST keep
working until the next major release, and MUST print a note naming its
replacement on standard error when used.

## Invites

r[item.cli.invite-link]
When `konklav invites create` makes a link-only invite and the server serves
the login page, the CLI MUST print the invite's link to it,
`{url}/login/#invite=<token>`, with `url` the profile's subject-facing base
URL, and with `--json` add it to the result as `link`. When the server
doesn't serve the login page, it MUST print the token alone, as it would a
link to nothing.
