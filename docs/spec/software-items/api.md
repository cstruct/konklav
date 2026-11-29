# API Software Item

Stable implementation contracts owned by `konklav-api`, which defines the
transport types of Konklav's HTTP surfaces: so far the control-plane and
relying surfaces.

r[item.api.transport-only]
`konklav-api` MUST hold only transport types and what clients need to read
them, such as each error code's HTTP status. It MUST NOT perform I/O or depend
on `konklav-store`, `konklav-server` or any other software item that does, so
that clients can depend on it without pulling in the server.

r[item.api.both-directions]
Every transport type in `konklav-api` MUST serialize and deserialize to the
same JSON, so that the server and its clients read and write one shape.

r[item.api.schemas]
Every transport type in `konklav-api` MUST describe itself as an OpenAPI
schema, so that API documents are generated from the types the server
actually uses.

r[item.api.document]
The server MUST generate an API document for each surface from its handlers
and their types: `konklav-api`'s for the control-plane and relying surfaces,
the server's own for the subject-facing surface. The copies committed at
`items/server/openapi/control-plane.json`, `relying.json` and `subject.json`
MUST match what the code generates, and each document MUST name exactly the
methods and paths its surface serves under `/v1`. The documents are shipped
in the repository, not served by any listener.

r[item.api.capabilities]
Every operation in the control-plane API document MUST name the capability
its route's guard requires, as `x-konklav-capability`, taken from the same
list that guards the route. The batch operation, which any operator may
send since each of its operations is guarded on its own, MUST NOT name one.

r[item.api.responses]
The server's tests MUST check the responses they receive from every surface
against the committed API documents, failing on a body that doesn't match the
operation's schema for its status or on a status the document doesn't list.
