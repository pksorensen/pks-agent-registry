# ADR 0007 — Public repositories: anonymous, pull-only

- Status: Accepted
- Date: 2026-12-08

## Context

Every request to the registry needs a credential. That is right for customer
images, but some images are meant for everyone: `agentics/pks-agent-git` is a
building block other people's Aspire AppHosts and `docker pull`s should fetch
with no sign-in, the way they fetch from Docker Hub or GHCR.

Two existing mechanisms look close and are not the answer:

- The **trusted-proxy bypass** (`REGISTRY_TRUSTED_PROXY_CIDRS`) grants anonymous
  read of *everything* to requests that originate on a private network. It is
  an operator path for the docker host itself, decided by network location,
  not by repository. Widening it would publish every image.
- **Owner permissions** (ADR 0001) and **trust bindings** (ADR 0003) describe
  what an identified caller may do. "Anyone" is not an identity.

Docker's own anonymous flow is the Distribution token handshake without
credentials: `GET /v2/` → 401 with a Bearer challenge → `GET /token?scope=…`
with no `Authorization` → a token → the pull. Docker Hub and GHCR answer that
request with a pull-only token for public repositories.

## Decision

An operator marks repositories **public**. A public repository can be pulled by
anyone; nothing else changes.

- **The set.** `<data>/public.json` holds sorted patterns, each either an exact
  repository (`agentics/pks-agent-git`) or a whole namespace (`agentics/*`).
  Nothing broader is accepted — `*`, `*/*` and `*/name` are refused by the API,
  and ignored if hand-edited into the file. The default is the empty set. A
  repository can be marked public before its first push.
- **Managed** with `PUT|DELETE /_mgmt/public/{owner}/{name}` and
  `GET /_mgmt/public` (admin token), and the CLI's
  `public add|remove|list <owner>/<name>|<owner>/*`, locally or via
  `REGISTRY_REMOTE`.
- **Token flow.** `/token` with no credentials mints a token for the public part
  of the requested scopes, and only `pull`. Mixed scopes are trimmed to the
  public repositories. If nothing requested is public, the answer is the same
  401 as before this ADR — non-public repositories behave exactly as they did.
  The token's subject is `anonymous:public`, which is deliberately not a valid
  owner name: the data plane names a principal after its subject when it has no
  owner, and an owner may always read its own namespace, so a subject such as
  `anonymous` would one day hand out a namespace.
- **Direct reads.** `GET`/`HEAD` of manifests, tags, blobs and referrers of a
  public repository succeed with **no `Authorization` header at all** — for
  curl, and for deployments without the token service. A request that carries
  credentials which fail is still a 401; it is never quietly downgraded.
- **Signed-in callers.** A principal whose own scopes don't cover a public
  repository (a customer, a CI binding) may still pull it, through both Basic
  and tokens. Docker sends credentials whenever it has them for a host, so
  without this a customer would lose access to public images by logging in.
- **Unchanged:** push, delete and upload are never public. `/v2/` and
  `/v2/_catalog` still require credentials — docker reads the `/v2/` 401 as
  "go and get a token", exactly as with Docker Hub. The trusted-proxy bypass is
  evaluated first and keeps its semantics.

### Blobs are bound to the public repository

Blobs are stored once, globally, by digest. Before this ADR every reader was
identified, and the global blob store was an accepted shortcut. For anonymous
readers it would be a door: anyone could fetch a private image's layer by
naming its digest under a public repository's path. So a blob read that is
allowed *only* because the repository is public must be referenced by one of
that repository's manifests (a scan of its `manifests/` directory); otherwise
it is a 404. Reads authorized by the caller's own permissions keep the previous
behaviour.

### Withdrawal is immediate for anonymous callers

Registry tokens are verified statelessly (ADR 0003). For anonymous tokens the
data plane re-checks the public flag on every request, so `public remove`
bites at once rather than when the 30-minute token expires. A signed-in
principal's token that was granted pull on a then-public repository keeps it
until expiry, like any other revocation under ADR 0003.

## Consequences

- One small JSON file read per anonymous request (cached in memory, refreshed
  on mtime change, so a CLI edit from `docker exec` is seen by the server).
- Anonymous blob reads scan the repository's manifests. Repositories hold tens
  of manifests; if one ever holds thousands this wants an index.
- Public images generate anonymous traffic. Every anonymous token grant is
  logged with the repositories and the client IP. There is no rate limit; the
  reverse proxy is the place for one if it is ever needed.
- The admin UI in www-site does not show the flag yet; the CLI and API do.
