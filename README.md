# certproxy (Go) — tiny mTLS forwarding proxy

A single static Go binary on a `scratch` image. Forwards any request to a
path-supplied target URL, attaching your client certificate on the upstream
mTLS leg. Method, path, query, headers, and body pass through; redirects are
followed with the cert attached.

```
GET http://certproxy:8080/https://api.thirdparty.example.com/v1/x?q=1
        proxy strips its prefix ─┘ replays to target with client cert + redirects
```

The cert lives only in the proxy container (injected as Docker secrets), never
in an image layer and never in the dev container — which is what keeps the
signing key out of reach.

## Setup

### docker run (pre-built image)

```bash
docker run -d --name certproxy \
  -v /path/to/cert.p12:/run/secrets/client.p12:ro \
  -v /path/to/p12_password:/run/secrets/p12_password:ro \
  ghcr.io/rebel028/certproxy-go:latest
```

To expose on host for local testing: add `-p 127.0.0.1:8080:8080`.  
For a shared Docker network (e.g. alongside a dev container): add `--network your-net`.

### docker compose (from source)

Place the `.p12`/`.pfx` file and its password into the `secrets/` directory
(gitignored), then start the proxy:

```bash
mkdir -p secrets
cp /path/to/cert.p12 secrets/client.p12
echo -n 'your-p12-password' > secrets/p12_password   # omit -n if password has a trailing newline
docker compose up -d --build
```

Override secret file paths via env vars if needed:

```bash
CLIENT_CERT=/other/path/cert.p12 CERT_PASSWORD=/other/path/pw docker compose up -d
```

Alternatively, supply a PEM cert+key pair instead (both must be present):

```bash
cp /path/to/client.crt secrets/client.crt
cp /path/to/client.key secrets/client.key
# update docker-compose.yml secrets section to reference client.crt / client.key
docker compose up -d --build
```

Providing both `.p12` **and** PEM files at the same time is a fatal error.

## Use from .NET

```csharp
var client = new HttpClient { BaseAddress = new Uri("http://certproxy:8080/") };
var resp = await client.GetAsync("https://api.thirdparty.example.com/v1/x?q=1");
```

## Smoke test (do this before trusting it)

`certauth.idrix.fr` echoes the client cert it sees — use it to verify mTLS
origination works end-to-end:

```bash
curl -s "http://127.0.0.1:8080/https://certauth.idrix.fr/json/"
# expect JSON describing YOUR cert

curl -s -o /dev/null -w "%{http_code}\n" \
  "http://127.0.0.1:8080/https://httpbin.org/redirect/2"
# expect 200 — redirects followed with cert attached
```

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `P12_FILE` | `/run/secrets/client.p12` | Path to .p12/.pfx file |
| `P12_PASSWORD` | _(env fallback)_ | Password if not using secret file |
| `CERT_PEM` | `/run/secrets/client.crt` | PEM cert path (alternative to .p12) |
| `KEY_PEM` | `/run/secrets/client.key` | PEM key path (alternative to .p12) |
| `LISTEN` | `0.0.0.0:8080` | Listen address |

Password resolution order: `/run/secrets/p12_password` file → `P12_PASSWORD` env var.

## Notes

- Redirects: Go's http.Client follows up to 10 by default, reusing the transport
  (and thus the cert) on each hop — so mTLS auth behind a redirect works. If
  credential-forwarding ever becomes a concern, set a `CheckRedirect` on the client.
- CA roots for verifying the upstream server are copied into the image from
  alpine. If the third party uses a private CA, add its root and rebuild.
- Rotation: replace `secrets/client.p12` (and `secrets/p12_password` if changed),
  then `docker compose restart`.
- The proxy's reachability is the security boundary — keep `:8080` internal.

## Files

- `main.go` — proxy + p12/PEM loading
- `go.mod`, `Dockerfile`, `docker-compose.yml`
- `secrets/` — cert files (gitignored; not included)
