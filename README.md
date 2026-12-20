# Lab shop: an intentionally vulnerable test application

**Every service here is deliberately insecure.** It exists to test ObsidianWatch's code scanning and application monitoring. Run it only on a machine you control, never on a network others can reach. The secrets in it are fake and work nowhere.

Five small services make one shop, one service per language. A purchase crosses all five:

| Service | Language | Port | Its part of a purchase |
|---|---|---|---|
| storefront-node | Node.js, Express | 8101 | the shop's pages; `POST /checkout` starts a purchase |
| catalog-python | Python, Flask | 8102 | products and prices |
| orders-go | Go, net/http | 8103 | records the order |
| payments-java | Java 17+, Spring Boot | 8104 | takes the card payment |
| accounts-dotnet | C#, ASP.NET Core 8 or later | 8105 | notifies the customer |

Each service keeps its own SQLite database, next to its code.

**No instrumentation.** None of the services contains ObsidianWatch or OpenTelemetry code. That is deliberate: the tests add it one tier at a time, following ObsidianWatch's documentation.

## Run it (Ubuntu, WSL or a VM, no Docker)

```
./lab.sh setup      # installs Node, Python, Go, Java + Maven and .NET, as your Ubuntu offers them (sudo)
./lab.sh build
./lab.sh start      # 127.0.0.1:8101-8105; from Windows with WSL: http://localhost:8101
./lab.sh checkout   # one purchase through all five services
./lab.sh traffic    # ordinary use
./lab.sh attack     # the attacks below, harmless payloads, these five services only
./lab.sh stop
```

To add settings to one service when it starts (instrumentation, for example), put them in `.lab/<service>.env` as `NAME=value` lines, then `./lab.sh restart`.

## What is wrong with it

| Weakness | storefront-node | catalog-python | orders-go | payments-java | accounts-dotnet |
|---|---|---|---|---|---|
| SQL injection | `/login`, `/search` | `/login`, `/products` (search and sort), `/products/<id>` | `/login`, `/orders` | `/login`, `/payments` | `/login`, `/accounts` |
| Command injection | `/ping` | `/ping` | `/ping` | `/ping` | `/ping` |
| Path traversal | `/files` | `/files` | `/files` | `/files` | `/files` |
| SSRF | `/fetch` | `/fetch` | `/fetch` | `/fetch` | `/fetch` |
| Cross-site scripting | `/search` (reflected), `/reviews` (stored) | | `/receipt` | | `/welcome` |
| Code or template injection | `/calc` (eval) | `/hello` (Jinja template) | | `/greeting` (Text4Shell) | |
| Unsafe deserialisation | | `/cart` (pickle cookie) | | `/restore` (Java serialisation) | `/api/import` (Newtonsoft `TypeNameHandling.All`) |
| XML external entities | | | | `/invoice` | |
| Prototype pollution | `/api/profile` (lodash) | | | | |
| Missing access control | `/admin/users`, `/api/users/<id>` | `/admin/export` | `/admin/orders` | `/admin/payments` | `/admin/accounts` (no key is let in) |
| Open redirect | `/go` | | | | `/go` |
| Weak cryptography | MD5 passwords | MD5 passwords | MD5, `math/rand` order tokens, TLS checks off | MD5, DES/ECB for cards | SHA-1 passwords |
| Hard-coded secrets | `config.js` (AWS keys, JWT, Slack, DB password), `Dockerfile` | `app.py` | `main.go` (Stripe-format key) | `application.properties`, `gateway-signing.pem` (private key) | `appsettings.json`, `Program.cs` |
| Errors shown to users | stack traces | Flask debug with `LAB_DEBUG=1` | driver errors | `include-stacktrace=always` | developer exception page |

**Outdated dependencies with known CVEs:**
- Node: express 4.17.1, lodash 4.17.15, axios 0.21.1, jsonwebtoken 8.5.1
- Python: Flask 2.2.2, Werkzeug 2.2.2, requests 2.25.1, urllib3 1.26.17, PyJWT 1.7.1
- Go: dgrijalva/jwt-go 3.2.0, tidwall/gjson 1.6.0
- Java: Spring Boot 2.6.5 (Spring4Shell), commons-text 1.9 (Text4Shell), commons-collections 3.2.1, sqlite-jdbc 3.36.0.3
- .NET: Newtonsoft.Json 12.0.1, System.Text.Json 8.0.0

**Infrastructure and pipeline:**
- `infra/terraform/main.tf`: public bucket, SSH and database open to the internet, public unencrypted database, admin-everything policy, keys in the provider
- `infra/k8s/storefront.yaml`: privileged, root, host network, host PID and the host's disk mounted, `latest` image, password in the environment
- `services/storefront-node/Dockerfile`: `latest` image, secret in `ENV`, runs as root
- `.github/workflows/ci.yml`: `pull_request_target` checking out the fork's code, script injection through the PR title, `curl | bash`, a secret echoed, `write-all` permissions

## Pushing it to GitHub

GitHub's push protection may stop the push because of the fake keys (the AWS and Stripe-format ones). Allow them with the link GitHub prints, choosing "It's used in tests". Keep the repository private.
