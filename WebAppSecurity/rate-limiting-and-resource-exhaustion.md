# 🚦 Rate Limiting & Resource Exhaustion

_Last reviewed: 2026-11-28_

> [!CAUTION]
> **Authorized use only.** Load, flood and oversized-input tests can take a service down. Run them against local code or the [Secure API lab](labs/secure-api/README.md), or in a written scope with agreed limits and stop conditions. See [LEGAL.md](../LEGAL.md).

**Prerequisites:** [API threat modeling](api-threat-modeling.md) · [Client-side retry policy (429, Retry-After)](../Data-Engineering/Phase2/api_file_ingestion.md)

## 🎯 Purpose

Show how an API limits what one caller can consume: request rate, body size, page size, query cost, decompressed size, message size and concurrency. Also covers how to signal those limits with standard HTTP status codes and headers.

## ⚙️ Function

Covers OWASP API Security Top 10 2023 API4 (Unrestricted Resource Consumption) and API6 (Unrestricted Access to Sensitive Business Flows), ASVS 5.0.0 2.4.1, [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585) §4 (429), and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §10.2.3 (`Retry-After`) and §15.5.14 (413). Notes the status of the IETF `RateLimit` header draft. Code comes from the lab's [`impl/fixed_api.py`](labs/secure-api/impl/fixed_api.py) and a tested stdlib limiter.

## 🏆 Goal

Every input that costs CPU, memory, storage, money or a human's attention has a documented limit. The limit is enforced before the expensive work starts, answered with the right status code, and covered by a test.

## 📋 When To Use

- Adding a search, export, list, upload, GraphQL or batch endpoint
- Protecting login, OTP, password reset, signup, checkout or invitation flows
- Choosing gateway versus application-level limits
- Responding to a scraping, credential-stuffing or cost-spike incident

## 📑 Table Of Contents

- [Limits Every API Needs](#️-limits-every-api-needs)
- [Signaling Limits Over HTTP](#️-signaling-limits-over-http)
- [Rate Limiter Implementation](#-rate-limiter-implementation)
- [Size, Page & Cost Limits](#️-size-page--cost-limits)
- [Sensitive Business Flows: API6](#-sensitive-business-flows-api6)
- [Verification Tests](#-verification-tests)
- [References](#-references)
- [See Also](#-see-also)

<a id="limits-every-api-needs"></a>
## ⚠️ Limits Every API Needs

| Resource | Limit | Where | Lab case |
| --- | --- | --- | --- |
| Request rate per caller | N requests per window, keyed by token or account (not only IP) | Gateway for coarse limits, application for per-account and per-object limits | `rate-limit-429-retry-after` |
| Request body | Byte cap checked from `Content-Length` before reading, and a cap while streaming | Edge and handler | `max-body-size` |
| Page size | Server-side maximum; clamp or refuse larger `limit` values | Handler | `max-page-size` |
| Decompressed size and file count | Checked before and during inflation | Upload handler | `archive-decompression-bomb` |
| GraphQL depth, aliases, tokens, cost | Validation rules before execution | GraphQL layer | `graphql-depth-limit`, `graphql-alias-limit` |
| gRPC message size and concurrency | `grpc.max_receive_message_length`, `maximum_concurrent_rpcs` | Server options | - |
| Time | Timeouts on requests, upstream calls and slow clients | Everywhere | - |

The OWASP Denial of Service Cheat Sheet adds two design rules worth copying: use "validation that is cheap in resources first", and set a minimum ingress data rate with request-read timeouts against slow HTTP attacks.

<a id="signaling-limits-over-http"></a>
## ⚠️ Signaling Limits Over HTTP

| Situation | Response | Source |
| --- | --- | --- |
| Caller over its rate | `429 Too Many Requests`; "MAY include a Retry-After header"; "MUST NOT be stored by a cache" | RFC 6585 §4 |
| Body too large | `413 Content Too Large`; send `Retry-After` if the condition is temporary | RFC 9110 §15.5.14 |
| Service overloaded or a dependency down | `503 Service Unavailable`, optionally `Retry-After` | RFC 9110 §15.6.4 |
| Header fields too large | `431 Request Header Fields Too Large` | RFC 6585 §5 |

`Retry-After` is either an HTTP-date or a whole number of seconds (`delay-seconds = 1*DIGIT`, RFC 9110 §10.2.3). The fixed lab answers with a problem-details body and `Cache-Control: no-store`:

```python
return problem(429, "Too Many Requests", f"limit is {RATE_LIMIT} per {RATE_WINDOW} s",
               headers=[("Retry-After", str(retry)), ("Cache-Control", "no-store")])
```

> [!NOTE]
> **`RateLimit` header fields are still a draft.** [`draft-ietf-httpapi-ratelimit-headers-12`](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/) (November 2026) defines `RateLimit-Policy` (for example `burst;q=100;w=60,"daily";q=1000;w=86400`) and `RateLimit` (for example `default;a=50;w=30`). The `a` parameter is the available quota. Older drafts and blog posts use different syntax, so do not copy it. If both `Retry-After` and `RateLimit` are sent, §5 says `Retry-After` "SHOULD NOT reference a point in time earlier than the end of the effective window". The draft is an Internet-Draft, not an RFC. Clients should rely on 429 and `Retry-After`.

<a id="rate-limiter-implementation"></a>
## 🌐 Rate Limiter Implementation

A sliding-window limiter keyed by access token. The clock is injected so tests do not sleep. Run as written on Python 3.14.10:

```python
import time
from collections import defaultdict, deque

class SlidingWindowLimiter:
    """At most `limit` requests per `window` seconds per key (one process only)."""

    def __init__(self, limit: int, window: float, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str) -> int | None:
        """None if allowed, else the Retry-After value in whole seconds."""
        now, q = self.clock(), self.hits[key]
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= self.limit:
            return max(1, int(self.window - (now - q[0])) + 1)
        q.append(now)
        return None

t = [1000.0]
lim = SlidingWindowLimiter(5, 60, clock=lambda: t[0])
results = [lim.check("token-a") for _ in range(8)]
assert results[:5] == [None] * 5 and all(r and r >= 1 for r in results[5:]), results
assert lim.check("token-b") is None            # other keys are independent
t[0] += 61
assert lim.check("token-a") is None            # the window has passed
```

Production notes:

- **Shared state.** A limiter in one process is bypassed by spreading requests over instances. Keep counters in a shared store with atomic increments. The lab's limiter is a per-process dictionary, as its README states.
- **Key choice.** Key by authenticated principal and by target object (for example, per account being logged into), not only by client IP. Credential stuffing spreads over many IPs; a per-target limit still catches it.
- **Lockout abuse.** The OWASP DoS sheet warns that user lockout can itself be used for denial of service. Prefer slowing down or step-up challenges over hard lockout.
- **Retries.** The draft's §9.5 suggests adding jitter to the effective window, so that clients whose quota resets at the same moment do not all return at once.

<a id="size-page--cost-limits"></a>
## ⚠️ Size, Page & Cost Limits

**Body size, before reading.** The fixed lab refuses on the declared length, so no byte of an oversized body is buffered:

```python
if req.content_length > MAX_NOTE_BYTES:
    return problem(413, "Content Too Large", f"limit is {MAX_NOTE_BYTES} bytes")
```

A declared length can be absent (chunked transfer) or wrong. Frameworks and proxies that stream bodies also need a cap on bytes actually read. Set both at the edge (proxy body limit) and in the application. A length that does not parse as a non-negative decimal integer is invalid framing: RFC 9112 §6.3 says the server "MUST respond with a 400 (Bad Request) status code and then close the connection". The lab's plain `http.server` layer does not do this. It turns a non-numeric value into 0 and passes a negative one through, so `Content-Length: -1` gets past the `>` comparison above and the body is then read to end of stream. Treat the lab check as a teaching example of ordering, not as a complete body-size control.

**Page size, clamped.**

```python
limit = max(1, min(limit, MAX_PAGE_SIZE))
```

In `max-page-size`, `limit=100000` returned all 500 items from the vulnerable twin and 50 from the fixed twin. Prefer cursor pagination for large collections; deep offsets are expensive for many databases.

**Decompression.** Check the declared uncompressed size and file count before extracting (ASVS 5.2.3), then count bytes while inflating, because archive headers can lie. See [file upload & parser boundaries](file-upload-and-parser-boundaries.md#archives-zip-slip--decompression-bombs).

**GraphQL cost.** ASVS 4.3.1 asks for "a query allowlist, depth limiting, amount limiting, or query cost analysis". See [webhooks, GraphQL & gRPC](webhooks-graphql-and-grpc.md#graphql).

**gRPC.** `grpc.server(..., maximum_concurrent_rpcs=N)` returns `RESOURCE_EXHAUSTED` above N concurrent RPCs. The channel argument `grpc.max_receive_message_length` caps inbound message size. Set deadlines on every client call.

<a id="sensitive-business-flows-api6"></a>
## 🔄 Sensitive Business Flows: API6

API6:2023 is about automated abuse of a legitimate flow: buying out stock, mass account creation, referral fraud, scraping. Rate limits help, but the control is a business rule. ASVS 2.4.1 asks for "anti-automation controls" against excessive calls that could cause data exfiltration, garbage data, quota exhaustion or overuse of costly resources. ASVS 2.3.2 asks for business-logic limits as documented. Typical measures:

- Per-account and per-object quotas (orders per hour, invites per day)
- Step-up checks for high-value actions, and multi-user approval at L3 (ASVS 2.3.5)
- Device or behaviour signals where the threat model justifies them

The lab has no API6 case; these measures are not tested here.

<a id="verification-tests"></a>
## ✅ Verification Tests

| Test | Expected |
| --- | --- |
| Send limit + 3 requests in one window with one token | The last 3 get 429 with an integer `Retry-After`; responses are not cacheable |
| Same burst with a second token | Not throttled by the first token's usage |
| Advance an injected clock past the window | Requests allowed again |
| Body one byte over the limit, with `Content-Length` | 413, handler did not read the body |
| `limit=100000` | Page capped at the documented maximum |
| GraphQL query over the depth or alias limit | 400 before any resolver runs |
| Login attempts for one account from many keys | Per-account limit applies |

In [CI run 46241150192](https://github.com/Pnwcomputers/ULTIMATE-CYBERSECURITY-MASTER-GUIDE/actions/runs/46241150192), the lab's fixed twin answered 3 of 8 searches with 429 and `Retry-After: 60`, capped the page at 50, and refused the 1 MiB body with 413. The limits (5 per 60 s, 50 items, 16 KiB) are lab values chosen for teaching, not values taken from a standard.

## 📚 References

- [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/): API4, API6
- [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)
- [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585) · [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)
- [draft-ietf-httpapi-ratelimit-headers](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/) (Internet-Draft)
- [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0): V2.3, V2.4, V4.3, V5.2

<a id="see-also"></a>
<a id="related-files"></a>
## 📎 See Also

- [OWASP Cheat Sheet Series](./owasp-cheat-sheet-series.md#apis-web-services--abuse-resistance): denial-of-service and bot-management cheat sheets
- [API ingestion client retry policy](../Data-Engineering/Phase2/api_file_ingestion.md): the client side of 429 and `Retry-After`
- [File upload & parser boundaries](file-upload-and-parser-boundaries.md)
- [Webhooks, GraphQL & gRPC](webhooks-graphql-and-grpc.md)
- [README.md](README.md) - Web Application Security index
- [labs/secure-api/impl/fixed_api.py](labs/secure-api/impl/fixed_api.py) - `search`, `list_items`, `create_note`
- [labs/secure-api/README.md](labs/secure-api/README.md) - Lab cases and CI evidence

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
