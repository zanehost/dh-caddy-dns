# DreamHost DNS module for Caddy

This package contains a DNS provider module for [Caddy](https://caddyserver.com).
It manages DNS records in [DreamHost](https://www.dreamhost.com) zones, most commonly
to solve the [ACME DNS challenge](https://caddyserver.com/docs/automatic-https#dns-challenge)
for wildcard or internal certificates.

It uses the current [DreamHost API](https://developers.dreamhost.com/) (`/v1`) and
implements the [libdns](https://github.com/libdns/libdns) 1.x interfaces that modern
Caddy requires. It replaces the unmaintained
[caddy-dns/dreamhost](https://github.com/caddy-dns/dreamhost) module, which targets the
deprecated legacy API.

Unofficial personal project, not affiliated with DreamHost.

## Building

Build Caddy with this module using [xcaddy](https://github.com/caddyserver/xcaddy):

```sh
xcaddy build --with github.com/zanehost/dh-caddy-dns
```

## Credentials

Create an API key in the [DreamHost Panel API dashboard](https://panel.dreamhost.com/?tree=api.dashboard):

1. Give the key a name, such as `caddy`.
2. Under **Permissions**, set **DNS** to **Full Access** (this grants `dns:read` and
   `dns:write`). Leave every other scope at **No Access**.
3. Create the key and store it where Caddy can read it, such as the environment
   variable `DREAMHOST_API_KEY`.

Keys for the legacy DreamHost API (the ones under Billing → Legacy API Keys) do **not**
work with the new API. If you are upgrading from v0.1.x of this module, create a new key.

You can check a key with:

```sh
curl https://api.dreamhost.com/v1/me -H "Authorization: Bearer $DREAMHOST_API_KEY"
```

The response lists the key's permissions, which should include `dns:read` and `dns:write`.

## Config examples

Caddyfile, globally for all sites:

```caddyfile
{
	acme_dns dreamhost {env.DREAMHOST_API_KEY}
}
```

Caddyfile, per site, with timings suited to DreamHost (see below):

```caddyfile
example.com {
	tls {
		dns dreamhost {env.DREAMHOST_API_KEY}
		propagation_timeout 10m
		resolvers ns1.dreamhost.com
	}
}
```

The block form `dreamhost { api_key <key> }` is also accepted.

JSON, inside the `tls` app's automation policies:

```json
{
	"module": "acme",
	"challenges": {
		"dns": {
			"provider": {
				"name": "dreamhost",
				"api_key": "{env.DREAMHOST_API_KEY}"
			}
		}
	}
}
```

## How long changes take

DreamHost applies DNS changes in batches, and each change has been observed to take
about **three minutes** to complete. The API accepts a change immediately and returns a
task. This module waits for that task to finish, so a call returns only after DreamHost
has confirmed the change, or with an error if the change failed. When one call makes
several changes, they are all submitted first and then waited on together, so the
whole call still takes only about one batch.

For a certificate, expect about three minutes to create the challenge record. Then
Caddy waits for the record to appear on DreamHost's nameservers, and cleanup takes
about another three minutes. Caddy's default `propagation_timeout` of 2 minutes can be
too short, so raise it as in the example above.

## Limitations

- **TTLs are not configurable.** The API has no TTL field, so TTLs on input records are
  ignored and records read back report a TTL of 0 (unknown).
- **MX records are read-only for now.** The API lists MX records but does not yet
  support creating or changing them. This module returns an error if asked to write one.
- **Supported record types for writes:** A, AAAA, CNAME, TXT, NS, CAA, SRV, PTR, and ALIAS.
- **Protected records** (managed by DreamHost, such as those for hosted sites and
  DreamHost mail) cannot be changed. This module refuses to replace or delete them,
  and a wildcard delete skips them.
- **Rate limits** are per account and shared by all its keys: 300 creates and 300
  updates per hour, and 100 deletes per hour. One certificate uses one create and one
  delete. Rate-limited requests are retried automatically after the delay the API
  asks for. Every write carries an `Idempotency-Key`, so a retry is never applied twice.

## Development

```sh
go test ./...
```

The unit tests run against an in-memory fake of the API. To test against the real
API, using a zone you control, run:

```sh
DREAMHOST_API_KEY=... DREAMHOST_TEST_ZONE=example.com go test -v -run TestLive
```

This creates, replaces, and deletes a TXT record named `_libdns-live-test`, and it
takes about ten minutes because of the batching described above.
