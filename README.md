# Gateway Service

Dockerized Apache APISIX gateway for micro-services. It includes certificate bootstrap scripts and a Docker discovery daemon that turns service/container labels into APISIX routes.

## Runtime Modes

Start the gateway through `entrypoint.sh` with one of these modes:

```sh
/entrypoint.sh gateway
/entrypoint.sh sandbox
/entrypoint.sh barebone
```

- `gateway`: bootstraps against the main CA, generates gateway certificates, installs renewal hooks, and starts APISIX.
- `sandbox`: bootstraps against the sandbox CA, generates a sandbox certificate, installs renewal hooks, and starts APISIX.
- `barebone`: creates a placeholder local root CA and starts APISIX without the external CA bootstrap flow.

## Routing Labels

Add labels to Docker services or containers to publish them through the gateway. Services without `gateway.route` are ignored.

| Label | Required | Purpose |
| --- | --- | --- |
| `gateway.route` | yes | Route prefix. Use `_root_` for `/` and `/*`, or `_404_` for a catch-all fallback. Comma-separated prefixes are supported. |
| `gateway.scheme` | no | Upstream scheme. Defaults to `http`. |
| `gateway.port` | no | Upstream service port. Defaults to `80`. |
| `gateway.route_priority` | no | APISIX route priority. Defaults to `10`, `_root_` to `0`, and `_404_` to `-1`. |
| `gateway.methods` | no | JSON array of HTTP methods the route matches, for example `["GET"]`. Defaults to all methods. |
| `gateway.websocket` | no | Set to `true` to enable websocket support and a longer upstream read timeout. |
| `gateway.read_timeout` | no | Upstream read timeout in seconds, the longest wait between two reads. Defaults to `3600` with `gateway.websocket`, otherwise `60`. |
| `gateway.limits` | no | JSON object overriding rate limits, for example `{"rate":10,"burst":20,"conn":5}`. |
| `gateway.require_role` | no | Requires JWT payload field `role` to match this value. |
| `gateway.internal` | no | JSON array of route-relative paths to block with `403`. |
| `gateway.protect` | no | JSON array of route-relative paths that require JWT auth. |
| `gateway.unsafe_uri` | no | Set to `true` to enable APISIX `use_real_request_uri_unsafe`. |
| `gateway.preserve_uri` | no | Set to `true` to preserve the route prefix instead of stripping it before proxying upstream. |
| `gateway.remote_user` | no | Value for the upstream `X-Remote-User` identity header. Overwrites any client-supplied value; use for apps that trust proxy authentication (e.g. Guacamole HTTP header auth). |

Example:

```yaml
services:
  api:
    image: example-api
    labels:
      gateway.route: api
      gateway.port: "8080"
      gateway.protect: '["/"]'
      gateway.limits: '{"rate":50,"burst":100,"conn":20}'
```

With the default rewrite behavior, `/api/users` is proxied upstream as `/users`. Set `gateway.preserve_uri=true` if the upstream expects `/api/users`.
