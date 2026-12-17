const Docker = require('dockerode');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;

const docker = new Docker({ socketPath: '/var/run/docker.sock' });
const ADMIN_URL = process.env.APISIX_ADMIN_URL;
const ADMIN_KEY = process.env.APISIX_ADMIN_KEY;
const DISCOVERY_MODE = process.env.DISCOVERY_MODE || 'swarm'; // 'swarm' or 'container'
const DISCOVERY_COMPOSE_PROJECT = process.env.DISCOVERY_COMPOSE_PROJECT;

let cloudflareIps = [];
const cfProtect = process.env.GATEWAY_CF_PROTECT === 'true';

const jwtSecretUrl = process.env.JWT_SECRET_URL;
const jwtCookieName = process.env.JWT_COOKIE_NAME;

const defaultReqRate = parseInt(process.env.DEFAULT_REQ_RATE);
const defaultBurst = parseInt(process.env.DEFAULT_BURST);
const defaultConnMax = parseInt(process.env.DEFAULT_CONN_MAX);

const gatewayDomain = process.env.GATEWAY_DOMAIN;
const gatewayNetworkName = process.env.GATEWAY_NETWORK_NAME;
const loginRedirectUrl = process.env.LOGIN_REDIRECT_URL;
const loginRedirectArgKey = process.env.LOGIN_REDIRECT_URL_ARGKEY;
const PRUNE_ROUTE_ID_PREFIX = 'swarm';

const disable_jwt = process.env.GATEWAY_DISABLE_JWT

const dbUrl = process.env.DB_URL;
let dbPool = null;
if (dbUrl) {
  const { Pool } = require('pg');
  dbPool = new Pool({ connectionString: dbUrl });
  dbPool.on('error', err => console.error(`[Models] db error: ${err.message}`));
}
let allowedModels = [];

// Stable fallback secret generated once at startup, used when the auth
// service is unreachable. A per-cycle random would defeat the hash guard.
const fallbackJwtSecret = crypto.randomBytes(32).toString('hex');

// Cache of last-pushed config hashes to avoid unnecessary etcd writes.
// Each unconditional PUT bumps the etcd revision and forces APISIX workers
// to reload + recompile inline Lua, leaking LuaJIT memory over time.
const configHashCache = new Map();

/**
 * Only PUT to the APISIX Admin API when the payload or source version changed.
 *
 * Without this guard, every discovery cycle (~10s) writes identical routes
 * to etcd. Each write bumps the etcd revision, which triggers APISIX
 * workers to reload configs and recompile inline Lua (serverless plugins).
 * LuaJIT never returns freed memory to the OS, so the resulting
 * fragmentation grows gateway RSS monotonically (~1 GiB/worker/day).
 */
async function putIfChanged(url, data, versionIndex = '') {
  const hash = crypto.createHash('md5')
    .update(`${JSON.stringify(data)}:${versionIndex}`)
    .digest('hex');
  if (configHashCache.get(url) === hash) return false;
  await axios.put(url, data, { headers: { 'X-API-KEY': ADMIN_KEY } });
  configHashCache.set(url, hash);
  return true;
}

/**
 * Main discovery loop
 */
async function discover() {
  try {
    console.log('--- service discover ---');
    const jwtSecret = await fetchJwtSecret();
    const sslOpen = await syncSsl();
    await updateConsumer(jwtSecret);
    await updateGlobalRules();
    await updateAllowedModels();

    if (disable_jwt === 'true') {
      console.log('[Barebone] JWT protection disabled!');
    }

    // Discover available containers or services
    let targets = [];
    if (DISCOVERY_MODE === 'container') {
      const containers = await docker.listContainers();
      for (const container of containers) {
        const labels = container.Labels || {};
        if (
          DISCOVERY_COMPOSE_PROJECT
          && labels['com.docker.compose.project'] !== DISCOVERY_COMPOSE_PROJECT
        ) {
          continue;
        }
        if (labels['gateway.route']) {
          // Use docker-compose service name if available, otherwise fallback to container name.
          // The container name in Docker Engine API may contain a leading slash which will be trimmed.
          const container_name = container.Names[0].replace(/^\//, '');
          const name = labels['com.docker.compose.service'] || container_name;
          targets.push({ name, labels });
        }
      }
    } else {
      const services = await docker.listServices();
      for (const service of services) {
        const labels = service.Spec.Labels || {};
        if (labels['gateway.route']) {
          targets.push({ name: service.Spec.Name, labels, versionIndex: service.Version.Index });
        }
      }
    }

    // Discover new routes
    const activeRouteIds = new Set();
    for (const target of targets) {
      activeRouteIds.add(target.name);
      await rewriteRoute(target.name, target.labels, sslOpen, target.versionIndex);
    }

    // Prune existing orphaned routes
    try {
      const existingRoutes = await axios.get(`${ADMIN_URL}/routes`, { headers: { 'X-API-KEY': ADMIN_KEY } });
      const routes = existingRoutes.data?.list || [];

      for (const route of routes) {
        const routeId = route.value.id;
        if (!routeId.startsWith(PRUNE_ROUTE_ID_PREFIX)) continue;
        if (!activeRouteIds.has(routeId)) {
          console.log(`[Cleanup] Removing orphaned route: ${routeId}`);
          await axios.delete(`${ADMIN_URL}/routes/${routeId}`, { headers: { 'X-API-KEY': ADMIN_KEY } });
        }
      }
    } catch (e) {
      console.error(`[Cleanup] Failed to fetch/prune existing routes: ${e.message}`);
    }

  } catch (err) {
    console.error(`Error during discovery: ${err.message}`);
  }
}

async function updateCloudflareIps() {
  try {
    const [v4, v6] = await Promise.all([
      axios.get('https://www.cloudflare.com/ips-v4', { timeout: 5000 }),
      axios.get('https://www.cloudflare.com/ips-v6', { timeout: 5000 })
    ]);
    const ips = [...v4.data.split('\n'), ...v6.data.split('\n')]
      .map(ip => ip.trim())
      .filter(ip => ip !== '');

    if (ips.length > 0) {
      cloudflareIps = ips;
      console.log(`[Cloudflare] Successfully updated ${ips.length} IP ranges.`);
    }
  } catch (err) {
    console.error(`[Cloudflare] Failed: ${err.message}, using ${cloudflareIps.length} cached IPs.`);
  }
}

async function fetchJwtSecret() {
  try {
    const res = await axios.get(`http://${jwtSecretUrl}`, { timeout: 6000 });
    const jwtSecret = res.data;
    console.log(`[JWT] secret loaded: ${jwtSecret.substring(0, 5)}...`);
    return jwtSecret;

  } catch (err) {
    console.error(`[JWT] secret unavailable: ${err.message}`);
    return null;
  }
}

async function syncSsl() {
  if (!gatewayDomain) return false;

  const acmeRoot = '/acme.sh';
  if (!fs.existsSync(acmeRoot)) return false;

  // Find directory matching domain (exact or with _ecc suffix)
  const domainDir = fs.readdirSync(acmeRoot).find(d =>
    d === gatewayDomain || d === `${gatewayDomain}_ecc`
  );

  if (!domainDir) {
    console.warn(`[SSL] skipping, no acme directory ${gatewayDomain}`);
    return false;
  }

  const certPath = path.join(acmeRoot, domainDir, 'fullchain.cer');
  const keyPath = path.join(acmeRoot, domainDir, `${gatewayDomain}.key`);
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    console.warn(`[SSL] skipping, cert/key not found in ${domainDir}`);
    return false;
  }

  try {
    const cert = fs.readFileSync(certPath, 'utf8');
    const key = fs.readFileSync(keyPath, 'utf8');

    const sslData = {
      id: "gateway-ssl",
      cert: cert,
      key: key,
      snis: [gatewayDomain, `www.${gatewayDomain}`, `*.${gatewayDomain}`]
    };

    await putIfChanged(`${ADMIN_URL}/ssls/gateway-ssl`, sslData);
    console.log(`[SSL] SSL is on: ${gatewayDomain} from ${domainDir}`);
    return true;

  } catch (err) {
    console.error(`[SSL] SSL setup failed: ${err.message}`);
    return false;
  }
}

async function updateConsumer(jwtSecret) {
  try {
    const d = {
      username: "dummy-consumer",
      plugins: {
        "jwt-auth": {
          key: "gateway-auth", /* for `iss: gateway-auth` in a JWT payload */
          /* the secret is used globally, if it is unset, fallback to random */
          secret: jwtSecret || fallbackJwtSecret
        }
      }
    };

    await putIfChanged(`${ADMIN_URL}/consumers`, d);
  } catch (err) {
    console.error(`[Consumer] sync failed: ${err.message}`);
  }
}

async function updateGlobalRules() {
  try {
    const d = {
      plugins: {
        "prometheus": {}
      }
    };
    await putIfChanged(`${ADMIN_URL}/global_rules/1`, d);
  } catch (err) {
    console.error(`[GlobalRules] sync failed: ${err.message}`);
  }
}

async function updateAllowedModels() {
  if (!dbPool) return;
  try {
    const res = await dbPool.query(
      'SELECT DISTINCT model_id FROM "Models" WHERE user_uid = 1 ORDER BY model_id'
    );
    allowedModels = res.rows.map(row => row.model_id).filter(Boolean);
  } catch (err) {
    console.error(`[Models] update failed: ${err.message}`);
  }
}

async function rewriteRoute(serviceName, labels, sslOpen, versionIndex) {
  const routePath = labels['gateway.route'];
  const scheme = labels['gateway.scheme'] || 'http';
  const port = labels['gateway.port'] || '80';
  const priority = getRoutePriority(routePath, labels['gateway.route_priority']);

  // Redirect HTTP to HTTPS if SSL is on, EXCEPT for priority 100 routes
  // (ACME HTTP-01 challenge) which must stay plain HTTP because the
  // certificate hasn't been issued yet.
  const forceHttps = (sslOpen && priority !== 100)

  const enableWebsocket = labels['gateway.websocket'] === 'true';
  const chashLabel = labels['gateway.upstream_chash']
  const readTimeout = labels['gateway.read_timeout']
    ? Number(labels['gateway.read_timeout'])
    : enableWebsocket ? 3600 : 60 // 1 hour timeout for websockets

  const d = {
    name: `${serviceName}-route`,
    uris: getRouteUris(routePath),
    priority: priority,
    enable_websocket: enableWebsocket,
    upstream: await getUpstreamConfig(
      scheme,
      serviceName,
      port,
      readTimeout,
      chashLabel
    ),
    plugins: getPluginsConfig(routePath, labels, forceHttps)
  };

  if (labels['gateway.host']) {
    d.hosts = labels['gateway.host'].split(',').map(host => host.trim()).filter(Boolean);
  }

  if (labels['gateway.methods']) {
    d.methods = JSON.parse(labels['gateway.methods']);
  }

  console.log(`[${d.priority}]: ${d.uris} => ${serviceName}:${port}`);

  try {
    await putIfChanged(`${ADMIN_URL}/routes/${serviceName}`, d, versionIndex);
  } catch (err) {
    console.error(`Failed to sync ${serviceName}: ${err.message}`);
  }
}

/**
 * gateway.route label patterns:
 *   "foo"          → /foo, /foo/*
 *   "foo,bar"      → /foo, /foo/*, /bar, /bar/*
 *   "_only_root_"  → /                            (exact root only, no wildcard)
 *   "_root_"       → /, /*                        (catch-all, priority 0)
 *   "_404_"        → /*                           (fallback, priority -1)
 */
function getRouteUris(routePath) {
  if (routePath === '_root_') return ["/", "/*"];
  if (routePath === '_404_') return ["/*"];

  // Split comma-separated routes and build the uri array
  const paths = routePath.split(',').map(p => p.trim());
  const uris = [];
  for (const p of paths) {
    if (p === '_only_root_') {
      uris.push("/");
      continue;
    }
    if (p) {
      /* cleanP handles p=/foo and p=/foo/ */
      const cleanP = p.replace(/\/+$/, '');
      if (cleanP) {
        uris.push(`/${cleanP}`);
        uris.push(`/${cleanP}/*`);
      }
    }
  }
  return uris;
}

function getRoutePriority(routePath, customPriority) {
  if (customPriority) return parseInt(customPriority);
  if (routePath === '_root_') return 0;
  if (routePath === '_404_') return -1;
  return 10;
}

// Resolve replica IPs on the gateway network for consistent hashing.
// Multi-homed services (attached to both gateway and database networks)
// can resolve via Docker DNS to the database-network IP instead of the
// gateway-network IP, which APISIX (isolated to gateway_net) cannot route to.
async function getServiceTaskIps(serviceName) {
  if (gatewayNetworkName) {
    const tasks = await docker.listTasks({
      filters: { service: [serviceName], 'desired-state': ['running'] }
    });
    const ips = tasks.flatMap(t =>
      (t.NetworksAttachments || [])
        .filter(n => n.Network?.Spec?.Name?.endsWith(gatewayNetworkName))
        .flatMap(n => (n.Addresses || []).map(a => a.split('/')[0]))
    );
    if (ips.length > 0) return ips;
  }
  return dns.resolve4(`tasks.${serviceName}`);
}

async function getUpstreamConfig(
  scheme,
  serviceName,
  port,
  readTimeout,
  chashLabel
) {
  // by default, LB is handled by Swarm.
  let loadbalance = {
    type: 'roundrobin', // this is a required placeholder
    nodes: { [`${serviceName}:${port}`]: 1 }
  }

  // unless we specify chash in which case it requires to be swarm host-mode
  if (chashLabel && DISCOVERY_MODE === 'swarm') {
    try {
      const chashCfg = JSON.parse(chashLabel);
      const ips = await getServiceTaskIps(serviceName);
      loadbalance.type = 'chash';
      loadbalance.hash_on = chashCfg.hash_on;
      loadbalance.key = chashCfg.key;
      loadbalance.nodes = Object.fromEntries(
        ips.sort().map(ip => [`${ip}:${port}`, 1])
      );
    } catch (e) {
      console.error(`Upstream hash parse error: ${e.message}`);
    }
  }

  const upstream_config = {
    scheme: scheme,
    ...loadbalance,
    timeout: {
      connect: 60,
      send: 60,
      read: readTimeout
    }
  };
  return upstream_config;
}

function getPluginsConfig(routePath, labels, forceHttps) {
  const plugins = {};
  applyRealIpPlugin(plugins);
  applyForceHttpsPlugin(plugins, forceHttps)
  applyRateLimitPlugins(plugins, labels['gateway.limits']);
  applyLimitCountPlugin(plugins, labels['gateway.limit_count']);
  applyRequireRolePlugin(plugins, labels['gateway.require_role']);
  applyUriBlockerPlugin(plugins, routePath, labels['gateway.internal']);
  applyJwtProtectPlugin(plugins, routePath, labels['gateway.protect']);
  applyModelAllowlistPlugin(plugins, labels['gateway.model_allowlist']);
  applyUriRewritePlugin(
    plugins,
    routePath,
    labels['gateway.unsafe_uri'],
    labels['gateway.preserve_uri'],
    labels['gateway.remote_user']
  )
  return plugins;
}

function applyRealIpPlugin(plugins) {
  /* in case another load balancer sits in front of the Swarm */
  if (cloudflareIps.length > 0) {
    plugins['real-ip'] = {
      source: "http_cf_connecting_ip", // restored from CF-Connecting-IP header
      trusted_addresses: cloudflareIps
    };
  }
}

function applyForceHttpsPlugin(plugins, forceHttps) {
  if (forceHttps) {
    plugins["redirect"] = {
      "http_to_https": true
    };
  }
}

function applyRateLimitPlugins(plugins, limitsLabel) {
  let rate = defaultReqRate;
  let burst = defaultBurst;
  let conn = defaultConnMax;
  let rateCode = 429; // Set for Rate Limit
  let connCode = 503; // Set for Conn Limit

  if (limitsLabel) {
    try {
      const limits = JSON.parse(limitsLabel);
      if (limits.rate !== undefined) rate = limits.rate;
      if (limits.burst !== undefined) burst = limits.burst;
      if (limits.conn !== undefined) conn = limits.conn;
    } catch (e) {
      console.error(`Limit parse error: ${e.message}`);
    }
  }

  if (rate > 0) {
    plugins['limit-req'] = {
      rate: rate,
      burst: burst,
      rejected_code: rateCode,
      key_type: "var",
      key: "remote_addr"
    };
  }
  if (conn > 0) {
    plugins['limit-conn'] = {
      conn: conn,
      burst: 0,
      default_conn_delay: 0.1,
      rejected_code: connCode,
      key_type: "var",
      key: "remote_addr"
    };
  }
}

function applyLimitCountPlugin(plugins, limitCountLabel) {
  if (!limitCountLabel) return;

  try {
    const limit = JSON.parse(limitCountLabel);
    plugins['limit-count'] = {
      count: limit.count,
      time_window: limit.time_window,
      policy: "local",
      rejected_code: 429,
      key_type: "var",
      key: limit.key
    };
  } catch (e) {
    console.error(`Limit count parse error: ${e.message}`);
  }
}

function applyRequireRolePlugin(plugins, require_role) {
  if (require_role) {
    plugins["serverless-post-function"] = plugins["serverless-post-function"] || { functions: [] };
    plugins["serverless-post-function"].functions.push(
      "return function(conf, ctx)\n" +
      "  local jwt = ctx.jwt_auth_payload\n" +
      "  if not jwt or jwt.role ~= '" + require_role + "' then\n" +
      "    return 403, { error = '" + require_role + " role required.', payload = jwt }\n" +
      "  end\n" +
      "end"
    );
  }
}

function applyUriBlockerPlugin(plugins, routePath, internalLabel) {
  if (!internalLabel) return;
  try {
    const rules = JSON.parse(internalLabel).map(p => {
      const path = p.startsWith('/') ? p : `/${p}`;
      if (path === '/') {
        return `^/${routePath}(/.*)?$`;
      } else {
        return `^/${routePath}${path}(/.*)?$`;
      }
    });
    plugins['uri-blocker'] = {
      block_rules: rules,
      rejected_code: 403
    };
  } catch (e) {
    console.error(`Internal paths parse error: ${e.message}`);
  }
}

function applyJwtProtectPlugin(plugins, routePath, protectLabel) {
  if (disable_jwt === 'true') return

  if (!protectLabel) return;
  try {
    const routePrefix = routePath === '_root_' ? '' : `/${routePath}`;
    const paths = JSON.parse(protectLabel).map(p => {
      const path = p.startsWith('/') ? p : `/${p}`;
      if (path === '/') {
        return routePrefix ? `${routePrefix}(/|$)` : '/';
      } else {
        return `${routePrefix}${path}(/|$)`;
      }
    });
    const regex = `^(${paths.join('|')})`;

    plugins["jwt-auth"] = {
      store_in_ctx: true,
      cookie: jwtCookieName,
      key_claim_name: "iss",
      _meta: {
        filter: [
          ["uri", "~~", regex]
        ]
      }
    };

    // Redirect to login page when jwt-auth rejects the request (401).
    // Uses header_filter phase which runs even on error responses,
    // so it catches all failures: missing token, expired, invalid, etc.
    if (loginRedirectUrl) {
      plugins["serverless-pre-function"] = plugins["serverless-pre-function"] || {
        phase: "header_filter", functions: []
      };
      plugins["serverless-pre-function"].phase = "header_filter";
      const LuaRedirectUrl = `'${loginRedirectUrl}?' .. '${loginRedirectArgKey}='`
        + " .. ngx.escape_uri(ngx.var.request_uri)";
      plugins["serverless-pre-function"].functions.push(
        "return function(conf, ctx)\n" +
        "  if ngx.status == 401 then\n" +
        "    local accept = ngx.req.get_headers()['Accept'] or ''\n" +
        "    if string.find(accept, 'application/json') then\n" +
        "      return\n" +
        "    end\n" +
        "    ngx.status = 302\n" +
        "    ngx.header['Location'] = " + LuaRedirectUrl + "\n" +
        "  end\n" +
        "end"
      );
    }

    // Set X-User-Uid header from JWT payload after jwt-auth (priority 2510).
    // serverless-post-function runs at priority -2000 in access phase (default).
    plugins["serverless-post-function"] = plugins["serverless-post-function"] || { functions: [] };
    plugins["serverless-post-function"].functions.push(
      "return function(conf, ctx)\n" +
      "  local core = require('apisix.core')\n" +
      "  local jwt = ctx.jwt_auth_payload\n" +
      "  if jwt and jwt.uid then\n" +
      "    core.request.set_header(ctx, 'X-User-Uid', jwt.uid)\n" +
      "  end\n" +
      "end"
    );

  } catch (e) {
    console.error(`Protect paths parse error: ${e.message}`);
  }
}

function applyModelAllowlistPlugin(plugins, allowlistLabel) {
  if (allowlistLabel !== 'true') return;
  // Not request-validation: it re-encodes the body with cjson, whose key order
  // varies per process, and an upstream prompt cache then misses on the same
  // conversation. rapidjson with sorted keys sends identical bytes every time.
  plugins["serverless-post-function"] = plugins["serverless-post-function"] || { functions: [] };
  plugins["serverless-post-function"].functions.push(`
local core = require('apisix.core')
local rapidjson = require('rapidjson')
local allowedModels = { ${allowedModels.map(m => `[${JSON.stringify(m)}] = true`).join(', ')} }
local jsonRoutes = {
  ['/v1/chat/completions'] = true,
  ['/v1/completions'] = true,
  ['/v1/responses'] = true,
  ['/v1/responses/compact'] = true,
  ['/v1/alpha/search'] = true,
  ['/backend-api/codex/responses'] = true,
  ['/backend-api/codex/responses/compact'] = true,
  ['/backend-api/codex/alpha/search'] = true,
  ['/v1/messages'] = true,
  ['/v1/messages/count_tokens'] = true,
  ['/v1beta/interactions'] = true
}
return function(conf, ctx)
  local method, uri = ctx.var.request_method, ctx.var.uri
  if method == 'GET' or method == 'HEAD' or method == 'OPTIONS'
      or uri:find('^/v[08]/management/') then
    return -- let through
  end
  local model = uri:match('^/v1beta/models/([^:]+):[^:]+$')
  local json
  if jsonRoutes[uri] then
    json = rapidjson.decode(core.request.get_body() or '')
    model = type(json) == 'table' and json.model
  end
  if not allowedModels[model] then
    return 403, 'model not allowed'
  end
  if json then
    ngx.req.set_body_data(rapidjson.encode(json, { sort_keys = true }))
  end
end`);
}

function applyUriRewritePlugin(plugins, routePath, unsafe_uri, preserve_uri, remoteUser) {
  const regex_uri = [];
  const paths = routePath.split(',').map(p => p.trim()).filter(p => p);
  for (const p of paths) {
    if (p.startsWith('_')) continue;

    if (preserve_uri !== 'true') {
      const cleanP = p.replace(/\/+$/, '');
      if (!cleanP) continue;
      regex_uri.push(`^/${cleanP}/(.*)`, "/$1", `^/${cleanP}$`, "/");
    }
  }

  const proxyRewrite = {
    headers: {
      "X-Original-URI": "$request_uri",
      "X-User-Uid": "0", /* Authenticated user defaults to 0 */
      ...(remoteUser && { "X-Remote-User": remoteUser })
    },
    use_real_request_uri_unsafe: unsafe_uri === 'true',
    ...(regex_uri.length > 0 && { regex_uri })
  };
  plugins["proxy-rewrite"] = proxyRewrite;
}

if (cfProtect) {
  setInterval(updateCloudflareIps, 3600 * 1000);
  updateCloudflareIps();
}

setInterval(discover, 10 * 1000);
discover();
