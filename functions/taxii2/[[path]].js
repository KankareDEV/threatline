/*
 * Vulforce TAXII 2.1 server (read-only)
 * -------------------------------------
 * A Cloudflare Pages Function: Cloudflare runs this file for every request
 * under /taxii2/. It serves stix.json (written by fetch.py) through the TAXII
 * 2.1 API, so tools like MISP, OpenCTI or a SIEM can subscribe and pull only
 * what changed since their last poll.
 *
 * Endpoints (all GET):
 *   /taxii2/                                     discovery
 *   /taxii2/api/                                 API root information
 *   /taxii2/api/collections/                     the collections (one: "vulforce")
 *   /taxii2/api/collections/{id}/                one collection
 *   /taxii2/api/collections/{id}/objects/        objects, with added_after, limit, next, match[...]
 *   /taxii2/api/collections/{id}/objects/{oid}/  one object
 *   /taxii2/api/collections/{id}/objects/{oid}/versions/
 *   /taxii2/api/collections/{id}/manifest/       what is there, without the content
 *
 * No login: the data is public (TLP:WHITE). Nobody can write. An object's
 * "date added" is its "modified" time, which fetch.py only moves forward when
 * the object really changed, so added_after polling works.
 */
const TAXII = "application/taxii+json;version=2.1";
const STIX = "application/stix+json;version=2.1";
const COLLECTION = {
  id: "3f1c8b9e-6c2a-4d7b-9a53-1e0b7c4d2f61",
  title: "Vulforce",
  description: "Exploited vulnerabilities (CISA KEV with CVSS and EPSS), security news as reports, and active ransomware groups. Updated every 2 hours.",
  alias: "vulforce",
  can_read: true,
  can_write: false,
  media_types: [STIX]
};
const MAX_PAGE = 500;

// Every reply: TAXII content type, open to any website (read-only public data).
function reply(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": TAXII,
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Expose-Headers": "X-TAXII-Date-Added-First, X-TAXII-Date-Added-Last",
      "Cache-Control": "public, max-age=300",
      ...extra
    }
  });
}
const error = (status, title, description) => reply({ title, description, http_status: String(status) }, status);

// stix.json is a static file of the same site; ASSETS reads it without a network hop.
async function loadObjects(request, env) {
  const res = await env.ASSETS.fetch(new URL("/stix.json", request.url));
  if (!res.ok) return null;
  const bundle = await res.json();
  return (bundle.objects || []).slice().sort((a, b) => added(a).localeCompare(added(b)) || a.id.localeCompare(b.id));
}
const added = o => o.modified || o.created || "1970-01-01T00:00:00.000Z";
const version = o => o.modified || o.created || added(o);

// added_after, match[id], match[type], match[version], match[spec_version] (TAXII 2.1 section 3.4).
function filter(objects, q) {
  const list = k => (q.get(k) || "").split(",").map(s => s.trim()).filter(Boolean);
  let out = objects;
  const after = q.get("added_after");
  if (after) {
    if (isNaN(Date.parse(after))) return { bad: "added_after must be a timestamp, for example 2026-11-25T00:00:00Z" };
    out = out.filter(o => Date.parse(added(o)) > Date.parse(after));
  }
  const ids = list("match[id]"), types = list("match[type]"), specs = list("match[spec_version]");
  if (ids.length) out = out.filter(o => ids.includes(o.id));
  if (types.length) out = out.filter(o => types.includes(o.type));
  if (specs.length) out = out.filter(o => specs.includes(o.spec_version || "2.1"));
  // this server keeps one version per object, so "last", "first" and "all" are the same
  const versions = list("match[version]");
  if (versions.length && !versions.some(v => ["last", "first", "all"].includes(v)))
    out = out.filter(o => versions.includes(version(o)));
  return { out };
}

// limit + next: "next" is simply the position of the next page.
function page(items, q) {
  let limit = parseInt(q.get("limit") || String(MAX_PAGE), 10);
  if (!(limit > 0)) limit = MAX_PAGE;
  limit = Math.min(limit, MAX_PAGE);
  const start = Math.max(0, parseInt(q.get("next") || "0", 10) || 0);
  const part = items.slice(start, start + limit);
  const more = start + limit < items.length;
  const headers = part.length
    ? { "X-TAXII-Date-Added-First": added(part[0]), "X-TAXII-Date-Added-Last": added(part[part.length - 1]) }
    : {};
  return { part, more, next: more ? String(start + limit) : undefined, headers };
}

export async function onRequest({ request, env }) {
  if (request.method === "OPTIONS")
    return new Response(null, { status: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "Accept, Authorization", "Access-Control-Allow-Methods": "GET, OPTIONS" } });
  if (request.method === "POST" || request.method === "DELETE")
    return error(403, "Read only", "This collection cannot be written to.");
  if (request.method !== "GET" && request.method !== "HEAD") return error(405, "Method not allowed", "Use GET.");

  // TAXII clients send Accept: application/taxii+json;version=2.1. A browser sends text/html;
  // it gets the JSON anyway, so people can look at it.
  const accept = request.headers.get("Accept") || "*/*";
  if (/application\/taxii\+json/.test(accept) && !/version=2\.1/.test(accept) && /version=/.test(accept))
    return error(406, "Not acceptable", "This server speaks TAXII 2.1 only.");

  const url = new URL(request.url), q = url.searchParams;
  const parts = url.pathname.replace(/^\/taxii2\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  const root = url.origin + "/taxii2/api/";

  if (parts.length === 0)
    return reply({
      title: "Vulforce TAXII 2.1",
      description: "Free, read-only threat intelligence feed from vulforce.com. No login needed.",
      contact: "https://vulforce.com/#about",
      default: root,
      api_roots: [root]
    });
  if (parts[0] !== "api") return error(404, "Not found", "Unknown API root. Use /taxii2/api/.");
  if (parts.length === 1)
    return reply({ title: "Vulforce", description: "Vulforce data as STIX 2.1.", versions: [TAXII], max_content_length: 0 });
  if (parts[1] !== "collections") return error(404, "Not found", "Unknown endpoint.");
  if (parts.length === 2) return reply({ collections: [COLLECTION] });
  if (parts[2] !== COLLECTION.id && parts[2] !== COLLECTION.alias) return error(404, "Not found", "Unknown collection.");
  if (parts.length === 3) return reply(COLLECTION);

  const objects = await loadObjects(request, env);
  if (!objects) return error(503, "Not available", "The data file could not be read. Try again later.");
  const { out, bad } = filter(objects, q);
  if (bad) return error(400, "Bad request", bad);

  // /manifest/
  if (parts[3] === "manifest" && parts.length === 4) {
    const p = page(out, q);
    const body = { more: p.more };
    if (p.next) body.next = p.next;
    if (p.part.length) body.objects = p.part.map(o => ({ id: o.id, date_added: added(o), version: version(o), media_type: STIX }));
    return reply(body, 200, p.headers);
  }
  if (parts[3] !== "objects") return error(404, "Not found", "Unknown endpoint.");

  // /objects/
  if (parts.length === 4) {
    const p = page(out, q);
    const body = { more: p.more };
    if (p.next) body.next = p.next;
    if (p.part.length) body.objects = p.part;
    return reply(body, 200, p.headers);
  }
  // /objects/{id}/ and /objects/{id}/versions/
  const one = out.filter(o => o.id === parts[4]);
  if (!objects.some(o => o.id === parts[4])) return error(404, "Not found", "No object with this id.");
  if (parts.length === 5) {
    const p = page(one, q);
    const body = { more: p.more };
    if (p.part.length) body.objects = p.part;
    return reply(body, 200, p.headers);
  }
  if (parts[5] === "versions" && parts.length === 6) {
    const p = page(one, q);
    const body = { more: p.more };
    if (p.part.length) body.versions = p.part.map(version);
    return reply(body, 200, p.headers);
  }
  return error(404, "Not found", "Unknown endpoint.");
}
