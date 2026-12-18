/**
 * LTX115 Rex Search Bridge - Cloudflare Worker 0.9.17
 * Deploy this Worker under your own Cloudflare account.
 * Set Worker Secret: ACCESS_TOKEN (a long random string).
 * Rex sends LTX catalogue and public playlist requests here. Optional LTX Cookie is forwarded upstream only; 115 Cookie is never sent.
 */
const LTX_ORIGIN = "https://ltxlib.dpdns.org";
const CRYPTO_INFO = "ltx-api-response-v1";
const JAVDB_ORIGIN = "https://javdb.com";
const encoder = new TextEncoder();

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...cors(), ...extra }
  });
}
function cors() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, authorization, x-ltx-cookie"
  };
}
function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromB64url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new Error("Invalid base64url value from LTX");
  }
  const s = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));
  return Uint8Array.from(s, c => c.charCodeAt(0));
}
function aad(sid, rid, method, path, status, encoding) {
  return encoder.encode(JSON.stringify([CRYPTO_INFO, sid, rid, method.toUpperCase(), path, status, encoding]));
}
async function decodeLtxEnvelope(response, session, rid, path, method = "POST") {
  const envelope = await response.json();
  if (envelope.v !== 1 || envelope.sid !== session.sid || envelope.rid !== rid || !["identity", "gzip"].includes(envelope.encoding)) throw new Error("Invalid encrypted LTX response envelope");
  const iv = fromB64url(envelope.iv);
  if (iv.length !== 12) throw new Error("Invalid LTX response IV");
  let plaintext = await crypto.subtle.decrypt({
    name: "AES-GCM", iv,
    additionalData: aad(session.sid, rid, method, path, response.status, envelope.encoding)
  }, session.key, fromB64url(envelope.body));
  if (envelope.encoding === "gzip") {
    if (typeof DecompressionStream !== "function") throw new Error("Worker runtime does not support gzip decompression");
    const stream = new Blob([plaintext]).stream().pipeThrough(new DecompressionStream("gzip"));
    plaintext = await new Response(stream).arrayBuffer();
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(plaintext));
}
async function decodeLtxGetResponse(response, session, rid, pathname, search) {
  const contentType = (response.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
  if (contentType !== "application/vnd.ltx.encrypted+json") return await response.json();
  let lastError;
  for (const signedPath of [pathname, pathname + search]) {
    try { return await decodeLtxEnvelope(response.clone(), session, rid, signedPath, "GET"); }
    catch (error) { lastError = error; }
  }
  throw new Error("Could not decrypt LTX list response: " + String(lastError && lastError.message || "unknown crypto error"));
}
async function newSession(ltxCookie) {
  const pair = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]));
  const publicKey = b64url(await crypto.subtle.exportKey("raw", pair.publicKey));
  const response = await fetch(LTX_ORIGIN + "/api/crypto/session", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "accept": "application/json",
      "origin": LTX_ORIGIN,
      "referer": LTX_ORIGIN + "/",
      "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
      ...(ltxCookie ? { "cookie": ltxCookie } : {})
    },
    body: JSON.stringify({ v: 1, publicKey })
  });
  if (!response.ok) {
    const detail = (await response.text().catch(() => "")).replace(/\s+/g, " ").slice(0, 700);
    const retryAfter = response.headers.get("retry-after");
    throw new Error("LTX session negotiation failed (HTTP " + response.status + ")" + (retryAfter ? "; retry after " + retryAfter + " seconds" : "") + (detail ? ": " + detail : ""));
  }
  const session = await response.json();
  if (session.v !== 1 || typeof session.sid !== "string" || !session.sid || !Number.isFinite(session.expiresAt) || session.expiresAt <= Date.now()) {
    throw new Error("Invalid LTX session response");
  }
  const serverPub = fromB64url(session.publicKey);
  const salt = fromB64url(session.salt);
  if (serverPub.length !== 65 || salt.length !== 32) throw new Error("Invalid LTX session key length");
  const imported = await crypto.subtle.importKey("raw", serverPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  // Workers' bundled DOM types expose ECDH's `public` member inconsistently.
  // Preserve the standard Web Crypto runtime field and narrow only this argument for JS type checking.
  const ecdhParams = /** @type {any} */ ({ name: "ECDH", public: imported });
  const secret = await crypto.subtle.deriveBits(ecdhParams, pair.privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt,
    info: encoder.encode(CRYPTO_INFO + ":" + session.sid)
  }, hkdfKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  return { sid: session.sid, key };
}
async function requestLtx(payload, ltxCookie, reusableSession) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const session = attempt === 0 && reusableSession ? reusableSession : await newSession(ltxCookie);
    const ridBytes = crypto.getRandomValues(new Uint8Array(16));
    const rid = b64url(ridBytes);
    const path = "/api/items/query";
    const response = await fetch(LTX_ORIGIN + path, {
      method: "POST",
      headers: {
        "content-type": "application/json", "accept": "application/json", "accept-language": "zh-CN,zh;q=0.9",
        // Match the browser-originated POST headers used by the LTX site.
        // Server-side fetch does not automatically add the page Origin/Referer.
        "origin": LTX_ORIGIN,
        "referer": LTX_ORIGIN + "/",
        "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
        "X-LTX-Session": session.sid, "X-LTX-Request": rid,
        ...(ltxCookie ? { "cookie": ltxCookie } : {})
      },
      body: JSON.stringify(payload)
    });
    const contentType = (response.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
    if (response.status === 428 && attempt === 0 && contentType === "application/json") {
      const err = await response.clone().json().catch(() => null);
      if (err && err.reason === "cryptoSession") continue;
    }
    if (!response.ok) {
      let detail = "";
      if (contentType === "application/vnd.ltx.encrypted+json") {
        try {
          const errorBody = await decodeLtxEnvelope(response, session, rid, path);
          detail = JSON.stringify(errorBody).replace(/\s+/g, " ").slice(0, 700);
        } catch (decodeError) {
          detail = "LTX error response could not be decrypted: " + String(decodeError && decodeError.message || decodeError).slice(0, 240);
        }
      } else {
        detail = (await response.text().catch(() => "")).replace(/\s+/g, " ").slice(0, 700);
      }
      throw new Error("LTX catalogue request failed (HTTP " + response.status + ")" + (detail ? ": " + detail : ""));
    }
    if (contentType !== "application/vnd.ltx.encrypted+json") {
      const plain = await response.json().catch(() => null);
      if (plain && Array.isArray(plain.items)) return plain;
      throw new Error("LTX returned an unexpected content type: " + contentType);
    }
    const result = await decodeLtxEnvelope(response, session, rid, path);
    if (!result || !Array.isArray(result.items)) throw new Error("Decrypted LTX response has no items array");
    return result;
  }
  throw new Error("LTX crypto session retry exhausted");
}
function normalizeLtxCode(value) {
  return String(value || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}
function itemLtxCode(item) {
  return item && (item.code || item.number || item.dvd_id || item.dvdId || item.movie_code || item.id);
}
async function requestLtxWithSnapshotRecovery(payload, ltxCookie, session) {
  try {
    return await requestLtx(payload, ltxCookie, session);
  } catch (cause) {
    const message = String(cause && cause.message || cause);
    if (!payload || !payload.snapshot || !/HTTP 409/i.test(message) || !/snapshotExpired/i.test(message)) throw cause;
    const retryPayload = { ...payload };
    delete retryPayload.snapshot;
    console.warn("LTX catalogue snapshot expired; retrying without snapshot", JSON.stringify({ offset: retryPayload.offset, wantCodeCount: Array.isArray(retryPayload.wantCodes) ? retryPayload.wantCodes.length : 0 }));
    try {
      return await requestLtx(retryPayload, ltxCookie, session);
    } catch (retryError) {
      const retryMessage = String(retryError && retryError.message || retryError);
      throw new Error("LTX snapshot request failed (" + message.slice(0, 240) + "); retry without snapshot failed (" + retryMessage.slice(0, 240) + ")");
    }
  }
}
async function requestLtxCodeBatch(rawCodes, ltxCookie, session, snapshot) {
  const codes = [...new Set((rawCodes || []).map(value => String(value || "").trim().toUpperCase()).filter(value => /^[A-Z0-9][A-Z0-9-]{1,31}$/.test(value)))];
  const found = new Map();
  let rateLimited = false;
  let error = "";
  // The LTX web client sends wanted codes together and pages the response at 60.
  // Keep the full wanted-code set stable while advancing offset so large lists
  // preserve the website's ordering without one query per title.
  for (let offset = 0; offset < codes.length; offset += 60) {
    try {
      const result = await requestLtxWithSnapshotRecovery({
        q: "", actor: null, status: "all", genres: [], maker: null, type: null, sub: false,
        sort: { field: "list", dir: "asc" }, limit: 60, metadata: false, offset, randomSeed: null,
        ...(typeof snapshot === "string" && /^[a-f0-9]{64}$/i.test(snapshot) ? { snapshot } : {}),
        wantCodes: codes
      }, ltxCookie, session);
      for (const item of result.items || []) {
        const normalized = normalizeLtxCode(itemLtxCode(item));
        if (normalized) found.set(normalized, item);
      }
      if (!(result.items || []).length) break;
    } catch (cause) {
      error = String(cause && cause.message || cause).slice(0, 300);
      rateLimited = /HTTP 429|1015/i.test(error);
      break;
    }
  }
  const items = codes.map(code => ({ code, item: found.get(normalizeLtxCode(code)) || null }));
  return { items, matched: items.filter(entry => !!entry.item).length, rateLimited, error };
}
async function requestLtxCodeFallback(rawCodes, ltxCookie, session, maxCodes = 20) {
  const codes = (rawCodes || []).slice(0, maxCodes);
  const items = [];
  let rateLimited = false;
  for (let start = 0; start < codes.length && !rateLimited; start += 2) {
    const batch = codes.slice(start, start + 2);
    const results = await Promise.all(batch.map(async code => {
      try {
        const catalogue = await requestLtx({
          q: code, actor: null, status: "all", genres: [], maker: null, type: null, sub: false,
          sort: { field: "score", dir: "desc" }, limit: 60, metadata: true, offset: 0
        }, ltxCookie, session);
        const exact = (catalogue.items || []).find(item => normalizeLtxCode(itemLtxCode(item)) === normalizeLtxCode(code)) || null;
        return { code, item: exact };
      } catch (cause) {
        const message = String(cause && cause.message || cause).slice(0, 300);
        return { code, item: null, error: message, rateLimited: /HTTP 429|1015/i.test(message) };
      }
    }));
    items.push(...results);
    rateLimited = results.some(item => item.rateLimited);
  }
  return {
    items,
    matched: items.filter(entry => !!entry.item).length,
    rateLimited,
    error: items.map(entry => entry.error || "").find(Boolean) || ""
  };
}
async function requestLtxList(pathname, params, ltxCookie, reusableSession) {
  const session = reusableSession || await newSession(ltxCookie);
  const rid = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const query = new URLSearchParams(params).toString();
  const search = query ? "?" + query : "";
  const response = await fetch(LTX_ORIGIN + pathname + search, {
    method: "GET",
    headers: {
      "accept": "application/json",
      "origin": LTX_ORIGIN,
      "referer": LTX_ORIGIN + "/playlist",
      "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
      "X-LTX-Session": session.sid,
      "X-LTX-Request": rid,
      ...(ltxCookie ? { "cookie": ltxCookie } : {})
    }
  });
  const body = await decodeLtxGetResponse(response, session, rid, pathname, search);
  if (!response.ok) throw new Error("LTX list request failed (HTTP " + response.status + "): " + JSON.stringify(body).slice(0, 500));
  return body;
}
function playlistRows(data) {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== "object") return [];
  for (const key of ["videos", "works", "entries", "items", "resources", "records", "movies"]) {
    if (Array.isArray(data[key])) return data[key];
  }
  for (const key of ["data", "result", "list", "playlist", "payload"]) {
    const nested = data[key];
    if (Array.isArray(nested)) return nested;
    const found = playlistRows(nested);
    if (found.length) return found;
  }
  return [];
}

function decodeHtmlText(value) {
  return String(value || "")
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;|&#160;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
}
async function javdbFetch(url) {
  return await fetch(url, {
    headers: {
      "accept": "text/html,application/xhtml+xml",
      "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
      "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    },
    redirect: "follow"
  });
}
async function javdbShotsForCode(rawCode) {
  const code = String(rawCode || "").toUpperCase().replace(/\s+/g, "");
  if (!/^[A-Z0-9]{2,16}-?[A-Z0-9]{2,12}$/.test(code)) return { shots: [], stage: "invalid-code", error: "番号格式不支持" };
  const cacheKey = new Request("https://ltx115-cache.invalid/javdb-shots/" + encodeURIComponent(code));
  const cache = typeof caches !== "undefined" ? caches.default : null;
  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) {
      const cachedData = await cached.json();
      return Array.isArray(cachedData) ? { shots: cachedData, stage: "cache", error: "" } : cachedData;
    }
  }
  let shots = [];
  let stage = "search-fetch", failure = "";
  try {
    const searchURL = JAVDB_ORIGIN + "/search?q=" + encodeURIComponent(code) + "&f=all";
    const searchResponse = await javdbFetch(searchURL);
    if (!searchResponse.ok) throw new Error("JavDB search HTTP " + searchResponse.status);
    stage = "search-match";
    const searchHTML = await searchResponse.text();
    const codeRe = new RegExp("(^|[^A-Z0-9])" + code.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "([^A-Z0-9]|$)", "i");
    let searchAt = 0, detailPath = "";
    while ((searchAt = searchHTML.toUpperCase().indexOf(code, searchAt)) >= 0) {
      const regionStart = Math.max(0, searchAt - 4000);
      const regionEnd = Math.min(searchHTML.length, searchAt + 4000);
      const region = searchHTML.slice(regionStart, regionEnd);
      const normalizedText = decodeHtmlText(region).toUpperCase().replace(/[^A-Z0-9]+/g, "");
      const normalizedCode = code.replace(/[^A-Z0-9]+/g, "");
      if (normalizedText.indexOf(normalizedCode) < 0) {
        searchAt += code.length;
        continue;
      }
      const hrefRe = /href=["'](\/v\/[^"'#?]+)["']/gi;
      let hrefMatch, candidatePath = "", closestDistance = Infinity;
      while ((hrefMatch = hrefRe.exec(region)) !== null) {
        const absoluteIndex = regionStart + hrefMatch.index;
        const distance = Math.abs(absoluteIndex - searchAt);
        if (distance < closestDistance) {
          closestDistance = distance;
          candidatePath = hrefMatch[1];
        }
      }
      if (candidatePath && closestDistance < 4000 && codeRe.test(decodeHtmlText(region))) { detailPath = candidatePath; break; }
      searchAt += code.length;
    }
    if (!detailPath) throw new Error("JavDB search result did not contain an exact item link");
    const detailURL = new URL(detailPath, JAVDB_ORIGIN).toString();
    stage = "detail-fetch";
    const detailResponse = await javdbFetch(detailURL);
    if (!detailResponse.ok) throw new Error("JavDB detail HTTP " + detailResponse.status);
    const detailHTML = await detailResponse.text();
    stage = "gallery-parse";
    const galleryAt = detailHTML.indexOf("preview-images");
    if (galleryAt >= 0) {
      const gallery = detailHTML.slice(galleryAt, galleryAt + 50000);
      const tileRe = /<a\b([^>]*\bclass=["'][^"']*\btile-item\b[^"']*["'][^>]*)>/gi;
      let tile;
      while ((tile = tileRe.exec(gallery)) !== null) {
        const attr = tile[1].match(/\bhref=["']([^"']+)["']/i);
        if (!attr || !attr[1] || attr[1].charAt(0) === "#") continue;
        const resolved = new URL(attr[1], detailURL).toString();
        if (/^https?:\/\//i.test(resolved) && !shots.includes(resolved)) shots.push(resolved);
        if (shots.length >= 12) break;
      }
    }
    if (!shots.length) stage = "no-preview-images";
  } catch (error) {
    failure = String(error && error.message || error).replace(/[\r\n]+/g, " ").slice(0, 180);
    console.warn("JavDB still lookup failed for", code, "at", stage, failure);
  }
  if (cache && shots.length) {
    try { await cache.put(cacheKey, new Response(JSON.stringify({ shots: shots, stage: "cache", error: "" }), { headers: { "content-type": "application/json", "cache-control": "public, max-age=43200" } })); } catch (_) {}
  }
  return { shots: shots, stage: stage, error: failure };
}
async function ltxShotIsAvailable(value) {
  try {
    const shotURL = new URL(String(value || ""));
    const allowedHost = shotURL.hostname === "ltxlib.dpdns.org" || shotURL.hostname === "pics.dmm.co.jp" || shotURL.hostname.endsWith(".dmm.co.jp");
    if (shotURL.protocol !== "https:" || !allowedHost) return { available: true, status: 0, reason: "unverified-host-preserve-ltx" };
    const response = await fetch(shotURL.toString(), { method: "HEAD", redirect: "follow", headers: { "user-agent": "Mozilla/5.0" } });
    if ([404, 410].includes(response.status)) return { available: false, status: response.status, reason: "definitely-missing" };
    if (response.status === 403 || response.status >= 500) return { available: true, status: response.status, reason: "unverified-response-preserve-ltx" };
    if (response.status === 405 || response.status === 501) {
      const getResponse = await fetch(shotURL.toString(), { headers: { "range": "bytes=0-1023", "user-agent": "Mozilla/5.0" }, redirect: "follow" });
      if ([404, 410].includes(getResponse.status)) return { available: false, status: getResponse.status, reason: "range-get-missing" };
      if (!getResponse.ok) return { available: true, status: getResponse.status, reason: "unverified-range-response-preserve-ltx" };
      const getType = String(getResponse.headers.get("content-type") || "").toLowerCase();
      return { available: !getType || getType.indexOf("image/") === 0, status: getResponse.status, reason: getType && getType.indexOf("image/") !== 0 ? "non-image-content-type" : "range-get-image" };
    }
    if (!response.ok) return { available: true, status: response.status, reason: "unverified-response-preserve-ltx" };
    const type = String(response.headers.get("content-type") || "").toLowerCase();
    return { available: !type || type.indexOf("image/") === 0, status: response.status, reason: type && type.indexOf("image/") !== 0 ? "non-image-content-type" : "http-image" };
  } catch (_) { return { available: true, status: 0, reason: "probe-error-preserve-ltx" }; }
}
async function javdbShotsBatch(entries) {
  const input = Array.isArray(entries) ? entries.slice(0, 8) : [];
  const output = {};
  const diagnostics = {};
  let cursor = 0;
  async function worker() {
    while (cursor < input.length) {
      const index = cursor++;
      const entry = input[index];
      const code = String(entry && typeof entry === "object" ? entry.code || "" : entry || "").toUpperCase().replace(/\s+/g, "");
      if (!code || Object.prototype.hasOwnProperty.call(output, code)) continue;
      const sourceShot = entry && typeof entry === "object" ? entry.sourceShot : "";
      const probe = sourceShot ? await ltxShotIsAvailable(sourceShot) : { available: false, status: 0, reason: "missing-ltx-shot" };
      if (probe.available) {
        output[code] = [];
        diagnostics[code] = { decision: "keep-ltx", probeStatus: probe.status, reason: probe.reason };
      } else {
        const lookup = await javdbShotsForCode(code);
        output[code] = lookup.shots || [];
        diagnostics[code] = { decision: output[code].length ? "use-javdb" : "no-javdb-image", probeStatus: probe.status, reason: probe.reason, javdbStage: lookup.stage, javdbError: lookup.error || "" };
      }
    }
  }
  await Promise.all([worker(), worker(), worker()]);
  return { shots: output, diagnostics: diagnostics };
}
async function signImageSource(host, path, search, crop, expiresAt, accessToken) {
  const data = encoder.encode(host + "\n" + path + "\n" + search + "\n" + crop + "\n" + expiresAt);
  const key = await crypto.subtle.importKey("raw", encoder.encode(String(accessToken)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = b64url(await crypto.subtle.sign("HMAC", key, data));
  return signature;
}
function validPlaylistImageURL(value) {
  try {
    const source = new URL(String(value || ""));
    const allowedHost = /^c\d+\.jdbstatic\.com$/.test(source.hostname) || source.hostname === "ltxlib.dpdns.org" || source.hostname === "pics.dmm.co.jp" || source.hostname === "dmm.co.jp" || source.hostname.endsWith(".dmm.co.jp");
    return source.protocol === "https:" && allowedHost && /^\/[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|webp)$/i.test(source.pathname) && !source.pathname.includes("..") && source.search.length <= 512 ? source : null;
  } catch (_) { return null; }
}
async function playlistCoverURLs(entries, requestURL, accessToken) {
  const urls = {};
  const expiresAt = Math.floor(Date.now() / 1000) + 180 * 86400;
  for (const entry of entries.slice(0, 20)) {
    if (!entry || !/^[A-Za-z0-9_-]{1,80}$/.test(String(entry.id || "")) || !Array.isArray(entry.sources)) continue;
    const sources = entry.sources.slice(0, 3).map(validPlaylistImageURL);
    if (sources.length !== 3 || sources.some(source => !source)) continue;
    const canonical = sources.map(source => source.toString());
    const data = encoder.encode(canonical.join("\n") + "\n" + expiresAt);
    const key = await crypto.subtle.importKey("raw", encoder.encode(String(accessToken)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = b64url(await crypto.subtle.sign("HMAC", key, data));
    const proxy = new URL("/playlist-collage", requestURL.origin);
    canonical.forEach(source => proxy.searchParams.append("src", source));
    proxy.searchParams.set("exp", String(expiresAt));
    proxy.searchParams.set("sig", sig);
    urls[String(entry.id)] = proxy.toString();
  }
  return { urls: urls, diagnostics: { received: Math.min(entries.length, 20), ready: Object.keys(urls).length } };
}
async function playlistCollage(requestURL, env) {
  if (!env.IMAGES || typeof env.IMAGES.input !== "function") return new Response("Cloudflare Images binding IMAGES is not configured", { status: 503, headers: { "cache-control": "no-store", ...cors() } });
  const sources = requestURL.searchParams.getAll("src");
  const expiresAt = Number(requestURL.searchParams.get("exp") || 0);
  const signature = requestURL.searchParams.get("sig") || "";
  const normalized = sources.map(validPlaylistImageURL);
  if (sources.length !== 3 || normalized.some(source => !source) || !Number.isSafeInteger(expiresAt) || expiresAt < Math.floor(Date.now() / 1000) || expiresAt > Math.floor(Date.now() / 1000) + 181 * 86400 || !signature) {
    return new Response("Invalid playlist collage request", { status: 400, headers: cors() });
  }
  const key = await crypto.subtle.importKey("raw", encoder.encode(String(env.ACCESS_TOKEN || "")), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", key, fromB64url(signature), encoder.encode(normalized.map(source => source.toString()).join("\n") + "\n" + expiresAt));
  if (!valid) return new Response("Invalid playlist collage signature", { status: 403, headers: cors() });

  let cache = null;
  let cacheKey = null;
  try {
    const cacheIdentity = normalized.map(source => source.toString()).join("\n");
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(cacheIdentity));
    const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
    cacheKey = new Request(new URL("/__ltx-cache/playlist-collage/" + hash, requestURL.origin).toString());
    cache = caches.default;
    const cached = await cache.match(cacheKey);
    if (cached) return cached;
  } catch (error) {
    console.warn("Playlist collage cache read failed", String(error && error.message || error));
    cache = null;
  }

  try {
    const images = await Promise.all(normalized.map(async source => {
      const upstream = await fetch(source.toString(), {
        headers: {
          "accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
          "referer": /^c\d+\.jdbstatic\.com$/.test(source.hostname) ? JAVDB_ORIGIN + "/" : (source.hostname.endsWith("dmm.co.jp") ? "https://www.dmm.co.jp/" : "https://ltxlib.dpdns.org/"),
          "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        }, redirect: "follow"
      });
      if (!upstream.ok || !String(upstream.headers.get("content-type") || "").toLowerCase().startsWith("image/")) throw new Error("Playlist poster fetch failed: HTTP " + upstream.status);
      const bytes = await upstream.arrayBuffer();
      if (!bytes.byteLength || bytes.byteLength > 20 * 1024 * 1024) throw new Error("Playlist poster exceeds the 20 MB Images binding limit");
      return bytes;
    }));
    let image = env.IMAGES.input(images[0]).transform({ width: 1140, height: 538, fit: "cover", gravity: "right" });
    for (let index = 0; index < 3; index++) {
      image = image.draw(env.IMAGES.input(images[index]).transform({ width: 380, height: 538, fit: "cover", gravity: "right" }), { left: index * 380, top: 0 });
    }
    const generated = (await image.output({ format: "image/jpeg", quality: 82 })).response({
      headers: { "cache-control": "public, max-age=86400", "x-content-type-options": "nosniff", ...cors() }
    });
    if (cache && cacheKey) {
      try { await cache.put(cacheKey, generated.clone()); }
      catch (error) { console.warn("Playlist collage cache write failed", String(error && error.message || error)); }
    }
    return generated;
  } catch (error) {
    console.warn("Playlist collage generation failed", String(error && error.message || error));
    return new Response("Playlist collage generation failed: " + String(error && error.message || error).slice(0, 180), { status: 502, headers: { "cache-control": "no-store", ...cors() } });
  }
}

async function proxyJavdbImage(requestURL, env) {
  const host = requestURL.searchParams.get("host") || "";
  const path = requestURL.searchParams.get("path") || "";
  const search = requestURL.searchParams.get("query") || "";
  const crop = requestURL.searchParams.get("crop") || "";
  const expiresAt = Number(requestURL.searchParams.get("exp") || 0);
  const signature = requestURL.searchParams.get("sig") || "";
  const allowedHost = /^c\d+\.jdbstatic\.com$/.test(host) || host === "ltxlib.dpdns.org" || host === "pics.dmm.co.jp" || host.endsWith(".dmm.co.jp");
  if (!allowedHost || !/^\/[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|webp)$/i.test(path) || path.includes("..") || search.length > 512 || !["", "left", "right"].includes(crop)) {
    return new Response("Invalid image source", { status: 400 });
  }
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expiresAt) || expiresAt < now || expiresAt > now + 181 * 86400 || !signature) {
    return new Response("Invalid or expired image signature", { status: 403 });
  }
  const key = await crypto.subtle.importKey("raw", encoder.encode(String(env.ACCESS_TOKEN || "")), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("HMAC", key, fromB64url(signature), encoder.encode(host + "\n" + path + "\n" + search + "\n" + crop + "\n" + expiresAt));
  if (!valid) return new Response("Invalid image signature", { status: 403 });

  let cache = null;
  let cacheKey = null;
  try {
    const cacheIdentity = host + "\n" + path + "\n" + search + "\n" + crop;
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(cacheIdentity));
    const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
    cacheKey = new Request(new URL("/__ltx-cache/javdb-image/" + hash, requestURL.origin).toString());
    cache = caches.default;
    const cached = await cache.match(cacheKey);
    if (cached) return cached;
  } catch (error) {
    console.warn("JavDB image cache read failed", String(error && error.message || error));
    cache = null;
  }

  try {
    // LTX's measured 800x538 still frame should retain a 380x538 region.
    // Anchor that crop to the selected side; other sources scale to this ratio.
    const imageOptions = crop ? /** @type {any} */ ({ fit: "cover", width: 380, height: 538, gravity: crop }) : null;
    const upstream = await fetch("https://" + host + path + search, {
      headers: {
        "accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        "referer": /^c\d+\.jdbstatic\.com$/.test(host) ? JAVDB_ORIGIN + "/" : (host.endsWith("dmm.co.jp") ? "https://www.dmm.co.jp/" : "https://ltxlib.dpdns.org/"),
        "origin": /^c\d+\.jdbstatic\.com$/.test(host) ? JAVDB_ORIGIN : (host.endsWith("dmm.co.jp") ? "https://www.dmm.co.jp" : "https://ltxlib.dpdns.org"),
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
      },
      redirect: "follow",
      ...(imageOptions ? { cf: { image: imageOptions } } : {})
    });
    const contentType = String(upstream.headers.get("content-type") || "").toLowerCase();
    if (crop) console.log("Image crop result", crop, host, path, upstream.status, upstream.headers.get("cf-resized") || "no-cf-resized-header");
    if (!upstream.ok || contentType.indexOf("image/") !== 0) {
      console.warn("Image proxy upstream failed", host, path, upstream.status, contentType, upstream.headers.get("cf-resized") || "no-cf-resized-header");
      return new Response("Image upstream unavailable", { status: 502, headers: { "cache-control": "no-store", "x-ltx-image-transform": upstream.headers.get("cf-resized") || "not-applied" } });
    }
    const response = new Response(upstream.body, {
      status: 200,
      headers: {
        "content-type": contentType,
        "cache-control": "public, max-age=2592000",
        "x-content-type-options": "nosniff",
        "x-ltx-image-transform": crop ? (upstream.headers.get("cf-resized") || "not-applied") : "none"
      }
    });
    if (cache && cacheKey) {
      try { await cache.put(cacheKey, response.clone()); }
      catch (error) { console.warn("JavDB image cache write failed", String(error && error.message || error)); }
    }
    return response;
  } catch (error) {
    console.warn("JavDB image proxy exception", host, path, String(error && error.message || error));
    return new Response("JavDB image proxy failed", { status: 502, headers: { "cache-control": "no-store" } });
  }
}

async function javdbImageProxyURLs(shots, requestURL, accessToken) {
  const result = {};
  const codes = Object.keys(shots || {});
  const expiresAt = Math.floor(Date.now() / 1000) + 180 * 86400;
  for (let i = 0; i < codes.length; i++) {
    const code = codes[i];
    const urls = Array.isArray(shots[code]) ? shots[code].slice(0, 1) : [];
    result[code] = [];
    for (let j = 0; j < urls.length; j++) {
      try {
        const source = new URL(urls[j]);
        if (!/^c\d+\.jdbstatic\.com$/.test(source.hostname) || !/^\/samples\/[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|webp)$/i.test(source.pathname) || source.pathname.includes("..")) continue;
        const sig = await signImageSource(source.hostname, source.pathname, source.search, "", expiresAt, accessToken);
        const proxy = new URL("/javdb-image", requestURL.origin);
        proxy.searchParams.set("host", source.hostname);
        proxy.searchParams.set("path", source.pathname);
        if (source.search) proxy.searchParams.set("query", source.search);
        proxy.searchParams.set("crop", "");
        proxy.searchParams.set("exp", String(expiresAt));
        proxy.searchParams.set("sig", sig);
        result[code].push(proxy.toString());
      } catch (_) {}
    }
  }
  return result;
}
async function imageProxyURLs(sources, requestURL, accessToken, cropChoice) {
  const result = {};
  const rejected = {};
  const reject = (reason) => { rejected[reason] = (rejected[reason] || 0) + 1; };
  const input = Array.isArray(sources) ? sources.slice(0, 60) : [];
  const expiresAt = Math.floor(Date.now() / 1000) + 180 * 86400;
  for (let i = 0; i < input.length; i++) {
    try {
      const source = new URL(String(input[i] || ""));
      const allowedHost = /^c\d+\.jdbstatic\.com$/.test(source.hostname) || source.hostname === "ltxlib.dpdns.org" || source.hostname === "pics.dmm.co.jp" || source.hostname === "dmm.co.jp" || source.hostname.endsWith(".dmm.co.jp");
      if (source.protocol !== "https:") { reject("protocol"); continue; }
      if (!allowedHost) { reject("host"); continue; }
      if (!/^\/[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|webp)$/i.test(source.pathname) || source.pathname.includes("..")) { reject("path-or-extension"); continue; }
      if (source.search.length > 512) { reject("query-too-long"); continue; }
      const crop = cropChoice === "left" ? "left" : "right";
      const sig = await signImageSource(source.hostname, source.pathname, source.search, crop, expiresAt, accessToken);
      const proxy = new URL("/javdb-image", requestURL.origin);
      proxy.searchParams.set("host", source.hostname);
      proxy.searchParams.set("path", source.pathname);
      if (source.search) proxy.searchParams.set("query", source.search);
      proxy.searchParams.set("crop", crop);
      proxy.searchParams.set("exp", String(expiresAt));
      proxy.searchParams.set("sig", sig);
      result[String(input[i])] = proxy.toString();
    } catch (_) { reject("invalid-url"); }
  }
  return { urls: result, diagnostics: { received: input.length, accepted: Object.keys(result).length, rejected: rejected } };
}
export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors() });
    const url = new URL(request.url);
    if (url.pathname === "/javdb-image" && request.method === "GET") return await proxyJavdbImage(url, env);
    if (url.pathname === "/playlist-collage" && request.method === "GET") return await playlistCollage(url, env);
    if (!["/search", "/javdb-shots", "/image-urls", "/lists", "/list-detail", "/playlist-cover-urls", "/playlist-enrich"].includes(url.pathname) || request.method !== "POST") return json({ error: "Not found" }, 404);
    const expected = env.ACCESS_TOKEN;
    const supplied = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    if (!expected || supplied !== expected) return json({ error: "Unauthorized: configure ACCESS_TOKEN and send it from Rex" }, 401);
    let payload;
    try { payload = await request.json(); } catch { return json({ error: "Request body must be JSON" }, 400); }
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return json({ error: "Invalid search payload" }, 400);
    const ltxCookie = request.headers.get("x-ltx-cookie") || "";
    if (ltxCookie.length > 12000 || /[\r\n]/.test(ltxCookie)) return json({ error: "Invalid LTX Cookie header" }, 400);
    if (url.pathname === "/playlist-cover-urls") {
      const entries = Array.isArray(payload.entries) ? payload.entries : [];
      if (entries.length > 20) return json({ error: "At most 20 playlist covers per request" }, 400);
      return json(await playlistCoverURLs(entries, url, expected), 200);
    }
    if (url.pathname === "/playlist-enrich") {
      try {
        const codes = Array.isArray(payload.codes) ? [...new Set(payload.codes.map(value => String(value || "").trim().toUpperCase()).filter(value => /^[A-Z0-9][A-Z0-9-]{1,31}$/.test(value)))].slice(0, 20) : [];
        if (!codes.length) return json({ items: [] }, 200);
        // One wanted-code query replaces one catalogue search per episode.
        const session = await newSession(ltxCookie);
        let lookup = await requestLtxCodeBatch(codes, ltxCookie, session);
        let items = lookup.items;
        let rateLimited = lookup.rateLimited;
        let lookupMode = "wantCodes";
        if (!lookup.matched && !rateLimited) {
          lookup = await requestLtxCodeFallback(codes, ltxCookie, session, 20);
          items = lookup.items;
          rateLimited = lookup.rateLimited;
          lookupMode = "legacy-fallback";
        }
        console.log("LTX playlist enrichment", JSON.stringify({ requested: codes.length, checked: items.length, matched: items.filter(entry => !!entry.item).length, lookupMode, reusedSession: true, rateLimited }));
        return json({ items, rateLimited }, 200);
      } catch (error) {
        const message = String(error && error.message || error);
        console.error("LTX playlist enrichment failed:", message);
        return json({ ok: false, error: message, stage: "ltx-playlist-enrich" }, 200);
      }
    }
    if (url.pathname === "/lists" || url.pathname === "/list-detail") {
      try {
        const client = typeof payload.client === "string" && /^[a-f0-9]{32}$/i.test(payload.client) ? payload.client : crypto.randomUUID().replace(/-/g, "");
        let result;
        if (url.pathname === "/lists") {
          const allowedSorts = ["hot", "new", "most"];
          const sort = allowedSorts.includes(payload.sort) ? payload.sort : "hot";
          const limit = Number.isInteger(payload.limit) ? Math.max(1, Math.min(20, payload.limit)) : 20;
          const offset = Number.isInteger(payload.offset) ? Math.max(0, Math.min(10000, payload.offset)) : 0;
          const q = typeof payload.q === "string" ? payload.q.slice(0, 100) : "";
          result = await requestLtxList("/api/lists", { scope: "public", sort, limit, ...(offset ? { offset } : {}), ...(q ? { q } : {}), client }, ltxCookie);
          console.log("LTX public lists upstream", JSON.stringify({ sort, limit, offset, queryLength: q.length, resultKeys: Object.keys(result || {}), itemCount: Array.isArray(result && result.items) ? result.items.length : null, total: Number.isFinite(Number(result && result.total)) ? Number(result.total) : null, hasMore: typeof (result && result.hasMore) === "boolean" ? result.hasMore : null }));
        } else {
          const listId = typeof payload.id === "string" ? payload.id : "";
          if (!/^[A-Za-z0-9_-]{1,80}$/.test(listId)) return json({ error: "Invalid playlist id" }, 400);
          // Reuse one negotiated session for playlist detail and batch hydration.
          const session = await newSession(ltxCookie);
          result = await requestLtxList("/api/lists/" + encodeURIComponent(listId), { client }, ltxCookie, session);
          const rows = playlistRows(result);
          const codeFor = row => String(typeof row === "string" ? row : row && (row.code || row.number || row.dvd_id || row.dvdId || row.movie_code || row.id) || "").trim().toUpperCase();
          const codes = [...new Set(rows.map(codeFor).filter(code => /^[A-Z0-9][A-Z0-9-]{1,31}$/.test(code)))].slice(0, 300);
          let lookup = await requestLtxCodeBatch(codes, ltxCookie, session, result && result.snapshot);
          let enrichedItems = lookup.items;
          let rateLimited = lookup.rateLimited;
          let lookupMode = "wantCodes";
          // Keep the former exact-code lookup as a bounded compatibility path
          // for upstream responses that ignore wantCodes entirely.
          if (!lookup.matched && !rateLimited && codes.length) {
            lookup = await requestLtxCodeFallback(codes, ltxCookie, session, 20);
            enrichedItems = lookup.items;
            rateLimited = lookup.rateLimited;
            lookupMode = "legacy-fallback";
          }
          if (Array.isArray(result)) result = { items: result };
          if (result && typeof result === "object") {
            result.enrichedItems = enrichedItems;
            result.enrichmentRateLimited = rateLimited;
          }
          console.log("LTX playlist detail enrichment", JSON.stringify({ rows: rows.length, requested: codes.length, checked: enrichedItems.length, matched: enrichedItems.filter(entry => !!entry.item).length, lookupMode, batchPages: Math.ceil(codes.length / 60), reusedSession: true, rateLimited }));
        }
        return json(result, 200);
      } catch (error) {
        const message = String(error && error.message || error);
        console.error("LTX playlist request failed:", message);
        return json({ ok: false, error: message, stage: "ltx-playlist" }, 200);
      }
    }
    if (url.pathname === "/javdb-shots") {
      const entries = Array.isArray(payload.entries) ? payload.entries : [];
      if (entries.length > 8) return json({ error: "At most 8 entries per request; split the batch to stay within Worker subrequest limits" }, 400);
      const result = await javdbShotsBatch(entries);
      result.shots = await javdbImageProxyURLs(result.shots, url, expected);
      return json(result, 200);
    }
    if (url.pathname === "/image-urls") {
      const sources = Array.isArray(payload.sources) ? payload.sources : [];
      if (sources.length > 60) return json({ error: "At most 60 image sources per request" }, 400);
      const mapped = await imageProxyURLs(sources, url, expected, payload.crop);
      console.log("Image URL mapping", JSON.stringify(mapped.diagnostics));
      return json(mapped, 200);
    }
    const q = typeof payload.q === "string" ? payload.q.slice(0, 120) : "";
    const offset = Number.isInteger(payload.offset) && payload.offset >= 0 ? Math.min(payload.offset, 100000) : 0;
    const limit = Number.isInteger(payload.limit) && payload.limit > 0 ? Math.min(payload.limit, 60) : 60;
    // The public LTX frontend uses "added" for its added-to-library sort;
    // records expose the timestamp separately as "added_at".
    const allowedSortFields = ["score", "date", "added", "size", "code", "comments", "trending", "hot", "recommend"];
    const requestedSort = payload.sort && typeof payload.sort === "object" ? payload.sort : {};
    const requestedField = requestedSort.field === "added_at" ? "added" : (requestedSort.field === "hot" ? "trending" : requestedSort.field);
    const requestedTrendWindow = payload.trendWindow === "24h" ? payload.trendWindow : "24h";
    const actor = typeof payload.actor === "string" ? payload.actor.slice(0, 120) : null;
    const genres = Array.isArray(payload.genres) ? payload.genres.slice(0, 20).map(value => String(value).slice(0, 120)) : [];
    const similarTo = typeof payload.similarTo === "string" ? payload.similarTo.slice(0, 80) : null;
    const maker = typeof payload.maker === "string" ? payload.maker.slice(0, 120) : null;
    const snapshot = typeof payload.snapshot === "string" && /^[a-f0-9]{64}$/i.test(payload.snapshot) ? payload.snapshot : null;
    const recommendation = payload.recommend && typeof payload.recommend === "object" && !Array.isArray(payload.recommend) ? payload.recommend : {};
    const favActors = Array.isArray(recommendation.favActors)
      ? recommendation.favActors.slice(0, 100).map(value => String(value || "").trim().slice(0, 100)).filter(Boolean)
      : [];
    const addedCodes = Array.isArray(recommendation.addedCodes)
      ? [...new Set(recommendation.addedCodes.map(value => String(value || "").trim().toUpperCase()).filter(value => /^[A-Z0-9][A-Z0-9-]{1,31}$/.test(value)))].slice(0, 300)
      : [];
    // The browser request nests similarTo inside recommend; the upstream API
    // rejects it when sent at the top level or when recommend is omitted.
    const similarAddedCodes = similarTo && addedCodes.length === 0 ? [similarTo.toUpperCase()] : addedCodes;
    const recommendSource = addedCodes.length ? "client" : (similarTo ? "similarTo-fallback" : "empty");
    const upstreamPayload = similarTo
      ? {
          status: "all", metadata: false,
          ...(snapshot ? { snapshot } : {}),
          limit, recommend: { favActors, addedCodes: similarAddedCodes, similarTo: similarTo.toUpperCase() }
        }
      : {
          q, actor, status: "all", genres, maker, type: null, sub: false,
          sort: {
            field: allowedSortFields.includes(requestedField) ? requestedField : "score",
            dir: requestedSort.dir === "asc" ? "asc" : "desc"
          },
          ...(requestedField === "trending" ? { trendWindow: requestedTrendWindow } : {}),
          ...(requestedField === "recommend" ? { recommend: { favActors, addedCodes } } : {}),
          limit, metadata: true, offset,
          ...(snapshot ? { snapshot } : {})
        };
    // Never log or echo this credential. It exists only for this request's upstream fetches.
    try {
      if (similarTo) console.log("LTX similar query request", JSON.stringify({ code: similarTo, snapshotPresent: !!snapshot, favActors: favActors.length, addedCodes: similarAddedCodes.length, recommendSource }));
      let result;
      let successfulRecommendSource = recommendSource;
      let successfulSnapshotPresent = !!snapshot;
      try {
        result = await requestLtx(upstreamPayload, ltxCookie);
      } catch (firstError) {
        const firstMessage = String(firstError && firstError.message || firstError);
        if (!similarTo) throw firstError;
        let retryPayload = null;
        let retryMode = "";
        if (/HTTP 409/i.test(firstMessage) && /snapshotExpired/i.test(firstMessage) && upstreamPayload.snapshot) {
          retryPayload = { ...upstreamPayload };
          delete retryPayload.snapshot;
          retryMode = "snapshot-expired-no-snapshot";
        } else if (/HTTP 400/i.test(firstMessage) && /invalidQuery/i.test(firstMessage)) {
          retryPayload = { ...upstreamPayload, recommend: { similarTo: similarTo.toUpperCase() } };
          retryMode = "invalid-query-similarTo-only";
        } else {
          throw firstError;
        }
        console.warn("LTX similar query retry", JSON.stringify({ code: similarTo, reason: retryMode, recommendationContext: retryMode === "invalid-query-similarTo-only" ? "similarTo-only" : "browser-shaped", snapshotPresent: !!upstreamPayload.snapshot, retrySnapshotPresent: !!retryPayload.snapshot }));
        try {
          result = await requestLtx(retryPayload, ltxCookie);
          successfulRecommendSource = retryMode === "invalid-query-similarTo-only" ? "similarTo-only-after-invalidQuery" : "original-recommend-after-snapshot-expiry";
          successfulSnapshotPresent = !!retryPayload.snapshot;
        } catch (retryError) {
          const retryMessage = String(retryError && retryError.message || retryError);
          throw new Error("LTX similar query initial request failed (" + firstMessage.slice(0, 300) + "); retry " + retryMode + " failed (" + retryMessage.slice(0, 300) + ")");
        }
      }
      if (similarTo) console.log("LTX similar query", JSON.stringify({ code: similarTo, snapshotPresent: successfulSnapshotPresent, favActors: favActors.length, addedCodes: similarAddedCodes.length, recommendSource: successfulRecommendSource, resultKeys: Object.keys(result || {}), itemCount: Array.isArray(result && result.items) ? result.items.length : 0 }));
      return json(result, 200);
    } catch (error) {
      const message = String(error && error.message || error);
      if (similarTo) console.error("LTX similar query upstream failure", JSON.stringify({ code: similarTo, snapshotPresent: !!snapshot, favActors: favActors.length, addedCodes: similarAddedCodes.length, recommendSource }), message);
      console.error("LTX115 upstream failure:", message, error && error.stack || "");
      // Return HTTP 200 with an explicit application error so Rex runtimes
      // that reject non-2xx responses can still display the real upstream cause.
      return json({ ok: false, error: message, stage: "ltx-upstream" }, 200);
    }
  }
};
