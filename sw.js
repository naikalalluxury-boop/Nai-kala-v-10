/* Nai Kala service worker — offline app shell only.
 *
 * Deliberately narrow, allowlist-based caching:
 *   cached  : the shop shell (index.html), the web app manifest and the
 *             four icon files named below — nothing else.
 *   never   : API, payment, order, OTP/auth, Admin or personal requests;
 *             any non-GET request; any cross-origin request (backend,
 *             maps, fonts, analytics, images hosted elsewhere); any
 *             response marked private / no-store; any URL with a query
 *             string (except that a shell navigation may still fall back
 *             to the already-cached generic shell when offline).
 *
 * This worker never submits, replays or confirms an order or a payment.
 * Offline it can only re-show the previously downloaded shop shell.
 *
 * Bump CACHE_VERSION whenever an icon or the manifest changes, so old
 * caches are cleaned up on activate. The shell itself is network-first,
 * so a new index.html is picked up on the next online visit either way.
 */
'use strict';

var CACHE_VERSION = 'v1';
var CACHE_PREFIX = 'nai-kala-shell-';
var CACHE_NAME = CACHE_PREFIX + CACHE_VERSION;

var SHELL_FILE = 'index.html';
var STATIC_FILES = [
  'manifest.webmanifest',
  'icon-192.png',
  'icon-512.png',
  'icon-maskable-512.png',
  'apple-touch-icon.png'
];

/* Path segments that must always go straight to the network, even if a
 * future file happens to share a name with something cacheable. */
var SENSITIVE_SEGMENTS = [
  'api', 'admin', 'payment', 'payments', 'pay', 'checkout',
  'order', 'orders', 'otp', 'auth', 'login', 'logout',
  'account', 'profile', 'cart', 'invoice', 'bill', 'upload',
  'webhook', 'analytics', 'track', 'tracking'
];

function scopeUrl() {
  if (self.registration && self.registration.scope) {
    return new URL(self.registration.scope);
  }
  return new URL('./', self.location.href);
}

function fileUrl(name) {
  return new URL(name, scopeUrl());
}

function isSensitivePath(pathname) {
  var segments = pathname.toLowerCase().split('/');
  for (var i = 0; i < segments.length; i++) {
    var seg = segments[i].replace(/\.[a-z0-9]+$/, '');
    if (SENSITIVE_SEGMENTS.indexOf(seg) !== -1) return true;
  }
  return false;
}

/* Only the directory root ("/") and index.html are the shop shell.
 * Hash routes (#/…) never reach the worker as separate paths. */
function isShellPath(url) {
  var scope = scopeUrl().pathname;
  return url.pathname === scope || url.pathname === fileUrl(SHELL_FILE).pathname;
}

function isAllowedStatic(url) {
  if (url.search) return false;
  for (var i = 0; i < STATIC_FILES.length; i++) {
    if (url.pathname === fileUrl(STATIC_FILES[i]).pathname) return true;
  }
  return false;
}

function mayCache(response) {
  if (!response || !response.ok) return false;
  if (response.type && response.type !== 'basic' && response.type !== 'default') return false;
  var control = '';
  try {
    control = (response.headers && response.headers.get('cache-control')) || '';
  } catch (e) { control = ''; }
  return !/no-store|private/i.test(control);
}

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      var urls = [fileUrl(SHELL_FILE).href].concat(
        STATIC_FILES.map(function (name) { return fileUrl(name).href; })
      );
      return cache.addAll(urls);
    }).then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (names) {
      return Promise.all(names.map(function (name) {
        if (name.indexOf(CACHE_PREFIX) === 0 && name !== CACHE_NAME) {
          return caches.delete(name);
        }
        return null;
      }));
    }).then(function () { return self.clients.claim(); })
  );
});

function offlineResponse() {
  return new Response(
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<title>Nai Kala — offline</title></head>' +
    '<body style="font-family:sans-serif;background:#fff6e8;color:#7a1f1f;' +
    'padding:32px 20px;text-align:center">' +
    '<h1>Nai Kala</h1><p>You are offline and the shop has not been ' +
    'downloaded on this device yet. Please reconnect and try again.</p>' +
    '<p>This page does not confirm any order or payment.</p>' +
    '</body></html>',
    { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
  );
}

/* Network-first for the shell: fresh prices/content whenever online,
 * the last downloaded generic shell only when the network fails. */
function handleNavigation(request, url) {
  return fetch(request).then(function (response) {
    if (!url.search && mayCache(response)) {
      var copy = response.clone();
      caches.open(CACHE_NAME).then(function (cache) {
        return cache.put(fileUrl(SHELL_FILE).href, copy);
      }).catch(function () { /* caching is best-effort */ });
    }
    return response;
  }).catch(function () {
    return caches.open(CACHE_NAME).then(function (cache) {
      return cache.match(fileUrl(SHELL_FILE).href);
    }).then(function (cached) {
      return cached || offlineResponse();
    });
  });
}

/* Cache-first for the manifest and icons only (they change rarely and
 * CACHE_VERSION is bumped when they do). */
function handleStatic(request) {
  return caches.open(CACHE_NAME).then(function (cache) {
    return cache.match(request).then(function (cached) {
      if (cached) return cached;
      return fetch(request).then(function (response) {
        if (mayCache(response)) {
          var copy = response.clone();
          cache.put(request, copy).catch(function () { /* best-effort */ });
        }
        return response;
      });
    });
  });
}

self.addEventListener('fetch', function (event) {
  var request = event.request;

  /* Non-GET (orders, payment proof, OTP, uploads, …): never touched. */
  if (request.method !== 'GET') return;

  var url;
  try { url = new URL(request.url); } catch (e) { return; }

  /* Cross-origin (backend API, maps, fonts, analytics, …): never touched. */
  if (url.origin !== self.location.origin) return;

  /* API / Admin / payment / order / personal paths: never touched. */
  if (isSensitivePath(url.pathname)) return;

  if (request.mode === 'navigate') {
    if (isShellPath(url)) event.respondWith(handleNavigation(request, url));
    return; /* any other page goes straight to the network */
  }

  if (isAllowedStatic(url)) {
    event.respondWith(handleStatic(request));
  }
  /* Everything else: plain network, no caching. */
});
