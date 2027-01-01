const CACHE = "app-v1";
const AUDIO_CACHE = "iconic-offline-audio-v1";
const FILES = ["./", "/offline.html", "/icons/icon-192.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)));
  self.skipWaiting();
});

self.addEventListener("activate", e => {
  e.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys
          .filter(k => k !== CACHE && k !== AUDIO_CACHE)
          .map(k => caches.delete(k))
      )
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", e => {
  if (e.request.method !== "GET") return;
  if (!e.request.url.startsWith(self.location.origin)) return;
  const { pathname } = new URL(e.request.url);
  // Skip byte-range audio streams from the shell cache (full offline MP3s live in AUDIO_CACHE).
  if (pathname.startsWith("/api/audius/") || /^\/api\/songs\/\d+\/audio/.test(pathname)) return;
  e.respondWith(
    fetch(e.request)
      .then(res => {
        if (res.ok && res.status === 200) {
          const copy = res.clone();
          caches.open(CACHE).then(c => c.put(e.request, copy));
        }
        return res;
      })
      .catch(async () =>
        (await caches.match(e.request)) ||
        (e.request.mode === "navigate" ? caches.match("/offline.html") : Response.error())
      )
  );
});
