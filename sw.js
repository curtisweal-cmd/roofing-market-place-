// RoofLink service worker: makes the app installable. It always fetches fresh
// pages and data from the network (no offline copies), so nobody sees stale jobs.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});
