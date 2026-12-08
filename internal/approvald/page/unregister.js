'use strict';
// approvald's answer to every service worker script fetch, whatever its path (ARCHITECTURE.md §5.4; #646). A worker
// that another handler once registered on the box's name, while it served there, gets this script at its browser's
// next update check: it takes the old worker's place at once, and removes the registration, so the next load of the
// box's page comes from approvald. It answers no fetch, so nothing it controls meanwhile reaches anything but the
// network.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.registration.unregister()));
