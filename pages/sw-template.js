'use strict';
const CACHE = '__CACHE_NAME__';
const ASSETS = __ASSETS__;
const urls = ASSETS.map(x=>new URL(x,self.registration.scope).href);
const urlset = new Set(urls);
const scope = self.registration.scope;
self.addEventListener('install', event => {
  event.waitUntil((async()=>{
    const cache=await caches.open(CACHE);
    // No challenge data is stored. Only build-time static assets are cached.
    await cache.addAll(urls.map(url=>new Request(url,{cache:'reload'})));
    await self.skipWaiting();
  })());
});
self.addEventListener('activate', event => {
  event.waitUntil((async()=>{
    const prefix='ctf-workbench:'+scope+':';
    for(const k of await caches.keys()) if(k.startsWith(prefix)&&k!==CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', event => {
  const request=event.request;
  if(request.method!=='GET')return;
  const u=new URL(request.url);
  if(u.origin!==self.location.origin || !u.href.startsWith(scope)) return;
  u.search='';u.hash='';
  const key=u.href===scope?new URL('index.html',scope).href:u.href;
  if(!urlset.has(key))return;
  event.respondWith((async()=>{
    const cache=await caches.open(CACHE);
    return await cache.match(key)||fetch(request);
  })());
});
