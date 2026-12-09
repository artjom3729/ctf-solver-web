'use strict';
(async () => {
  const badge=document.getElementById('offline-state');
  if (!badge) return;
  if (!('serviceWorker' in navigator)) { badge.textContent='OFFLINE CACHE UNAVAILABLE'; return; }
  try {
    await navigator.serviceWorker.register('./sw.js');
    const reg=await Promise.race([navigator.serviceWorker.ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('Cache installation timed out')),120000))]);
    // Wait for this deployment's precache to complete, not merely an older active worker.
    const update=reg.installing || reg.waiting;
    if(update && update.state!=='activated') await new Promise((resolve,reject)=>{
      const change=()=>{if(update.state==='activated')resolve();else if(update.state==='redundant')reject(Error('Cache installation failed'));};
      update.addEventListener('statechange',change); change();
      setTimeout(()=>reject(Error('Cache update timed out')),120000);
    });
    badge.textContent='OFFLINE CACHE READY';
    badge.title='Website and Python runtime cached for offline use in this browser. Test before the event; browser storage can be evicted.';
  } catch(e) { badge.textContent='OFFLINE CACHE NOT READY'; badge.title=String(e); }
})();
