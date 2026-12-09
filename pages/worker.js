'use strict';
// All runtime and Python modules are bundled with the deployed site. No uploads.
let initialized;
async function init() {
  if (!initialized) initialized = (async () => {
    postMessage({type:'progress', message:'Loading local Python/WebAssembly runtime…'});
    const indexURL = new URL('./runtime/', self.location.href).href;
    importScripts(new URL('pyodide.js', indexURL).href);
    const py = await loadPyodide({indexURL});
    // These are optional stdlib modules in Pyodide; bundled by build_pages.py.
    await py.loadPackage(['lzma','hashlib']);
    for (const name of ['engine.py','browser_bridge.py','sample_formats.py','tool_advisor.py']) {
      const response = await fetch(new URL(name,self.location.href));
      if (!response.ok) throw Error(`Missing bundled ${name} (${response.status}).`);
      py.FS.writeFile(name, await response.text(), {encoding:'utf8'});
    }
    py.runPython('from browser_bridge import analyze_json');
    return py;
  })();
  return initialized;
}
self.onmessage = async ({data}) => {
  if (data?.type !== 'analyze') return;
  try {
    const py = await init();
    postMessage({type:'progress', message:'Analyzing in your browser… searching transform chains.'});
    const analyze = py.globals.get('analyze_json');
    try {
      const json = analyze(JSON.stringify(data.payload));
      postMessage({type:'result', result:JSON.parse(json)});
    } finally { analyze.destroy(); }
  } catch (e) {
    postMessage({type:'error', message:String(e?.message || e).slice(0,1200)});
  }
};
