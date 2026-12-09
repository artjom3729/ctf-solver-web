// Real Chromium + real Pyodide test. Requires npm install --no-save playwright.
const { chromium } = require("playwright");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const root = path.resolve(__dirname, "../dist");
const prefix = "/ctf-workbench/";
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
  ".css": "text/css",
  ".svg": "image/svg+xml",
  ".wasm": "application/wasm",
  ".py": "text/plain",
  ".zip": "application/zip",
};
const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  if (!url.pathname.startsWith(prefix)) {
    res.writeHead(404).end();
    return;
  }
  const relative =
    decodeURIComponent(url.pathname.slice(prefix.length)) || "index.html";
  const file = path.resolve(root, relative);
  if (
    !file.startsWith(root + path.sep) ||
    !fs.existsSync(file) ||
    !fs.statSync(file).isFile()
  ) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, {
    "Content-Type": types[path.extname(file)] || "application/octet-stream",
  });
  fs.createReadStream(file).pipe(res);
});
async function main() {
  assert(
    fs.existsSync(path.join(root, "runtime", "pyodide.asm.wasm")),
    "Build real runtime first.",
  );
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`,
    base = origin + prefix;
  const browser = await chromium.launch({
    headless: true,
    args: ["--no-sandbox"],
  });
  try {
    const context = await browser.newContext();
    const outside = [];
    context.on("request", (req) => {
      if (!req.url().startsWith(base)) outside.push(req.url());
    });
    const page = await context.newPage();
    page.setDefaultTimeout(120000);
    async function flag(value) {
      await page
        .locator("#flags .flag-value")
        .filter({ hasText: value })
        .first()
        .waitFor({ state: "visible" });
      assert((await page.locator("#flags").innerText()).includes(value));
      await page.locator("#analyze:enabled").waitFor({ state: "visible" });
    }
    await page.goto(base + "text.html");
    await page.locator("#text-input").fill(
      Buffer.from(
        "flag{pages_nested}"
          .split("")
          .map((c) => c.charCodeAt(0).toString(16))
          .join(""),
      ).toString("base64"),
    );
    await page.locator("#prefix").fill("flag{");
    await page.locator("#analyze").click();
    await flag("flag{pages_nested}");
    assert(
      (await page.locator("#tool-recommendations").innerText()).includes(
        "CyberChef",
      ),
    );
    assert(await page.locator("#native-config").isHidden());
    await page
      .locator("#text-input")
      .fill(
        fs.readFileSync(
          path.resolve(__dirname, "../tests/fixtures/synthetic_ecdsa.json"),
          "utf8",
        ),
      );
    await page.locator("#analyze").click();
    await flag("flag{synthetic_gcm}");
    assert(
      (await page.locator("#flags").innerText()).includes(
        "Authenticated plaintext",
      ),
    );
    await page.locator("#text-input").fill("khoor zruog");
    await page.getByText("English only", { exact: true }).click();
    await page.locator("#analyze").click();
    await page.locator("#analyze:enabled").waitFor({ state: "visible" });
    assert(
      (await page.locator("#results").innerText())
        .toLowerCase()
        .includes("hello world"),
    );
    await page
      .locator("#text-input")
      .fill(Buffer.from("59° 26′ 00″ N, 24° 45′ 00″ E").toString("hex"));
    await page.locator("#analyze").click();
    await page.locator("#analyze:enabled").waitFor({ state: "visible" });
    assert(
      (await page.locator("#results").innerText()).includes(
        "59° 26′ 00″ N, 24° 45′ 00″ E",
      ),
    );
    await page
      .locator("#offline-state")
      .filter({ hasText: "OFFLINE CACHE READY" })
      .waitFor();
    await context.setOffline(true);
    await page.goto(base + "wiki.html");
    await page
      .locator("#wiki-count")
      .filter({ hasText: "194 / 194" })
      .waitFor();
    await page.locator("#wiki-search").fill("JTAG");
    assert(
      (await page.locator("#wiki-content").innerText()).includes(
        "Debug interfaces",
      ),
    );
    await page.locator("#wiki-search").fill("");
    await page.locator("#wiki-category").selectOption("10 / HARDWARE");
    assert.equal(await page.locator(".wiki-article").count(), 5);
    await page.goto(base + "index.html");
    await page
      .locator("#file-input")
      .setInputFiles({
        name: "xor.bin",
        mimeType: "application/octet-stream",
        buffer: Buffer.from(
          [...Buffer.from("flag{offline_file}")].map((x) => x ^ 93),
        ),
      });
    await page.locator("#prefix").fill("flag{");
    await page.locator("#analyze").click();
    await flag("flag{offline_file}");
    assert.deepEqual(
      outside,
      [],
      "All browser asset requests must remain under the site path.",
    );
    console.log(
      "PASS: subpath navigation, nested decode, English scoring, offline wiki and new worker, offline file XOR, no external requests.",
    );
  } finally {
    await browser.close();
  }
}
main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => server.close());
