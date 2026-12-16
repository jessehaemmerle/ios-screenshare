// End-to-end test: real relay + real viewer + simulated iPhone streaming real
// H.264, driven through the real browser UI. The pairing QR code is scanned
// from the rendered image with zbarimg, as a phone camera would.
//
// Usage: node web/test/e2e.mjs <bin-dir> <h264-file> [screenshot-dir]
// <bin-dir> must contain relay, viewer and phonesim built from ./cmd.
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const [binDir, h264, shotDir] = process.argv.slice(2);
const work = mkdtempSync(join(tmpdir(), 'sb-e2e-'));
const TOKEN = 'e2e-token-e2e-token-e2e-token-e2e-token';
const RELAY = '127.0.0.1:18090';
const procs = [];

function start(name, args, env = {}) {
  const p = spawn(join(binDir, name), args, { env: { ...process.env, ...env } });
  procs.push(p);
  let out = '';
  p.stdout.on('data', (d) => { out += d; });
  p.stderr.on('data', (d) => { out += d; });
  return { p, out: () => out };
}

async function waitFor(fn, what, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`timeout: ${what}`);
}

let browser;
try {
  start('relay', ['-listen', RELAY], { RELAY_TOKEN: TOKEN });
  const viewer = start('viewer', ['-no-browser', '-port', '47821', '-state', join(work, 'viewer.bin')]);
  const url = await waitFor(() => viewer.out().match(/http:\/\/127\.0\.0\.1:47821\/#t=\S+/)?.[0], 'viewer URL');

  browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 1 });
  const cspErrors = [];
  page.on('console', (m) => { if (/Content.Security.Policy|Refused to/.test(m.text())) cspErrors.push(m.text()); });
  page.on('pageerror', (e) => cspErrors.push(`pageerror: ${e.message}`));
  await page.goto(url);
  assert.equal(new URL(page.url()).hash, '', 'login token must be removed from the URL');
  await page.waitForSelector('#conn:text("Verbunden")');

  const supported = await page.evaluate(async () => (await VideoDecoder.isConfigSupported({ codec: 'avc1.64001f' })).supported);
  console.log('WebCodecs H.264 supported in this browser:', supported);

  // Configure relay through the settings form.
  await page.locator('#settings').evaluate((d) => { d.open = true; });
  await page.fill('input[name=relay]', `ws://${RELAY}`);
  await page.fill('input[name=token]', TOKEN);
  await page.fill('input[name=pcName]', 'E2E-PC');
  await page.click('#settings-form button[type=submit]');
  await waitFor(async () => (await page.inputValue('input[name=relay]')) === `ws://${RELAY}`, 'settings saved');

  // Pair: scan the QR image like a phone camera would.
  await page.click('#btn-pair');
  const src = await waitFor(() => page.getAttribute('#pair-qr', 'src'), 'QR image');
  if (shotDir) await page.screenshot({ path: join(shotDir, 'e2e-pairing.png') });
  const png = join(work, 'qr.png');
  writeFileSync(png, Buffer.from(src.split(',')[1], 'base64'));
  const qr = execFileSync('zbarimg', ['--raw', '-q', png]).toString().trim();
  assert.match(qr, /^SB1:/);

  const sim = start('phonesim', ['-state', join(work, 'sim.json'), '-pair', qr, '-name', 'E2E iPhone',
    '-h264', h264, '-width', '390', '-height', '844']);
  await page.waitForSelector('#pair-confirm:not([hidden])', { timeout: 15000 });
  assert.equal(await page.textContent('#pair-name'), 'E2E iPhone');
  assert.match(await page.textContent('#pair-fp'), /^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  if (shotDir) await page.screenshot({ path: join(shotDir, 'e2e-confirm.png') });
  await page.click('#pair-accept');
  await page.waitForSelector('#pair-result:text("gekoppelt")');
  await page.click('#pair-close');
  await waitFor(() => /Streaming/.test(sim.out()), 'phonesim streaming');

  if (supported) {
    await page.waitForSelector('#device[data-live="true"]', { timeout: 20000 });
    await page.waitForTimeout(2500);
    const px = await page.evaluate(() => {
      const c = document.getElementById('screen');
      const d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data;
      let lit = 0, sum = 0, sum2 = 0;
      for (let i = 0; i < d.length; i += 4 * 97) {
        const v = d[i] + d[i + 1] + d[i + 2];
        if (v > 60) lit++;
        sum += v; sum2 += v * v;
      }
      const n = d.length / (4 * 97);
      return { w: c.width, h: c.height, lit: lit / n, sd: Math.sqrt(sum2 / n - (sum / n) ** 2) };
    });
    console.log('canvas', px);
    assert.equal(px.w, 390);
    assert.equal(px.h, 844);
    assert.ok(px.lit > 0.5 && px.sd > 40, 'decoded picture must be bright and varied');
    const stats = await page.textContent('#stats');
    console.log('stats:', stats);
    assert.match(stats, /\d+ fps, [\d.]+ Mbit\/s/);
    const fps = Number(stats.match(/(\d+) fps/)[1]);
    assert.ok(fps >= 20, `expected about 30 fps, got ${fps}`);
  }
  if (shotDir) await page.screenshot({ path: join(shotDir, 'e2e-live.png') });
  assert.deepEqual(cspErrors, [], 'no CSP violations or page errors');
  console.log('E2E OK');
} catch (e) {
  console.error('E2E FAILED:', e);
  for (const p of procs) console.error(`--- ${p.spawnfile}`);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  for (const p of procs) p.kill();
}
