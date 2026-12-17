/* Daily automated assessment for the Global Threat & Early-Warning Monitor.
   Opens the dashboard (index.html) in a headless browser, unlocks it with the StatiCrypt password
   kept in the repository secret STATICRYPT_PASSWORD, scans the feeds, and writes update.txt.
   It never changes index.html. */
const http = require('http'), fs = require('fs'), path = require('path');
const { chromium } = require('playwright');
const ROOT = process.env.SITE_DIR || process.cwd();
const PAGE = process.env.PAGE_FILE || 'index.html';
const PASS = process.env.STATICRYPT_PASSWORD || '';
const SCAN_TIMEOUT = Number(process.env.SCAN_TIMEOUT_MS || 8 * 60 * 1000);
const log = (...a) => console.log(new Date().toISOString(), ...a);

function serve() {
  return new Promise(res => {
    const srv = http.createServer((req, rsp) => {
      const p = decodeURIComponent(req.url.split('?')[0]);
      if (p === '/update.txt') { rsp.writeHead(404); return rsp.end(); }   /* the run carries the last assessment forward itself */
      const f = path.join(ROOT, p === '/' ? PAGE : p);
      if (!f.startsWith(ROOT) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { rsp.writeHead(404); return rsp.end(); }
      rsp.writeHead(200, { 'Content-Type': f.endsWith('.html') ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8' });
      fs.createReadStream(f).pipe(rsp);
    }).listen(0, '127.0.0.1', () => res(srv));
  });
}

(async () => {
  const srv = await serve(), port = srv.address().port;
  const browser = await chromium.launch(Object.assign({ args: ['--disable-web-security'] }, process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {}));   // v19.1: read every source directly
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, timezoneId: 'UTC' });
  await ctx.addInitScript(() => { try { localStorage.setItem('osint_v15_author', 'true'); } catch (e) {} window.__holdAuto = true; window.__OPSWATCH_JOB = true; });
  const page = await ctx.newPage();
  page.on('dialog', d => (d.type() === 'confirm' ? d.dismiss() : d.accept()).catch(() => {}));
  page.on('pageerror', e => log('page error:', e.message));
  if (process.env.OFFLINE_TEST) await page.route('**/*', r => r.request().url().startsWith('http://127.0.0.1') ? r.continue() : r.abort());
  await page.goto(`http://127.0.0.1:${port}/${PAGE}`, { waitUntil: 'domcontentloaded' });

  /* unlock StatiCrypt, if the page is encrypted */
  const ready = () => page.evaluate(() => typeof window.runAutomatedAssessment === 'function').catch(() => false);
  const waitReady = ms => page.waitForFunction(() => typeof window.runAutomatedAssessment === 'function', null, { timeout: ms }).then(() => true, () => false);
  await page.waitForLoadState('load').catch(() => {});
  await page.waitForTimeout(1500);
  if (!(await ready()) && (await page.$('input[type=password]'))) {
    if (!PASS) throw new Error('The page is password-protected but the STATICRYPT_PASSWORD secret is not set.');
    log('password page found', PASS !== PASS.trim() ? '(WARNING: the secret starts or ends with a space)' : '');
    /* attempt 1: type it into the form, the way a person does */
    const pw = await page.$('#staticrypt-password, input[type=password]');
    await pw.click(); await pw.fill(PASS);
    await page.evaluate(() => { const f = document.querySelector('#staticrypt-form') || document.querySelector('input[type=password]').form; if (f && f.requestSubmit) f.requestSubmit(); else if (f) f.submit(); });
    log('submitted password (form)');
    let ok = await waitReady(45000);
    if (!ok) {
      const txt = await page.evaluate(() => document.body ? document.body.innerText.replace(/\s+/g, ' ').slice(0, 300) : '').catch(() => '');
      log('after form submit the page shows:', JSON.stringify(txt));
      /* attempt 2: StatiCrypt's own password-in-link method */
      await page.goto(`http://127.0.0.1:${port}/${PAGE}#staticrypt_pwd=${encodeURIComponent(PASS)}`, { waitUntil: 'load' });
      log('tried password link');
      ok = await waitReady(45000);
    }
    if (!ok) {
      const txt = await page.evaluate(() => document.body ? document.body.innerText.replace(/\s+/g, ' ').slice(0, 300) : '').catch(() => '');
      const stillLocked = !!(await page.$('input[type=password]'));
      throw new Error(stillLocked
        ? 'The site password was not accepted. Check STATICRYPT_PASSWORD matches the site password exactly (no extra spaces). Page shows: ' + txt
        : 'The password was accepted but the dashboard did not start. Page shows: ' + txt);
    }
  }
  if (!(await waitReady(60000))) throw new Error('The dashboard did not start (no password page was found either).');
  log('dashboard open');

  /* let the full scan finish */
  await page.waitForFunction(() => typeof seenReady !== 'undefined' && seenReady, null, { timeout: SCAN_TIMEOUT }).catch(() => log('scan timed out; scoring what loaded'));
  await page.waitForTimeout(5000);
  if (process.env.TEST_INJECT) await page.evaluate(src => (0, eval)(src), fs.readFileSync(process.env.TEST_INJECT, 'utf8'));
  const stats = await page.evaluate(() => ({ stories: allItems.filter(i => i.lane === 'verified').length, feedsLive: Object.values(feedOk).filter(Boolean).length, feeds: Object.keys(feedOk).length }));
  log('scan:', JSON.stringify(stats));
  if (!process.env.OFFLINE_TEST && !process.env.TEST_INJECT && stats.feedsLive < 5) throw new Error('Too few feeds loaded (' + stats.feedsLive + '); keeping the previous assessment.');

  const prevFile = path.join(ROOT, 'update.txt'), anFile = path.join(ROOT, 'analyst-scores.txt');
  const prev = fs.existsSync(prevFile) ? fs.readFileSync(prevFile, 'utf8') : '';
  const analyst = fs.existsSync(anFile) ? fs.readFileSync(anFile, 'utf8') : '';
  const out = await page.evaluate(([p, a]) => runAutomatedAssessment(p, a), [prev, analyst]);
  fs.writeFileSync(prevFile, out.text);
  log('wrote update.txt', JSON.stringify(out.summary));
  await browser.close(); srv.close();
})().catch(e => { console.error('FAILED:', e.message); process.exit(1); });
