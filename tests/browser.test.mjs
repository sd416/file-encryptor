import test from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { randomBytes, createPrivateKey } from 'node:crypto';

const cli = resolve(process.env.FILE_ENCRYPTOR_CLI || 'bin/file-encryptor');
const web = resolve('bin/file-encryptor-web');
const password = 'a test password 🗝';

function launchServer(t, cwd) {
    // Deliberately run outside the repo to catch missing embedded assets.
    const server = spawn(web, ['--web', '--web-host', '127.0.0.1', '--web-port', '0'], { cwd });
    t.after(() => server.kill());
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(Error('Server startup timed out')), 10000);
        server.on('error', reject);
        server.on('exit', code => { clearTimeout(timer); reject(Error('Server exited ' + code)); });
        let log = '';
        for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => {
            log += chunk;
            const url = log.match(/http:\/\/127\.0\.0\.1:\d+/);
            if (url) { clearTimeout(timer); resolve(url[0]); }
        });
    });
}

test('local browser workflow', { timeout: 180000 }, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'file-encryptor-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const origin = await launchServer(t, dir);
    const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || undefined });
    t.after(() => browser.close());
    const context = await browser.newContext();
    const requests = [], errors = [];
    context.on('request', r => requests.push([r.method(), r.url()]));
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(origin);
    const click = selector => page.locator(selector).click();
    const mode = value => click('[data-mode="' + value + '"]');
    const path = name => join(dir, name);
    const run = (...args) => execFileSync(cli, args, { cwd: dir, input: password + '\n' });
    const file = (name, buffer) => ({ name, buffer, mimeType: 'application/octet-stream' });
    async function processFiles(selection, key) {
        await page.setInputFiles('#picker', selection);
        if (key) {
            await click('[data-method=rsa]');
            await page.setInputFiles('#keypicker', key);
        } else {
            await page.fill('#password', password);
            if (await page.isVisible('#repeat')) await page.fill('#repeat', password);
        }
        await click('#start');
        await page.waitForSelector('#finished:visible, #message:visible');
        assert.equal(await page.textContent('#message'), '');
    }
    async function download(index, expected, target) {
        const pending = page.waitForEvent('download');
        await page.locator('#downloads a').nth(index).click();
        const item = await pending;
        assert.equal(item.suggestedFilename(), expected);
        await item.saveAs(path(target));
        return readFileSync(path(target));
    }

    const data = randomBytes(2 * 1024 * 1024 + 37);
    await t.test('password batch from browser to CLI, including an empty file', async () => {
        await processFiles([file('browser.bin',data),file('empty',Buffer.alloc(0))]);
        const encrypted = await download(0,'browser.bin.enc','browser.bin.enc');
        assert.equal(encrypted.subarray(0,5).toString(),'FENC\x01');
        await download(1,'empty.enc','empty.enc');
        run('-d','--password-stdin','browser.bin.enc','empty.enc');
        assert.deepEqual(readFileSync(path('browser.bin')), data);
        assert.equal(readFileSync(path('empty')).length,0);
        assert.equal(await page.inputValue('#password'),'');
        const url = await page.locator('#downloads a').first().getAttribute('href');
        await click('#reset');
        assert.ok(await page.evaluate(url => !document.querySelector('a[href="' + url + '"]'), url));
    });

    await t.test('password from CLI to browser, wrong password, damaged batch', async () => {
        writeFileSync(path('cli.bin'), data);
        run('-e','--password-stdin','cli.bin');
        await mode('decrypt');
        await page.setInputFiles('#picker',path('cli.bin.enc'));
        await page.fill('#password','wrong password');
        await click('#start');
        await page.waitForSelector('#message:visible');
        assert.match(await page.textContent('#message'),/Could not decrypt/);
        assert.equal(await page.locator('#downloads a').count(),0);
        const damaged = readFileSync(path('cli.bin.enc'));
        damaged[damaged.length-1] ^= 1;
        await page.setInputFiles('#picker',file('bad.enc',damaged));
        await page.fill('#password',password);
        await click('#start');
        await page.waitForSelector('#message:visible');
        assert.match(await page.textContent('#message'),/bad.enc/);
        assert.equal(await page.locator('#downloads a').count(),0);
        await click('#clear');
        await processFiles(path('cli.bin.enc'));
        assert.deepEqual(await download(0,'cli.bin','restored'),data);
    });

    await t.test('generated RSA key downloads work with the CLI and browser', async () => {
        await mode('keys');
        await click('#start');
        await page.waitForSelector('#finished:visible');
        page.once('dialog', dialog => dialog.dismiss());
        await click('#reset');
        assert.equal(await page.locator('#downloads a').count(),2);
        await download(0,'archive_public.pub','public.pub');
        const priv = await download(1,'archive_private.key','private.key');
        assert.equal(createPrivateKey(priv).asymmetricKeyDetails.modulusLength,4096);
        writeFileSync(path('rsa'),data);
        run('-e','-k','public.pub','rsa');
        await mode('decrypt');
        await processFiles(path('rsa.enc'),path('private.key'));
        assert.deepEqual(await download(0,'rsa','rsa-restored'),data);
        await mode('encrypt');
        await processFiles(file('protected',data),path('public.pub'));
        await download(0,'protected.enc','protected.enc');
        run('-d','-k','private.key','protected.enc');
        assert.deepEqual(readFileSync(path('protected')),data);
    });

    await t.test('OpenSSH and PEM from the CLI', async () => {
        run('--generate-keys','--key-name','interop');
        const key = type => path(readdirSync(dir).find(name => name.startsWith('interop_' + type)));
        await click('#reset');
        await processFiles(file('keyed',data),key('public'));
        await download(0,'keyed.enc','keyed.enc');
        await mode('decrypt');
        await processFiles(path('keyed.enc'),key('private'));
        assert.deepEqual(await download(0,'keyed','keyed.out'),data);
    });

    await t.test('mobile layout, drop, validation and cancellation', async () => {
        await page.setViewportSize({width:375,height:812});
        await mode('encrypt');
        await click('#theme');
        assert.ok(await page.evaluate(() => document.body.scrollWidth <= innerWidth));
        await page.evaluate(() => {
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(new File([new Uint8Array(8*1024*1024)],'drop.bin'));
            document.querySelector('#drop').dispatchEvent(new DragEvent('drop',{ bubbles:true,dataTransfer }));
        });
        assert.match(await page.textContent('#queue'),/drop.bin/);
        await page.fill('#password',password);
        await click('#start');
        assert.match(await page.textContent('#message'),/do not match/);
        await page.fill('#repeat',password);
        await click('#start');
        await page.waitForFunction(() => {
            if (!document.querySelector('progress[value]')) return false;
            document.querySelector('#cancel').click();
            return true;
        });
        assert.match(await page.textContent('#message'),/Cancelled/);
        assert.equal(await page.locator('#downloads a').count(),0);
        assert.equal(await page.inputValue('#password'),'');
    });
    assert.deepEqual(errors,[]);
    assert.ok(requests.some(([,url]) => url.endsWith('/engine.wasm')));
    for (const [method,url] of requests) {
        assert.equal(method,'GET');
        assert.equal(new URL(url).origin,origin);
        assert.ok(['/', '/static/css/app.css', '/static/js/app.js', '/static/folder.svg',
            '/static/js/worker.js', '/static/engine.wasm', '/static/wasm_exec.js'].includes(new URL(url).pathname));
        assert.equal(new URL(url).search,'');
    }
});
