'use strict';

const $ = id => document.getElementById(id);
const modes = document.querySelectorAll('[data-mode]');
const methods = document.querySelectorAll('[data-method]');
const titles = { encrypt: 'Encrypt files', decrypt: 'Decrypt files', keys: 'Generate keys' };
const icons = { encrypt: 'lock', decrypt: 'unlock', keys: 'key' };
const MiB = 1024 * 1024;
let mode = 'encrypt';
let method = 'password';
let files = [];
let worker = null;
const urls = [];
// Allow room for wrapped keys and authentication tags on a full 128 MiB batch.
const batchLimit = () => mode === 'decrypt' ? 130 : 128;

function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    const use = document.createElementNS(svg.namespaceURI, 'use');
    use.setAttribute('href', '#' + name);
    svg.append(use);
    return svg;
}

function message(text = '') {
    $('message').textContent = text;
    $('message').hidden = !text;
}

function theme(dark) {
    document.documentElement.classList.toggle('dark', dark);
    $('theme').replaceChildren(icon(dark ? 'sun' : 'moon'));
    $('theme').ariaLabel = dark ? 'Use light theme' : 'Use dark theme';
}
theme(matchMedia('(prefers-color-scheme: dark)').matches);
try {
    const saved = localStorage.getItem('theme');
    if (saved) theme(saved === 'dark');
} catch { /* Storage can be disabled. */ }
$('theme').onclick = () => {
    const dark = !document.documentElement.classList.contains('dark');
    theme(dark);
    try { localStorage.setItem('theme', dark ? 'dark' : 'light'); } catch {}
};
$('guide').ariaLabel = 'How it works';
$('guide').onclick = () => $('guideTitle').closest('dialog').showModal();
$('dismiss').onclick = () => $('guideTitle').closest('dialog').close();

function reveal(button, visible) {
    const input = button.previousElementSibling;
    input.type = visible ? 'text' : 'password';
    button.ariaLabel = (visible ? 'Hide ' : 'Show ') + (input.id === 'password' ? 'password' : 'confirmation');
    button.replaceChildren(icon(visible ? 'hide' : 'eye'));
}
for (const button of document.querySelectorAll('.reveal')) {
    button.onclick = () => reveal(button, button.previousElementSibling.type === 'password');
}

function forgetCredentials() {
    $('password').value = $('repeat').value = $('keypicker').value = '';
    for (const button of document.querySelectorAll('.reveal')) reveal(button, false);
}

function screen(view) {
    for (const id of ['editor', 'working', 'finished']) $(id).hidden = id !== view;
    for (const button of modes) button.disabled = view === 'working';
}

function reset() {
    worker?.terminate();
    worker = null;
    for (const url of urls) URL.revokeObjectURL(url);
    urls.length = 0;
    $('downloads').replaceChildren();
    $('picker').value = '';
    $('phase').textContent = '';
    forgetCredentials();
    files = [];
    renderFiles();
    message();
    screen('editor');
}
function canDiscardKeys() {
    return mode !== 'keys' || !$('downloads').querySelector('a:not([data-saved])') ||
        window.confirm('Discard the keys you have not downloaded? They cannot be recovered.');
}
$('reset').onclick = () => { if (canDiscardKeys()) reset(); };
window.addEventListener('pagehide', reset);

function setMethod(value) {
    method = value;
    forgetCredentials();
    message();
    for (const button of methods) button.ariaPressed = String(button.dataset.method === value);
    $('passwords').hidden = method !== 'password';
    $('rsa').hidden = method !== 'rsa';
}
function setMode(value) {
    reset();
    mode = value;
    setMethod('password');
    for (const button of modes) button.ariaPressed = String(button.dataset.mode === mode);
    document.querySelector('h1').textContent = titles[mode];
    $('password').placeholder = mode === 'encrypt' ? 'At least 8 characters' : 'Enter the file password';
    $('start').querySelector('span').textContent = titles[mode];
    $('start').querySelector('svg').replaceWith(icon(icons[mode]));
    $('confirm').hidden = mode !== 'encrypt';
    $('keyinfo').hidden = $('keySettings').hidden = mode !== 'keys';
    $('files').hidden = $('credentials').hidden = mode === 'keys';
    $('limit').textContent = (mode === 'decrypt' ? '.enc files' : 'Any file type') + ' · Up to ' + batchLimit() + ' MiB per batch';
    $('picker').accept = mode === 'decrypt' ? '.enc' : '';
    $('keyLabel').textContent = mode === 'encrypt' ? 'Public key' : 'Private key';
    $('keyHint').textContent = mode === 'encrypt' ?
        'Choose a PEM or OpenSSH RSA public key.' : 'Choose the matching unencrypted RSA private key.';
}
for (const button of modes) button.onclick = () => {
    if (mode !== button.dataset.mode && canDiscardKeys()) setMode(button.dataset.mode);
};
for (const button of methods) button.onclick = () => {
    if (method !== button.dataset.method) setMethod(button.dataset.method);
};

function row(name, size, action) {
    const li = document.createElement('li');
    const text = document.createElement('span');
    text.textContent = text.title = name;
    const amount = document.createElement('small');
    amount.textContent = size >= MiB ? (size / MiB).toFixed(1) + ' MiB' :
        size >= 1024 ? Math.ceil(size / 1024) + ' KiB' : size + ' B';
    li.append(icon('file'), text, amount, action);
    return li;
}
function renderFiles() {
    $('selection').hidden = !files.length;
    $('drop').hidden = !!files.length;
    $('count').textContent = files.length + (files.length === 1 ? ' file' : ' files');
    $('queue').replaceChildren(...files.map((file, i) => {
        const remove = document.createElement('button');
        remove.ariaLabel = 'Remove ' + file.name;
        remove.append(icon('close'));
        remove.onclick = () => { files.splice(i, 1); message(); renderFiles(); };
        return row(file.name, file.size, remove);
    }));
}
function addFiles(incoming) {
    const batch = files.concat(Array.from(incoming));
    if (batch.length > 100 || batch.reduce((sum, f) => sum + f.size, 0) > batchLimit() * MiB) {
        return message('Select up to 100 files totaling ' + batchLimit() + ' MiB or less. Use the CLI for larger batches.');
    }
    if (mode === 'decrypt' && batch.some(f => !f.name.endsWith('.enc') || f.name.length <= 4)) {
        return message('Choose encrypted files with the .enc extension.');
    }
    if (new Set(batch.map(f => f.name)).size !== batch.length) return message('Choose files with distinct names.');
    files = batch;
    message();
    renderFiles();
}
$('browse').onclick = $('add').onclick = () => $('picker').click();
$('picker').onchange = () => { addFiles($('picker').files); $('picker').value = ''; };
$('clear').onclick = () => { files = []; message(); renderFiles(); };
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', e => e.preventDefault());
$('files').ondragover = () => $('files').classList.add('over');
$('files').ondragleave = () => $('files').classList.remove('over');
$('files').ondrop = e => { $('files').classList.remove('over'); addFiles(e.dataTransfer.files); };

function stop(error) {
    worker?.terminate();
    worker = null;
    screen('editor');
    message(error);
}
$('cancel').onclick = () => stop('Cancelled. No output was saved.');

function finish(results) {
    worker.terminate();
    worker = null;
    files = [];
    renderFiles();
    $('outcome').textContent = mode === 'keys' ? 'Download both keys. Keep the private key safe.' :
        'Ready to download. Save your files before switching tasks or closing this tab.';
    for (const { name, blob } of results) {
        const link = document.createElement('a');
        link.download = name;
        link.href = URL.createObjectURL(blob);
        urls.push(link.href);
        link.onclick = () => { link.dataset.saved = 'true'; };
        link.append(icon('download'), 'Download');
        link.ariaLabel = 'Download ' + name;
        $('downloads').append(row(name, blob.size, link));
    }
    screen('finished');
}

function start() {
    if (worker || $('editor').hidden) return;
    if (!window.isSecureContext) return message('Open the app on localhost or over HTTPS.');
    const password = method === 'password' && mode !== 'keys' ? $('password').value : '';
    const keyFile = method === 'rsa' ? $('keypicker').files[0] : null;
    const name = $('keyname').value.trim();
    if (mode === 'keys') {
        if (!/^[\w-]{1,60}$/.test(name)) return message('Use letters, numbers, underscores or hyphens for the key name.');
    } else {
        if (!files.length) return message('Choose one or more files first.');
        if (method === 'password') {
            if (new TextEncoder().encode(password).length < 8) return message('Use a password of at least 8 bytes.');
            if (mode === 'encrypt' && password !== $('repeat').value) return message('Passwords do not match.');
        } else if (!keyFile || !keyFile.size || keyFile.size > MiB) {
            return message('Choose an RSA key file up to 1 MiB.');
        }
    }
    message();
    screen('working');
    $('phase').textContent = mode === 'keys' ? 'Generating your key pair…' : 'Starting the local engine…';
    const progress = document.querySelector('progress');
    progress.removeAttribute('value');
    try {
        const active = worker = new Worker('/static/js/worker.js');
        active.onerror = () => { if (active === worker) stop('Could not run the local engine. Reload and try again.'); };
        active.onmessage = ({ data }) => {
            if (active !== worker) return;
            if (data.error) return stop(data.error);
            if (data.results) return finish(data.results);
            const { index, offset } = data;
            const completed = files.slice(0, index).reduce((sum, f) => sum + f.size, 0);
            const total = files.reduce((sum, f) => sum + f.size, 0);
            progress.value = Math.min(99, Math.floor(100 * (completed + offset) / Math.max(1, total)));
            $('phase').textContent = (mode === 'encrypt' ? 'Encrypting ' : 'Decrypting ') +
                (index + 1) + ' of ' + files.length + ' · ' + progress.value + '%';
        };
        active.postMessage({ mode, files, name, password, keyFile });
        forgetCredentials();
    } catch { stop('Could not start the local worker.'); }
}
$('start').onclick = start;
$('editor').onkeydown = e => { if (e.key === 'Enter' && e.target.matches('.field input')) start(); };
setMode('encrypt');
