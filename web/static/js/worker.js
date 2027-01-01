// Each operation gets its own worker. Terminating it also cancels synchronous
// Go code and releases any unauthenticated, partially processed output.
async function loadEngine() {
    importScripts('/static/wasm_exec.js');
    const go = new Go();
    const { instance } = await WebAssembly.instantiateStreaming(
        fetch('/static/engine.wasm'), go.importObject
    );
    go.run(instance).catch(() => postMessage({ error: 'The local engine stopped.' }));
    if (typeof self.processFile !== 'function') throw new Error('Engine unavailable');
}

function pem(type, buffer) {
    const data = btoa(String.fromCharCode(...new Uint8Array(buffer)));
    return new Blob(['-----BEGIN ' + type + ' KEY-----\n',
        data.match(/.{1,64}/g).join('\n'), '\n-----END ' + type + ' KEY-----\n'],
        { type: 'application/x-pem-file' });
}

async function generate(name) {
    const pair = await crypto.subtle.generateKey({
        name: 'RSA-OAEP', modulusLength: 4096,
        publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'
    }, true, ['encrypt', 'decrypt']);
    const publicKey = await crypto.subtle.exportKey('spki', pair.publicKey);
    const privateKey = await crypto.subtle.exportKey('pkcs8', pair.privateKey);
    postMessage({ results: [
        { name: name + '_public.pub', blob: pem('PUBLIC', publicKey) },
        { name: name + '_private.key', blob: pem('PRIVATE', privateKey) }
    ] });
}

async function run({ mode, files, password, keyFile, name }) {
    if (mode === 'keys') return generate(name);
    await loadEngine();
    const reader = new FileReaderSync();
    const key = keyFile ? new Uint8Array(reader.readAsArrayBuffer(keyFile)) : null;
    const results = [];
    for (const [index, file] of files.entries()) {
        let offset = 0;
        const parts = [];
        postMessage({ index, offset });
        const error = self.processFile({ password, key, mode, size: file.size }, size => {
            const data = reader.readAsArrayBuffer(file.slice(offset, offset + size));
            offset += data.byteLength;
            postMessage({ index, offset });
            return new Uint8Array(data);
        }, part => parts.push(part));
        if (error) {
            const message = error.startsWith('Choose ') ? error :
                mode === 'decrypt' ? 'Could not decrypt. Check the password or private key and the file’s integrity.' :
                'Could not encrypt. Check the selected file and credentials.';
            postMessage({ error: file.name + ' — ' + message });
            return;
        }
        // No result leaves this worker until the entire batch has succeeded.
        results.push({
            name: mode === 'encrypt' ? file.name + '.enc' : file.name.slice(0, -4),
            blob: new Blob(parts, { type: 'application/octet-stream' })
        });
    }
    postMessage({ results });
}

self.onmessage = ({ data }) => run(data).catch(() => {
    postMessage({ error: 'Local processing failed. Check your browser and file access, then try again.' });
});
