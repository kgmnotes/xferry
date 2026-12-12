'use strict';

// Load the actual workflow closures. Only the DOM, transport, and external
// services are fakes. The tests use registered commands and UI listeners.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function load(name) {
    const file = `xferry/data/static/ui/${name}.js`;
    vm.runInThisContext(fs.readFileSync(file, 'utf8'), { filename: file });
}
function deferred() {
    let resolve;
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const response = (data, status = 200) => new Response(JSON.stringify(data), { status });
const failure = () => response({ error: { message: 'synthetic failure' } }, 500);
const elements = new Map();
function element(id) {
    const node = {
        value: '', children: [], dataset: {}, style: {}, listeners: {},
        classList: { toggle() {}, contains() { return false; }, add() {}, remove() {} },
        addEventListener(event, handler) { this.listeners[event] = handler; },
        setAttribute(key, value) { this[key] = value; },
        removeAttribute(key) { delete this[key]; },
        getAttribute(key) { return this[key]; },
        appendChild(child) { this.children.push(child); child.parent = this; },
        get lastElementChild() { return this.children.at(-1); },
        replaceChildren(...children) { this.children = children; },
        remove() { this.parent.children = this.parent.children.filter(child => child !== this); },
        querySelectorAll() { return []; },
        querySelector(selector) {
            if (selector.startsWith('#')) return this.children.find(el => el.id === selector.slice(1));
            if (this.innerHTML?.includes(`class="${selector.slice(1)}"`)) {
                this[selector] ??= element();
                return this[selector];
            }
            return null;
        },
        focus() {}, click() {},
    };
    if (id) elements.set(id, node);
    return node;
}
const post = element();
post.dataset.uploadMethod = 'POST';
const body = element();
globalThis.document = {
    body, addEventListener() {}, querySelector: () => null,
    getElementById: id => elements.get(id) || body.children.find(child => child.id === id) || null,
    createDocumentFragment: () => element(),
    createElement: () => element(),
    querySelectorAll: selector => selector.includes('.upload-method-btn') ? [post] : [],
};
globalThis.location = new URL('https://example.invalid/');
globalThis.window = { location, crypto: globalThis.crypto, URL };
load('bootstrap');
const app = window.XferryApp;
let discoveryReads = 0;
app.registerService('core', {
    serverUrl: '', t: String, formatSize: String, escapeHtml: String,
    getState() { discoveryReads++; return { serverDiscoveryStatus: 'pending' }; },
    focusElementWithoutScroll() {}, announceLiveRegion() {},
});
let lastInspector;
let lastHttpError;
app.registerService('inspector', {
    setInspector(_name, view) { lastInspector = view; },
    createJsonBody: Object, createTextBody: Object, createBinaryBody: Object,
    createHttpResponseMessage: () => ({}), createPreviewBody: Object, withNoGzipHeader: Object,
    buildRawMessage: String, buildRawMessageForExport: String,
});
app.registerService('dialogs', { confirm: async () => true, notice() {} });
app.registerService('http-errors', { show(card) { lastHttpError = card; }, close() {} });
if (process.argv[2] === 'requestStop') {
    for (const id of ['pathInput', 'responseArea', 'requestRunAllBtn', 'requestBatchStopBtn']) element(id);
    const methods = ['GET', 'HEAD'].map(requestMethod => {
        const button = element();
        button.dataset.requestMethod = requestMethod;
        return button;
    });
    document.querySelectorAll = selector => selector === '[data-request-method]' ? methods : [];
}
load('requests');
const setTransport = app.service('http')['set-adapter'];
const status = name => app.getWorkflowStatus(name);
const file = name => new File(['test'], name, { type: 'text/plain' });

function workflowStatus() {
    assert.throws(() => status('unknown'), /not registered/);
    assert.throws(() => app.registerWorkflow('broken', { getStatus: {} }), TypeError);
    app.registerWorkflow('legacy', { getState() { assert.fail('status must not read private state'); } });
    const fallback = status('legacy');
    assert.deepEqual(fallback, { phases: {}, actions: {}, counts: {} });
    assert.ok([fallback, ...Object.values(fallback)].every(Object.isFrozen));

    let source = {
        phases: { queue: 'ready' },
        actions: {
            run: { enabled: true, reason: 'private' },
            cancel: { enabled: false, reason: 'no_job', details: 'private' },
        },
        counts: { pending: 2 },
        path: 'private',
    };
    app.registerWorkflow('fixture', {
        commands: { run() {}, cancel() {} },
        getStatus: () => source,
    });
    const result = status('fixture');
    source.actions.run.enabled = false;
    source.counts.pending = 0;
    assert.deepEqual(result, {
        phases: { queue: 'ready' },
        actions: { run: { enabled: true }, cancel: { enabled: false, reason: 'no_job' } },
        counts: { pending: 2 },
    });
    assert.ok([result, ...Object.values(result), ...Object.values(result.actions)].every(Object.isFrozen));

    for (source of [
        null, [], 'idle', { phases: [] }, { actions: null }, { counts: 1 },
        { phases: { 'invalid name': 'idle' } }, { phases: { main: 'UPPER' } },
        { phases: { main: 1 } }, { phases: { main: 'x'.repeat(65) } },
        { actions: { absent: { enabled: true } } }, { actions: { constructor: { enabled: true } } },
        { actions: { run: { enabled: 'false' } } }, { actions: { run: { enabled: false } } },
        { actions: { run: { enabled: false, reason: 'private message' } } },
        ...[-1, 0.5, '0', Number.MAX_SAFE_INTEGER + 1].map(pending => ({ counts: { pending } })),
    ]) {
        assert.throws(() => status('fixture'), TypeError);
    }
}

async function removeQueuedUpload() {
    const list = element('fileList');
    const send = element('uploadBtn');
    const first = deferred();
    const calls = [];
    setTransport((_method, _url, form) => {
        calls.push(form.get('file').name);
        return calls.length === 1 ? first.promise : failure();
    });
    load('upload');
    app.invoke('upload', 'handle-files', [file('a'), file('removed'), file('c')]);
    const sending = app.invoke('upload', 'send');
    await tick();
    assert.deepEqual(calls, ['a']);
    assert.equal(send.disabled, true);
    assert.equal(status('upload').actions.send.reason, 'busy');
    app.invoke('upload', 'set-profile', 'raw-header');
    app.invoke('upload', 'set-target-path', '/api');
    assert.equal(app.getState('upload').profile, 'multipart');
    assert.equal(app.getState('upload').targetPath, '/upload');
    list.listeners.click({ target: {
        closest: selector => selector === '[data-remove-index]' ? { dataset: { removeIndex: '1' } } : null,
    } });
    assert.equal(status('upload').counts.pending, 1);
    first.resolve(failure());
    const results = await sending;
    assert.deepEqual(calls, ['a', 'c']);
    assert.equal(results.length, 2);
    assert.equal(status('upload').counts.failed, 2);
    assert.equal(status('upload').phases.batch, 'idle');
}

async function overlappingDownloads() {
    const requests = [];
    globalThis.XMLHttpRequest = class {
        open() {}
        send() { requests.push(this); }
    };
    await app.invoke('requests', 'download-file', '/a');
    await app.invoke('requests', 'download-file', '/b');
    const overlay = document.getElementById('downloadProgressArea');
    assert.equal(overlay.children.length, 2);
    const second = overlay.lastElementChild;
    requests[1].onprogress({ lengthComputable: true, loaded: 4, total: 8 });
    requests[0].ontimeout();
    assert.equal(status('requests').counts.downloads, 1);
    assert.equal(overlay.hidden, false);
    assert.equal(overlay.lastElementChild, second);
    assert.equal(second.querySelector('.progress-bar-fill').style.width, '50%');
    requests[1].onabort();
    assert.equal(overlay.hidden, true);
    assert.equal(status('requests').counts.downloads, 0);
}

async function requestStop() {
    const gate = deferred();
    const calls = [];
    setTransport(method => { calls.push(method); return gate.promise; });
    const stop = document.getElementById('requestBatchStopBtn');
    const run = app.invoke('requests', 'run-all');
    await tick();
    assert.deepEqual(calls, ['GET']);
    assert.equal(status('requests').actions.send.reason, 'busy');
    assert.equal(stop.disabled, false);
    app.invoke('requests', 'stop');
    assert.equal(stop.disabled, true);
    assert.equal(status('requests').actions.stop.reason, 'stopping');
    gate.resolve(response({}));
    await run;
    assert.deepEqual(calls, ['GET']);
    assert.equal(status('requests').counts.completed, 1);
    assert.equal(status('requests').phases.execution, 'stopped');
    assert.equal(status('requests').actions.stop.reason, 'no_batch');
    assert.equal(status('requests').actions['run-all'].enabled, true);
}

async function fileMutation() {
    const clear = element('clearUploadsBtn');
    const gate = deferred();
    let count = 0;
    setTransport(() => { count++; return gate.promise; });
    app.registerService('notifications', { dismiss() {} });
    load('files');
    const first = clear.listeners.click();
    const second = clear.listeners.click();
    await tick();
    assert.equal(status('files').phases.mutation, 'clearing');
    assert.equal(clear.disabled, true);
    assert.equal(count, 1);
    gate.resolve(failure());
    await Promise.all([first, second]);
    assert.equal(status('files').phases.mutation, 'idle');
    assert.equal(clear.disabled, false);
}

async function advancedSend() {
    const send = element('opsecUploadBtn');
    const session = { active: true, phase: 'active', prefix: '/advanced', decoder: 'auto' };
    let publish;
    app.registerService('advanced-session', {
        getSnapshot: () => session,
        subscribe(callback) { publish = callback; },
        async current() { publish(session); return session; },
        async ensureActive() {}, attachSessionHeader: value => value,
    });
    app.registerService('advanced-compiler', {
        compile: async () => ({ requestPath: '/advanced/test', requestHeaders: {}, cookieEffects: [] }),
    });
    const gate = deferred();
    let count = 0;
    setTransport(() => { count++; return gate.promise; });
    load('opsec');
    app.invoke('advanced', 'set-file', file('synthetic'));
    await app.invoke('advanced', 'refresh-preview');
    assert.equal(status('advanced').phases.preview, 'ready');
    const request = app.invoke('advanced', 'send');
    await tick();
    assert.equal(count, 1);
    assert.equal(send.disabled, true);
    assert.equal(status('advanced').actions.send.reason, 'busy');
    await app.invoke('advanced', 'send');
    app.invoke('advanced', 'set-file', file('new selection'));
    await app.invoke('advanced', 'refresh-preview');
    gate.resolve(failure());
    await request;
    assert.equal(count, 1);
    assert.equal(send.disabled, false);
    assert.equal(status('advanced').phases.dispatch, 'idle');
    assert.equal(status('advanced').phases.preview, 'ready');
    assert.equal(lastInspector.phase, 'ready');
    session.active = false;
    session.phase = 'inactive';
    publish(session);
    await app.invoke('advanced', 'refresh-preview');
    await lastHttpError.retry();
    assert.equal(lastInspector.response.summaryText, 'advancedSessionInactive');
    assert.equal(count, 1);
}

function safeCapabilityRead() {
    load('smuggle');
    const before = discoveryReads;
    assert.equal(app.getState('smuggle').status, 'pending');
    assert.equal(status('smuggle').actions['show-dialog'].enabled, false);
    assert.equal(discoveryReads, before);
}

const note = (command, ...args) => app.invoke('notepad', command, ...args);
const noteStatus = () => status('notepad');
function setupNotes() {
    const editor = element('notepadTextarea');
    const list = element('notepadNoteList');
    for (const id of ['notepadTitleInput', 'notepadSaveIndicator', 'notepadConnStatus', 'notepadCharCount']) {
        element(id);
    }
    let transport = () => response({ notes: [] });
    setTransport((_method, url, body) => {
        if (url === '/notes/key') return response({ key: { available: true, public_key: 'fixture' } });
        if (url === '/notes/exchange') {
            // Echo the generated public key so the real client can initialize.
            return response({ session: { id: 'fixture' }, server_public_key: JSON.parse(body).client_public_key });
        }
        return transport(url, body && JSON.parse(body));
    });
    load('notepad');
    return {
        editor,
        edit(value) { editor.value = value; editor.listeners.input(); },
        respond(handler) { transport = handler; },
        select(id) {
            const checkbox = element();
            checkbox.checked = true;
            checkbox.setAttribute('data-note-id', id);
            checkbox.closest = () => null;
            list.listeners.change({ target: { closest: () => checkbox } });
        },
    };
}

async function noteInitRetry() {
    setupNotes();
    const gate = deferred();
    let requests = 0;
    const previous = setTransport(() => { requests++; return gate.promise; });
    const first = note('init');
    const second = note('init');
    gate.resolve(failure());
    await Promise.all([first, second]);
    assert.equal(requests, 1);
    assert.equal(noteStatus().phases.session, 'unavailable');
    setTransport(previous);
    await note('refresh');
    assert.equal(noteStatus().phases.session, 'ready');
}

async function noteListFallback() {
    let socket;
    const transport = { value: 'ws' };
    document.querySelector = selector => selector.includes('notepadTransport') ? transport : null;
    globalThis.WebSocket = class {
        static OPEN = 1;
        constructor() { socket = this; this.readyState = 0; }
        send(message) { this.lastRequest = JSON.parse(message); }
    };
    const fixture = setupNotes();
    await note('init');
    socket.readyState = WebSocket.OPEN;
    socket.onopen();
    const pending = note('refresh');
    assert.equal(noteStatus().counts.pending, 1);
    assert.equal(socket.lastRequest.action, 'list');
    const fallback = deferred();
    fixture.respond(() => fallback.promise);
    transport.value = 'http';
    socket.onclose();
    assert.equal(noteStatus().counts.pending, 0);
    fixture.respond(() => response({ notes: [{ id: 'new' }] }));
    await note('refresh');
    fallback.resolve(response({ notes: [] }));
    await pending;
    assert.equal(noteStatus().counts.notes, 1);
    assert.equal(noteStatus().phases.list, 'complete');
}

async function noteSaveAndRefresh() {
    const fixture = setupNotes();
    await note('init');
    const writes = [];
    const first = deferred();
    const entered = deferred();
    fixture.respond((url, payload) => {
        if (url.endsWith('list')) return response({ notes: [] });
        writes.push(payload);
        entered.resolve();
        if (writes.length === 1) return first.promise;
        return response({ note: { id: payload.id } });
    });
    fixture.edit('first');
    const saving = note('save');
    await entered.promise;
    fixture.edit('second');
    const second = note('save');
    fixture.edit('latest');
    const latest = note('save');
    assert.equal(writes.length, 1);
    first.resolve(response({ note: { id: writes[0].id } }));
    await Promise.all([saving, second, latest]);
    assert.equal(writes.length, 2);
    assert.equal(writes[0].id, writes[1].id);
    assert.equal(noteStatus().phases.editor, 'clean');
    const stale = deferred();
    fixture.respond(() => stale.promise);
    const earlier = note('refresh');
    fixture.respond(() => response({ notes: [{ id: 'new' }] }));
    await note('refresh');
    stale.resolve(response({ notes: [] }));
    await earlier;
    assert.equal(noteStatus().counts.notes, 1);
    assert.equal(noteStatus().phases.list, 'complete');
    fixture.edit('dirty');
    fixture.respond(() => response({ note: { id: 'wrong' } }));
    assert.equal(await note('save'), false);
    assert.equal(noteStatus().phases.editor, 'dirty');
}

async function existingNote() {
    const fixture = setupNotes();
    await note('init');
    let id;
    fixture.respond((_url, payload) => {
        id = payload.id;
        return response({ note: { id } });
    });
    fixture.edit('saved');
    await note('save', { refreshList: false });
    fixture.select(id);
    return { ...fixture, id };
}

async function clearWhileCreating() {
    const fixture = setupNotes();
    await note('init');
    const entered = deferred();
    const save = deferred();
    const calls = [];
    fixture.respond((url, payload) => {
        if (url.endsWith('list')) return response({ notes: [] });
        if (url.endsWith('save')) {
            calls.push('save');
            entered.resolve(payload);
            return save.promise;
        }
        calls.push('clear');
        return response({ cleared_notes: { count: 1 } });
    });
    fixture.edit('old draft');
    const saving = note('save');
    const draft = await entered.promise;
    assert.equal(draft.create_if_missing, true);
    const clearing = note('clear-notes');
    await tick();
    assert.deepEqual(calls, ['save']);
    assert.equal(noteStatus().phases.mutation, 'clearing');
    save.resolve(response({ note: { id: draft.id } }));
    await Promise.all([saving, clearing]);
    assert.deepEqual(calls, ['save', 'clear']);
    assert.equal(fixture.editor.value, '');
    assert.equal(noteStatus().phases.editor, 'clean');
    assert.equal(app.getState('notepad').hasCurrentNote, false);
}

async function failedSelectedDelete() {
    const fixture = await existingNote();
    fixture.edit('unsaved');
    fixture.respond(url => url.endsWith('list')
        ? response({ notes: [{ id: fixture.id }] }) : failure());
    await note('delete-selected');
    assert.equal(fixture.editor.value, 'unsaved');
    assert.equal(app.getState('notepad').hasCurrentNote, true);
    assert.equal(noteStatus().phases.editor, 'dirty');
    assert.equal(noteStatus().counts.selected, 1);
    fixture.respond(() => response({ note: { id: fixture.id } }));
    assert.equal(await note('save', { refreshList: false }), true);
}

async function lateMutation(clear) {
    const fixture = await existingNote();
    const gate = deferred();
    const nextWrite = deferred();
    fixture.respond((url, payload) => {
        if (url.endsWith('list')) return response({ notes: [] });
        if (url.endsWith('save')) {
            nextWrite.resolve(payload);
            return response({ note: { id: payload.id } });
        }
        return gate.promise;
    });
    const request = note(clear ? 'clear-notes' : 'delete-note');
    await tick();
    assert.equal(noteStatus().actions['delete-note'].reason, 'busy');
    fixture.edit('newer');
    assert.equal(noteStatus().actions.save.reason, 'busy');
    assert.equal(await note('save'), false);
    gate.resolve(response(clear ? { cleared_notes: { count: 1 } } : { deleted_note: { id: fixture.id } }));
    await request;
    assert.equal(fixture.editor.value, 'newer');
    assert.equal(app.getState('notepad').hasCurrentNote, false);
    assert.equal(noteStatus().phases.editor, 'dirty');
    assert.equal(noteStatus().phases.mutation, 'idle');
    const replacement = await nextWrite.promise;
    assert.equal(replacement.create_if_missing, true);
    assert.notEqual(replacement.id, fixture.id);
    await tick();
    assert.equal(noteStatus().phases.editor, 'clean');
}

const scenarios = {
    workflowStatus, removeQueuedUpload, overlappingDownloads, requestStop, fileMutation,
    advancedSend, safeCapabilityRead, noteInitRetry, noteListFallback,
    noteSaveAndRefresh, clearWhileCreating, failedSelectedDelete,
    lateDelete: () => lateMutation(false),
    lateClear: () => lateMutation(true),
};
const timer = setTimeout(() => { throw new Error('Scenario never settled'); }, 5000);
const scenario = scenarios[process.argv[2]];
assert.equal(typeof scenario, 'function', 'unknown scenario');
Promise.resolve().then(scenario).finally(() => clearTimeout(timer));
