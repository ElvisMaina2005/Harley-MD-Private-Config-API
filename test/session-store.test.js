'use strict';

const test = require('node:test');
const { createHash } = require('node:crypto');
const assert = require('node:assert/strict');

const {
    parseReference,
    verifyReference,
    validateSnapshot
} = require('../src/session-store');

function makeSnapshot(credentials = { registered: true }) {
    const files = {
        'creds.json': Buffer.from(
            JSON.stringify(credentials)
        ).toString('base64'),

        'app-state-sync-key-1.json': Buffer.from(
            JSON.stringify({ keyData: 'test' })
        ).toString('base64')
    };

    return Buffer.from(JSON.stringify({
        version: 1,
        format: 'baileys-multi-file',
        files
    })).toString('base64');
}

test('accepts a valid modern reference', () => {
    const result = parseReference(
        'HM1_0123456789abcdef0123456789abcdef_' +
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    );

    assert.equal(result.type, 'modern');
    assert.equal(result.id, '0123456789abcdef0123456789abcdef');
    assert.equal(result.secret.length, 64);
});

test('normalizes uppercase modern references', () => {
    const result = parseReference(
        'HM1_ABCDEF0123456789ABCDEF0123456789_' +
        'ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789'
    );

    assert.equal(result.type, 'modern');
    assert.equal(result.id, 'abcdef0123456789abcdef0123456789');
    assert.equal(result.secret.length, 64);
});

test('accepts legacy references during migration', () => {
    assert.deepEqual(
        parseReference('HM-ABCDEF123456'),
        { type: 'legacy', id: 'HM-ABCDEF123456' }
    );

    assert.deepEqual(
        parseReference('HARLEY-MD:HM-ABCDEF123456'),
        { type: 'legacy', id: 'HM-ABCDEF123456' }
    );
});

test('rejects malformed references', () => {
    assert.equal(parseReference('HM-123'), null);
    assert.equal(parseReference('HM1_invalid'), null);
    assert.equal(parseReference(''), null);
    assert.equal(parseReference(null), null);
    assert.equal(parseReference(123), null);
});

test('accepts a valid registered Baileys snapshot', () => {
    const snapshot = makeSnapshot();

    const result = validateSnapshot(snapshot);

    assert.equal(result.version, 1);
    assert.equal(result.format, 'baileys-multi-file');
    assert.ok(result.files['creds.json']);
});

test('rejects invalid Base64 snapshot data', () => {
    assert.throws(
        () => validateSnapshot('%%%invalid%%%'),
        /not valid Base64 JSON/
    );
});

test('rejects snapshots with missing credentials', () => {
    const snapshot = Buffer.from(JSON.stringify({
        version: 1,
        format: 'baileys-multi-file',
        files: {}
    })).toString('base64');

    assert.throws(
        () => validateSnapshot(snapshot),
        /Invalid Baileys session snapshot format/
    );
});

test('rejects unregistered session credentials', () => {
    assert.throws(
        () => validateSnapshot(makeSnapshot({ registered: false })),
        /not registered/
    );
});

test('accepts Baileys filenames containing WhatsApp JID characters', () => {
    const snapshot = Buffer.from(JSON.stringify({
        version: 1,
        format: 'baileys-multi-file',
        files: {
            'creds.json': Buffer.from(
                JSON.stringify({ registered: true })
            ).toString('base64'),
            '123456789:12@s.whatsapp.net.json': Buffer.from('{}').toString('base64')
        }
    })).toString('base64');

    const result = validateSnapshot(snapshot);
    assert.ok(result.files['123456789:12@s.whatsapp.net.json']);
});
test('rejects invalid session filenames', () => {
    const snapshot = Buffer.from(JSON.stringify({
        version: 1,
        format: 'baileys-multi-file',
        files: {
            'creds.json': Buffer.from(
                JSON.stringify({ registered: true })
            ).toString('base64'),
            '../unsafe.json': Buffer.from('{}').toString('base64')
        }
    })).toString('base64');

    assert.throws(
        () => validateSnapshot(snapshot),
        /unsupported filename/
    );
});

test('rejects session files containing invalid JSON', () => {
    const snapshot = Buffer.from(JSON.stringify({
        version: 1,
        format: 'baileys-multi-file',
        files: {
            'creds.json': Buffer.from(
                JSON.stringify({ registered: true })
            ).toString('base64'),
            'bad.json': Buffer.from('{invalid').toString('base64')
        }
    })).toString('base64');

    assert.throws(
        () => validateSnapshot(snapshot),
        /invalid JSON/
    );
});

test('rejects legacy references for authorization', () => {
    const parsed = parseReference('HM-ABCDEF123456');

    assert.equal(parsed.type, 'legacy');
    assert.equal(verifyReference(parsed, {}), false);
    assert.equal(
        verifyReference(parsed, { referenceHash: 'a'.repeat(64) }),
        false
    );
});

test('authorizes modern references only with the matching secret hash', () => {
    const reference =
        'HM1_0123456789abcdef0123456789abcdef_' +
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    const parsed = parseReference(reference);
    const referenceHash = createHash('sha256')
        .update(parsed.secret, 'utf8')
        .digest('hex');

    assert.equal(
        verifyReference(parsed, { referenceHash }),
        true
    );

    assert.equal(
        verifyReference(parsed, { referenceHash: 'a'.repeat(64) }),
        false
    );
});
