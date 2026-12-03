'use strict';

const {
    before,
    after,
    test
} = require('node:test');

const assert = require('node:assert/strict');

const TEST_KEY = 'test-only-internal-key-not-for-production-123456789';

process.env.PRIVATE_CONFIG_INTERNAL_KEY = TEST_KEY;

const app = require('../src/server');

let server;
let baseUrl;

before(async () => {
    server = app.listen(0, '127.0.0.1');

    await new Promise((resolve, reject) => {
        server.once('listening', resolve);
        server.once('error', reject);
    });

    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    if (server) {
        await new Promise((resolve, reject) => {
            server.close(error => error ? reject(error) : resolve());
        });
    }
});

test('health endpoint responds without authentication', async () => {
    const response = await fetch(`${baseUrl}/health`);
    const body = await response.json();

    assert.equal(response.status, 200);
    assert.equal(body.ok, true);
    assert.equal(body.status, 'healthy');
});

test('internal session creation rejects missing authentication before parsing JSON', async () => {
    const response = await fetch(`${baseUrl}/internal/sessions`, {
        method: 'POST',
        headers: {
            'content-type': 'application/json'
        },
        body: '{invalid-json'
    });

    assert.equal(response.status, 401);
});

test('internal session creation rejects an unconfigured internal key', async () => {
    const original = process.env.PRIVATE_CONFIG_INTERNAL_KEY;

    try {
        delete process.env.PRIVATE_CONFIG_INTERNAL_KEY;

        const response = await fetch(`${baseUrl}/internal/sessions`, {
            method: 'POST',
            headers: {
                'content-type': 'application/json'
            },
            body: '{}'
        });

        assert.equal(response.status, 503);
    } finally {
        process.env.PRIVATE_CONFIG_INTERNAL_KEY = original;
    }
});

test('session retrieval rejects missing bearer authorization', async () => {
    const response = await fetch(`${baseUrl}/api/sessions/retrieve`, {
        method: 'POST'
    });

    assert.equal(response.status, 401);
});

test('session update rejects missing authorization before parsing JSON', async () => {
    const response = await fetch(`${baseUrl}/api/sessions/update`, {
        method: 'PUT',
        headers: {
            'content-type': 'application/json'
        },
        body: '{invalid-json'
    });

    assert.equal(response.status, 401);
});

test('session revocation rejects missing bearer authorization', async () => {
    const response = await fetch(`${baseUrl}/api/sessions/revoke`, {
        method: 'POST'
    });

    assert.equal(response.status, 401);
});
