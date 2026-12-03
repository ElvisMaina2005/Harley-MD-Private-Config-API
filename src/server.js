'use strict';

require('dotenv').config();

const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const sessions = require('./session-store');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const NODE_ENV = process.env.NODE_ENV || 'development';

app.disable('x-powered-by');

if (NODE_ENV === 'production') {
    app.set('trust proxy', 1);
}

app.use(helmet());



const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 30,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: {
        ok: false,
        error: 'Too many requests. Please try again later.'
    }
});

const internalLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: 20,
    standardHeaders: 'draft-8',
    legacyHeaders: false
});

// Apply rate limits before parsing request bodies.
app.use('/api', apiLimiter);
app.use('/internal', internalLimiter);



app.get('/health', (req, res) => {
    res.set('Cache-Control', 'no-store');

    res.status(200).json({
        ok: true,
        service: 'harley-md-private-config-api',
        status: 'healthy'
    });
});

function safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') {
        return false;
    }

    const left = Buffer.from(a, 'utf8');
    const right = Buffer.from(b, 'utf8');

    return left.length === right.length &&
        crypto.timingSafeEqual(left, right);
}

function internalAuth(req, res, next) {
    const configured = process.env.PRIVATE_CONFIG_INTERNAL_KEY;
    const supplied = req.get('x-internal-api-key');

    if (!configured || configured.length < 32) {
        return res.status(503).json({
            ok: false,
            error: 'Internal service authentication is not configured.'
        });
    }

    if (!safeEqual(supplied, configured)) {
        return res.status(401).json({
            ok: false,
            error: 'Unauthorized.'
        });
    }

    next();
}

function sessionAuth(req, res, next) {
    const authorization = req.get('authorization') || '';
    const match = authorization.match(/^Bearer\s+(.+)$/i);

    if (!match) {
        return res.status(401).json({
            ok: false,
            error: 'Session authorization is required.'
        });
    }

    req.sessionReference = match[1].trim();
    next();
}

function requireObjectBody(req, res, next) {
    if (
        !req.body ||
        typeof req.body !== 'object' ||
        Array.isArray(req.body)
    ) {
        return res.status(400).json({
            ok: false,
            error: 'A valid JSON object is required.'
        });
    }

    next();
}

// Pair Site: create a new persistent session.
app.post(
    '/internal/sessions',
    internalAuth,
    express.json({ limit: '64mb', strict: true }),
    requireObjectBody,
    async (req, res) => {
        const { snapshot } = req.body;

        if (typeof snapshot !== 'string' || !snapshot) {
            return res.status(400).json({
                ok: false,
                error: 'A session snapshot is required.'
            });
        }

        const reference = await sessions.createSession(snapshot);

        res.set('Cache-Control', 'no-store');

        res.status(201).json({
            ok: true,
            reference
        });
    }
);

// Bot: retrieve its session.
app.post(
    '/api/sessions/retrieve',
    sessionAuth,
    async (req, res) => {
        const result = await sessions.retrieveSession(
            req.sessionReference
        );

        res.set('Cache-Control', 'no-store');

        res.status(200).json({
            ok: true,
            session: result.session,
            revision: result.revision
        });
    }
);

// Bot: synchronize updated authentication files.
app.put(
    '/api/sessions/update',
    sessionAuth,
    express.json({ limit: '64mb', strict: true }),
    requireObjectBody,
    async (req, res) => {
        const { snapshot, expectedRevision } = req.body;

        if (
            typeof snapshot !== 'string' ||
            !snapshot ||
            !/^[1-9]\d{0,14}$/.test(String(expectedRevision))
        ) {
            return res.status(400).json({
                ok: false,
                error: 'A valid snapshot and expected revision are required.'
            });
        }

        const result = await sessions.updateSession(
            req.sessionReference,
            snapshot,
            String(expectedRevision)
        );

        res.set('Cache-Control', 'no-store');

        res.status(200).json({
            ok: true,
            updated: true,
            revision: result.revision
        });
    }
);

// Bot: revoke its session.
app.post(
    '/api/sessions/revoke',
    sessionAuth,
    async (req, res) => {
        const result = await sessions.revokeSession(req.sessionReference);

        res.set('Cache-Control', 'no-store');

        res.status(200).json({
            ok: true,
            revoked: result.revoked,
            payloadDeleted: result.payloadDeleted
        });
    }
);

app.use((req, res) => {
    res.status(404).json({
        ok: false,
        error: 'Endpoint not found.'
    });
});

app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);

    const status = Number.isInteger(err.status) ? err.status : 500;

    // Do not log request bodies, authorization headers or secrets.
    if (status >= 500) {
        console.error('[API] Internal request failure.', { name: err.name, code: err.code || 'NO_ERROR_CODE', message: err instanceof TypeError ? String(err.message).slice(0, 180) : 'Non-TypeError' });
    }

    res.status(status).json({
        ok: false,
        error: status >= 500
            ? 'Internal server error.'
            : err.message
    });
});

if (require.main === module) {
    const server = app.listen(PORT, '0.0.0.0', () => {
        console.log(
            `[API] Harley-MD Private Config API listening on port ${PORT}`
        );
        console.log(`[API] Environment: ${NODE_ENV}`);
    });

    function shutdown(signal) {
        console.log(`[API] ${signal} received. Shutting down...`);

        server.close(() => {
            console.log('[API] Server closed.');
            process.exit(0);
        });

        setTimeout(() => process.exit(1), 10000).unref();
    }

    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
}

module.exports = app;
