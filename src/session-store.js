'use strict';

const {
    createCipheriv,
    createDecipheriv,
    createHash,
    randomBytes,
    timingSafeEqual
} = require('node:crypto');

const COLLECTION = 'remote_sessions';
const PAYLOAD_COLLECTION = 'payloads';
const CHUNK_COLLECTION = 'chunks';
const CHUNK_SIZE = 700 * 1024;
const MAX_CHUNKS = 10000;
const BATCH_SIZE = 400;

function decodeBase64Strict(value, label) {
    if (
        typeof value !== 'string' ||
        !value ||
        value.length % 4 !== 0 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
    ) {
        throw new Error(`Invalid Base64 data in ${label}.`);
    }

    const decoded = Buffer.from(value, 'base64');

    if (decoded.toString('base64') !== value) {
        throw new Error(`Non-canonical Base64 data in ${label}.`);
    }

    return decoded;
}

let adminSdk;
let database;

function firebaseAdmin() {
    if (!adminSdk) adminSdk = require('firebase-admin');
    return adminSdk;
}

function firestore() {
    if (database) return database;

    const admin = firebaseAdmin();
    const projectId =
        process.env.FIREBASE_PROJECT_ID || 'harley-md-session-store';
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT;

    let app;

    const existingApps = admin.getApps();

    if (existingApps.length) {
        app = existingApps[0];
    } else if (raw) {
        let credentials;

        try {
            credentials = JSON.parse(raw);
        } catch {
            throw new Error('Firebase service-account configuration is invalid.');
        }

        if (credentials.private_key) {
            credentials.private_key =
                credentials.private_key.replace(/\\n/g, '\n');
        }

        app = admin.initializeApp({
            credential: admin.credential.cert(credentials),
            projectId
        });
    } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
        app = admin.initializeApp({
            credential: admin.credential.applicationDefault(),
            projectId
        });
    } else {
        throw new Error('Firebase server credentials are not configured.');
    }

    database = app.firestore();
    return database;
}

function encryptionKey() {
    const value = process.env.SESSION_STORE_ENCRYPTION_KEY || '';

    if (!/^[a-fA-F0-9]{64}$/.test(value)) {
        throw new Error(
            'SESSION_STORE_ENCRYPTION_KEY must be 64 hexadecimal characters.'
        );
    }

    return Buffer.from(value, 'hex');
}

function parseReference(value) {
    if (typeof value !== 'string') return null;

    const reference = value.trim();

    // New secure reference: locator + 256-bit secret.
    const modern = reference.match(
        /^HM1_([A-Fa-f0-9]{32})_([A-Fa-f0-9]{64})$/
    );

    if (modern) {
        return {
            type: 'modern',
            id: modern[1].toLowerCase(),
            secret: modern[2].toLowerCase()
        };
    }

    // Existing references remain readable during migration.
    const legacy = reference.toUpperCase().match(
        /^(?:HARLEY-MD:)?(HM-[A-F0-9]{12})$/
    );

    if (legacy) {
        return {
            type: 'legacy',
            id: legacy[1]
        };
    }

    return null;
}

function secretHash(secret) {
    return createHash('sha256').update(secret, 'utf8').digest('hex');
}

function verifyReference(parsed, data) {
    if (parsed.type === 'legacy') return false;

    if (
        typeof data?.referenceHash !== 'string' ||
        !/^[a-f0-9]{64}$/.test(data.referenceHash)
    ) {
        return false;
    }

    const expected = Buffer.from(data.referenceHash, 'hex');
    const actual = Buffer.from(secretHash(parsed.secret), 'hex');

    return expected.length === actual.length &&
        timingSafeEqual(expected, actual);
}

function validateSnapshot(snapshot) {
    if (typeof snapshot !== 'string' || !snapshot || snapshot.length > 48 * 1024 * 1024) {
        throw new Error('Invalid or oversized Harley-MD session snapshot.');
    }

    let payload;

    try {
        const decoded = decodeBase64Strict(snapshot, 'session snapshot').toString('utf8');
        payload = JSON.parse(decoded);
    } catch {
        throw new Error('Session snapshot is not valid Base64 JSON.');
    }

    if (
        payload?.version !== 1 ||
        payload?.format !== 'baileys-multi-file' ||
        !payload.files ||
        typeof payload.files !== 'object' ||
        Array.isArray(payload.files) ||
        typeof payload.files['creds.json'] !== 'string'
    ) {
        throw new Error('Invalid Baileys session snapshot format.');
    }

    for (const [name, contents] of Object.entries(payload.files)) {
        if (
            typeof name !== 'string' ||
            !/^[a-zA-Z0-9_.@-]+\.json$/.test(name)
        ) {
            throw new Error('Session file has an unsupported filename.');
        }

        if (typeof contents !== 'string') {
            throw new Error('Session file content must be a Base64 string.');
        }

        if (contents.length > 20 * 1024 * 1024) {
            throw new Error('Session file exceeds the 20 MiB Base64 limit.');
        }

        try {
            JSON.parse(decodeBase64Strict(contents, 'session file').toString('utf8'));
        } catch {
            throw new Error('A session file contains invalid JSON.');
        }
    }

    let credentials;

    try {
        credentials = JSON.parse(
            decodeBase64Strict(payload.files['creds.json'], 'credentials').toString('utf8')
        );
    } catch {
        throw new Error('Invalid session credentials.');
    }

    if (credentials.registered !== true) {
        throw new Error('Session credentials are not registered.');
    }

    return payload;
}

function encryptSnapshot(snapshot) {
    validateSnapshot(snapshot);

    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv);

    const ciphertext = Buffer.concat([
        cipher.update(snapshot, 'utf8'),
        cipher.final()
    ]);

    return {
        encryption: 'aes-256-gcm',
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        ciphertext: ciphertext.toString('base64')
    };
}

function decryptSnapshot(record) {
    if (
        !record ||
        record.encryption !== 'aes-256-gcm' ||
        typeof record.iv !== 'string' ||
        typeof record.tag !== 'string' ||
        typeof record.ciphertext !== 'string'
    ) {
        throw new Error('Invalid encrypted session record.');
    }

    const iv = Buffer.from(record.iv, 'base64');
    const tag = Buffer.from(record.tag, 'base64');
    const ciphertext = Buffer.from(record.ciphertext, 'base64');

    if (iv.length !== 12 || tag.length !== 16) {
        throw new Error('Invalid session encryption parameters.');
    }

    const decipher = createDecipheriv('aes-256-gcm', encryptionKey(), iv);
    decipher.setAuthTag(tag);

    const snapshot = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final()
    ]).toString('utf8');

    validateSnapshot(snapshot);
    return snapshot;
}

function payloadDocument(document, payloadId) {
    return document.collection(PAYLOAD_COLLECTION).doc(payloadId);
}

async function writePayload(document, payloadId, encrypted) {
    const chunks = [];

    for (
        let offset = 0;
        offset < encrypted.ciphertext.length;
        offset += CHUNK_SIZE
    ) {
        chunks.push(encrypted.ciphertext.slice(offset, offset + CHUNK_SIZE));
    }

    if (!chunks.length || chunks.length > MAX_CHUNKS) {
        throw new Error('Encrypted session has an unsupported chunk count.');
    }

    const collection = payloadDocument(document, payloadId)
        .collection(CHUNK_COLLECTION);

    for (let offset = 0; offset < chunks.length; offset += BATCH_SIZE) {
        const batch = firestore().batch();

        chunks.slice(offset, offset + BATCH_SIZE).forEach((data, index) => {
            const chunkIndex = offset + index;
            const chunkId = String(chunkIndex).padStart(6, '0');

            batch.create(collection.doc(chunkId), {
                index: chunkIndex,
                data
            });
        });

        await batch.commit();
    }

    return chunks.length;
}

async function readPayload(document, payloadId, expectedCount) {
    if (
        typeof payloadId !== 'string' ||
        !Number.isInteger(expectedCount) ||
        expectedCount < 1 ||
        expectedCount > MAX_CHUNKS
    ) {
        throw new Error('Invalid stored session payload metadata.');
    }

    const snapshot = await payloadDocument(document, payloadId)
        .collection(CHUNK_COLLECTION)
        .orderBy('index')
        .get();

    if (snapshot.size !== expectedCount) {
        throw new Error('Stored session payload is incomplete.');
    }

    let ciphertext = '';

    snapshot.docs.forEach((doc, index) => {
        const item = doc.data();

        if (
            item.index !== index ||
            typeof item.data !== 'string'
        ) {
            throw new Error('Stored session chunk validation failed.');
        }

        ciphertext += item.data;
    });

    return ciphertext;
}

async function deletePayload(document, payloadId) {
    if (!payloadId) return;

    try {
        const collection = payloadDocument(document, payloadId)
            .collection(CHUNK_COLLECTION);

        while (true) {
            const snapshot = await collection.limit(BATCH_SIZE).get();
            if (snapshot.empty) break;

            const batch = firestore().batch();
            snapshot.docs.forEach(doc => batch.delete(doc.ref));
            await batch.commit();
        }

        await payloadDocument(document, payloadId).delete();
        return true;
    } catch {
        console.error('[SESSION STORE] Unused payload cleanup failed.');
        return false;
    }
}

async function decryptStoredSession(document, data) {
    if (typeof data.ciphertext === 'string') {
        return decryptSnapshot(data);
    }

    const ciphertext = await readPayload(
        document,
        data.payloadId,
        data.chunkCount
    );

    return decryptSnapshot({
        encryption: data.encryption,
        iv: data.iv,
        tag: data.tag,
        ciphertext
    });
}

function validRevision(value) {
    return typeof value === 'string' && /^[1-9]\d{0,14}$/.test(value);
}

async function createSession(snapshot) {
    validateSnapshot(snapshot);

    const admin = firebaseAdmin();
    const db = firestore();
    const encrypted = encryptSnapshot(snapshot);

    for (let attempt = 0; attempt < 5; attempt++) {
        const locator = randomBytes(16).toString('hex');
        const secret = randomBytes(32).toString('hex');
        const reference = `HM1_${locator.toUpperCase()}_${secret.toUpperCase()}`;
        const document = db.collection(COLLECTION).doc(locator);
        const payloadId = randomBytes(16).toString('hex');

        let chunkCount;

        try {
            chunkCount = await writePayload(document, payloadId, encrypted);

            await document.create({
                encryption: encrypted.encryption,
                iv: encrypted.iv,
                tag: encrypted.tag,
                payloadId,
                chunkCount,
                referenceHash: secretHash(secret),
                status: 'active',
                revision: '1',
                createdAt: admin.firestore.FieldValue.serverTimestamp(),
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            });

            return reference;
        } catch (error) {
            await deletePayload(document, payloadId);

            if (error.code === 6 || error.code === 'already-exists') {
                continue;
            }

            throw error;
        }
    }

    throw new Error('Could not generate a unique session reference.');
}

async function getAuthorizedDocument(reference) {
    const parsed = parseReference(reference);

    if (!parsed) {
        const error = new Error('Invalid session reference.');
        error.status = 400;
        throw error;
    }

    const document = firestore().collection(COLLECTION).doc(parsed.id);
    const snapshot = await document.get();

    if (!snapshot.exists) {
        const error = new Error('Session not found or access denied.');
        error.status = 404;
        throw error;
    }

    const data = snapshot.data();

    if (!verifyReference(parsed, data)) {
        const error = new Error('Session not found or access denied.');
        error.status = 404;
        throw error;
    }

    if (data.status !== 'active') {
        const error = new Error('Session is not active.');
        error.status = 403;
        throw error;
    }

    return { parsed, document, data };
}

async function retrieveSession(reference) {
    const { document, data } = await getAuthorizedDocument(reference);

    const session = await decryptStoredSession(document, data);
    const revision = String(data.revision || '1');

    if (!validRevision(revision)) {
        throw new Error('Stored session revision is invalid.');
    }

    return { session, revision };
}

async function updateSession(reference, snapshot, expectedRevision) {
    validateSnapshot(snapshot);

    if (!validRevision(String(expectedRevision))) {
        const error = new Error('A valid expected revision is required.');
        error.status = 400;
        throw error;
    }

    const { document } = await getAuthorizedDocument(reference);
    const encrypted = encryptSnapshot(snapshot);
    const payloadId = randomBytes(16).toString('hex');

    let chunkCount;

    try {
        chunkCount = await writePayload(document, payloadId, encrypted);

        const admin = firebaseAdmin();
        const db = firestore();
        let oldPayloadId;

        await db.runTransaction(async transaction => {
            const current = await transaction.get(document);

            if (!current.exists) {
                const error = new Error('Session not found.');
                error.status = 404;
                throw error;
            }

            const data = current.data();
            const parsed = parseReference(reference);

            if (
                data.status !== 'active' ||
                !verifyReference(parsed, data)
            ) {
                const error = new Error('Session access denied.');
                error.status = 403;
                throw error;
            }

            const revision = String(data.revision || '1');

            if (revision !== String(expectedRevision)) {
                const error = new Error('Session revision conflict.');
                error.status = 409;
                throw error;
            }

            if (!/^[1-9]\d{0,14}$/.test(revision)) {
                throw new Error('Stored session revision is invalid.');
            }

            oldPayloadId = data.payloadId;

            const nextRevision = (BigInt(revision) + 1n).toString();

            if (!validRevision(nextRevision)) {
                throw new Error('Session revision limit reached.');
            }

            transaction.update(document, {
                encryption: encrypted.encryption,
                iv: encrypted.iv,
                tag: encrypted.tag,
                payloadId,
                chunkCount,
                ciphertext: admin.firestore.FieldValue.delete(),
                revision: nextRevision,
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            });
        });

        if (oldPayloadId && oldPayloadId !== payloadId) {
            await deletePayload(document, oldPayloadId);
        }

        return { revision: (BigInt(expectedRevision) + 1n).toString() };
    } catch (error) {
        await deletePayload(document, payloadId);
        throw error;
    }
}

async function revokeSession(reference) {
    const { document, parsed, data } =
        await getAuthorizedDocument(reference);

    const admin = firebaseAdmin();
    let payloadId = data.payloadId;

    await firestore().runTransaction(async transaction => {
        const current = await transaction.get(document);

        if (!current.exists) {
            const error = new Error('Session access denied.');
            error.status = 403;
            throw error;
        }

        const currentData = current.data();

        if (
            currentData.status !== 'active' ||
            !verifyReference(parsed, currentData)
        ) {
            const error = new Error('Session access denied.');
            error.status = 403;
            throw error;
        }

        payloadId = currentData.payloadId || payloadId;

        transaction.update(document, {
            status: 'revoked',
            encryption: admin.firestore.FieldValue.delete(),
            iv: admin.firestore.FieldValue.delete(),
            tag: admin.firestore.FieldValue.delete(),
            ciphertext: admin.firestore.FieldValue.delete(),
            payloadId: admin.firestore.FieldValue.delete(),
            chunkCount: admin.firestore.FieldValue.delete(),
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        });
    });

    let payloadDeleted = true;

    if (payloadId) {
        payloadDeleted = await deletePayload(document, payloadId);
    }

    return {
        revoked: true,
        payloadDeleted
    };
}

module.exports = {
    createSession,
    retrieveSession,
    updateSession,
    revokeSession,
    parseReference,
    verifyReference,
    validateSnapshot
};
