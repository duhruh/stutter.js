import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  AttributeType,
  Authenticator,
  MessageClass,
  PasswordAlgorithmId,
  StunErrorCode,
  StunMethod,
  computeUserhash,
  createRestCredentialProvider,
  decodeStunMessage,
  deriveLongTermKeyMd5,
  deriveLongTermKeySha256,
  deriveShortTermKey,
  encodeStunMessage,
  getAttribute,
} from '../src/index.js';

describe('Authenticator (RFC 8489 §9)', () => {
  it('verifies short-term credentials with HMAC-SHA1 and HMAC-SHA256', async () => {
    const auth = new Authenticator({
      mode: 'short-term',
      credentials: { alice: 's3cr3t' },
    });

    const missing = decodeStunMessage(
      encodeStunMessage({ method: StunMethod.BINDING, messageClass: MessageClass.REQUEST }),
    );
    assert.deepEqual(await auth.authenticate(missing), {
      ok: false,
      code: StunErrorCode.BAD_REQUEST,
      challengeAttributes: [],
    });

    const key = deriveShortTermKey('s3cr3t');
    const validSha1 = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        attributes: [{ type: AttributeType.USERNAME, value: 'alice' }],
        integrity: { key, algorithm: 'sha1' },
      }),
    );
    const r1 = await auth.authenticate(validSha1);
    assert.equal(r1.ok, true);
    if (r1.ok) {
      assert.equal(r1.username, 'alice');
      assert.equal(r1.responseIntegrity?.[0].algorithm, 'sha1');
    }

    const validSha256 = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        attributes: [{ type: AttributeType.USERNAME, value: 'alice' }],
        integrity: { key, algorithm: 'sha256' },
      }),
    );
    const r2 = await auth.authenticate(validSha256);
    assert.equal(r2.ok, true);
    if (r2.ok) {
      assert.equal(r2.responseIntegrity?.[0].algorithm, 'sha256');
    }

    const badPass = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.BINDING,
        messageClass: MessageClass.REQUEST,
        attributes: [{ type: AttributeType.USERNAME, value: 'alice' }],
        integrity: { key: deriveShortTermKey('wrong'), algorithm: 'sha1' },
      }),
    );
    const r3 = await auth.authenticate(badPass);
    assert.equal(r3.ok, false);
    if (!r3.ok) {
      assert.equal(r3.code, StunErrorCode.UNAUTHORIZED);
    }
  });

  it('challenges, verifies MD5+SHA1, SHA256+HMAC-SHA256, USERHASH, stale nonces, and bid-down protection', async () => {
    let nowMs = 1_700_000_000_000;
    const auth = new Authenticator({
      mode: 'long-term',
      realm: 'example.org',
      credentials: { alice: 'pass1234' },
      nonceSecret: 'nonce-secret',
      nonceLifetime: 60,
      now: () => nowMs,
    });

    // 1. Unauthenticated -> 401 with REALM, NONCE (obMatJos2wAAA...), PASSWORD-ALGORITHMS
    const unauth = decodeStunMessage(
      encodeStunMessage({ method: StunMethod.ALLOCATE, messageClass: MessageClass.REQUEST }),
    );
    const ch = await auth.authenticate(unauth, '127.0.0.1');
    assert.equal(ch.ok, false);
    assert.equal(ch.code, StunErrorCode.UNAUTHORIZED);
    const nonceAttr = ch.challengeAttributes.find(
      (a): a is { type: AttributeType.NONCE; value: string } => a.type === AttributeType.NONCE && !('rawValue' in a),
    );
    assert.ok(nonceAttr);
    const nonce = nonceAttr.value;
    assert.ok(nonce.startsWith('obMatJos2wAAA'));

    // 2. Classic MD5 + HMAC-SHA1
    const md5Key = deriveLongTermKeyMd5('alice', 'example.org', 'pass1234');
    const md5Req = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        attributes: [
          { type: AttributeType.USERNAME, value: 'alice' },
          { type: AttributeType.REALM, value: 'example.org' },
          { type: AttributeType.NONCE, value: nonce },
        ],
        integrity: { key: md5Key, algorithm: 'sha1' },
      }),
    );
    const md5Res = await auth.authenticate(md5Req, '127.0.0.1');
    assert.equal(md5Res.ok, true);

    // 3. Modern SHA-256 + HMAC-SHA256 + USERHASH + PASSWORD-ALGORITHM
    const shaKey = deriveLongTermKeySha256('alice', 'example.org', 'pass1234');
    const userhash = computeUserhash('alice', 'example.org');
    const shaReq = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        attributes: [
          { type: AttributeType.USERHASH, value: userhash },
          { type: AttributeType.REALM, value: 'example.org' },
          { type: AttributeType.NONCE, value: nonce },
          {
            type: AttributeType.PASSWORD_ALGORITHM,
            value: { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
          },
          {
            type: AttributeType.PASSWORD_ALGORITHMS,
            value: [
              { algorithm: PasswordAlgorithmId.SHA256, parameters: Buffer.alloc(0) },
              { algorithm: PasswordAlgorithmId.MD5, parameters: Buffer.alloc(0) },
            ],
          },
        ],
        integrity: { key: shaKey, algorithm: 'sha256' },
      }),
    );
    const shaRes = await auth.authenticate(shaReq, '127.0.0.1');
    assert.equal(shaRes.ok, true);
    if (shaRes.ok) {
      assert.equal(shaRes.username, 'alice');
      assert.equal(shaRes.responseIntegrity?.[0].algorithm, 'sha256');
    }

    // 4. Both USERNAME and USERHASH -> 400 Bad Request
    const bothReq = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        attributes: [
          { type: AttributeType.USERNAME, value: 'alice' },
          { type: AttributeType.USERHASH, value: userhash },
          { type: AttributeType.REALM, value: 'example.org' },
          { type: AttributeType.NONCE, value: nonce },
        ],
        integrity: { key: md5Key, algorithm: 'sha1' },
      }),
    );
    const bothRes = await auth.authenticate(bothReq, '127.0.0.1');
    assert.equal(bothRes.ok, false);
    if (!bothRes.ok) assert.equal(bothRes.code, StunErrorCode.BAD_REQUEST);

    // 5. Tampered echoed PASSWORD-ALGORITHMS (bid-down attempt) -> 400 Bad Request
    const bidDownReq = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        attributes: [
          { type: AttributeType.USERNAME, value: 'alice' },
          { type: AttributeType.REALM, value: 'example.org' },
          { type: AttributeType.NONCE, value: nonce },
          {
            type: AttributeType.PASSWORD_ALGORITHMS,
            value: [{ algorithm: PasswordAlgorithmId.MD5, parameters: Buffer.alloc(0) }],
          },
        ],
        integrity: { key: md5Key, algorithm: 'sha1' },
      }),
    );
    const bidDownRes = await auth.authenticate(bidDownReq, '127.0.0.1');
    assert.equal(bidDownRes.ok, false);
    if (!bidDownRes.ok) assert.equal(bidDownRes.code, StunErrorCode.BAD_REQUEST);

    // 6. Expired nonce -> 438 Stale Nonce with fresh NONCE
    nowMs += 65_000;
    const staleRes = await auth.authenticate(md5Req, '127.0.0.1');
    assert.equal(staleRes.ok, false);
    if (!staleRes.ok) {
      assert.equal(staleRes.code, StunErrorCode.STALE_NONCE);
      const freshNonce = staleRes.challengeAttributes.find((a) => a.type === AttributeType.NONCE);
      assert.ok(freshNonce);
    }
  });

  it('supports TURN REST API shared-secret credentials with expiry', async () => {
    let nowMs = 1_700_000_000_000;
    const secret = 'shared-turn-secret';
    const provider = createRestCredentialProvider(secret, { now: () => nowMs });

    const validUser = '1700000300:alice';
    const expectedPass = crypto.createHmac('sha1', secret).update(validUser).digest('base64');
    assert.equal(await provider(validUser, 'example.org'), expectedPass);

    const expiredUser = '1699999999:alice';
    assert.equal(await provider(expiredUser, 'example.org'), undefined);

    const badFormat = 'not-a-timestamp:alice';
    assert.equal(await provider(badFormat, 'example.org'), undefined);

    // Also verify end-to-end through Authenticator
    const auth = new Authenticator({
      mode: 'long-term',
      realm: 'example.org',
      credentialLookup: provider,
      now: () => nowMs,
    });
    const challenge = auth.buildChallenge('127.0.0.1');
    const nonce = (challenge.find((a) => a.type === AttributeType.NONCE) as { value: string }).value;
    const key = deriveLongTermKeyMd5(validUser, 'example.org', expectedPass);
    const req = decodeStunMessage(
      encodeStunMessage({
        method: StunMethod.ALLOCATE,
        messageClass: MessageClass.REQUEST,
        attributes: [
          { type: AttributeType.USERNAME, value: validUser },
          { type: AttributeType.REALM, value: 'example.org' },
          { type: AttributeType.NONCE, value: nonce },
        ],
        integrity: { key, algorithm: 'sha1' },
      }),
    );
    const res = await auth.authenticate(req, '127.0.0.1');
    assert.equal(res.ok, true);
    assert.equal(getAttribute(req, AttributeType.USERNAME)?.value, validUser);
  });
});
