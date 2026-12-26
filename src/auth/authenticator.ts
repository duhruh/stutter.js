import crypto from 'node:crypto';
import {
  AttributeType,
  PasswordAlgorithmId,
  SecurityFeature,
  StunErrorCode,
} from '../protocol/constants.js';
import {
  NonceManager,
  computeUserhash,
  deriveLongTermKeyMd5,
  deriveLongTermKeySha256,
  deriveShortTermKey,
  parseNonceSecurityFeatures,
  verifyMessageIntegrity,
} from '../protocol/crypto.js';
import { IntegritySpec, StunMessage, getAttribute } from '../protocol/message.js';
import { PasswordAlgorithmEntry, StunAttribute } from '../protocol/attributes.js';
import { prepareOpaqueString } from '../protocol/stringprep.js';

export type AuthMode = 'none' | 'short-term' | 'long-term';

export type CredentialLookupFn = (
  username: string,
  realm: string,
) => string | undefined | Promise<string | undefined>;

export type UserhashLookupFn = (
  userhash: Buffer,
  realm: string,
) => { username: string; password: string } | undefined | Promise<{ username: string; password: string } | undefined>;

export interface AuthConfig {
  mode: AuthMode;
  /** Realm string used for long-term credentials (required in long-term mode). */
  realm?: string;
  /** Static username -> password map. */
  credentials?: Record<string, string>;
  /** Dynamic credential lookup callback (sync or async). */
  credentialLookup?: CredentialLookupFn;
  /** Custom USERHASH reverse lookup callback for dynamic credential stores. */
  userhashLookup?: UserhashLookupFn;
  /** Secret used to sign stateless nonces (defaults to random 32 bytes). */
  nonceSecret?: Buffer | string;
  /** Nonce validity lifetime in seconds (default: 600). */
  nonceLifetime?: number;
  /** Enable RFC 8489 §9.2.2 PASSWORD-ALGORITHMS negotiation & `obMatJos2` cookie (default: true). */
  enablePasswordAlgorithms?: boolean;
  /** Enable RFC 8489 §14.4 USERHASH username anonymity (default: true). */
  enableUserhash?: boolean;
  /** Advertised password algorithms in preference order (default: [SHA-256, MD5]). */
  passwordAlgorithms?: PasswordAlgorithmId[];
  /** Custom clock function for testing (ms since epoch). */
  now?: () => number;
}

export type AuthResult =
  | {
      ok: true;
      username?: string;
      /** Integrity attribute(s) to attach when signing the response. */
      responseIntegrity?: IntegritySpec[];
      /** Extra attributes to include on success (e.g., none). */
      extraAttributes?: StunAttribute[];
    }
  | {
      ok: false;
      code: StunErrorCode;
      challengeAttributes: StunAttribute[];
    };

export interface RestCredentialProviderOptions {
  /** Reject usernames whose Unix timestamp prefix is in the past (default: true). */
  checkExpiry?: boolean;
  /** Custom clock function returning ms since epoch. */
  now?: () => number;
}

/**
 * Creates a TURN REST API credential lookup function compatible with
 * `draft-uberti-behave-turn-rest-00` (coturn `use-auth-secret` format).
 *
 * Username format: `<expiry-unix-seconds>:<user-id>` (or `<expiry-unix-seconds>`).
 * Password: `base64(HMAC-SHA1(secret, username))`.
 */
export function createRestCredentialProvider(
  secret: string,
  options: RestCredentialProviderOptions = {},
): CredentialLookupFn {
  const checkExpiry = options.checkExpiry ?? true;
  const now = options.now ?? (() => Date.now());
  const keyBuf = Buffer.from(secret, 'utf8');

  return (username: string) => {
    if (checkExpiry) {
      const colonIdx = username.indexOf(':');
      const tsPart = colonIdx >= 0 ? username.slice(0, colonIdx) : username;
      if (!/^\d+$/.test(tsPart)) {
        return undefined;
      }
      const expirySec = Number(tsPart);
      if (Math.floor(now() / 1000) > expirySec) {
        return undefined;
      }
    }
    return crypto.createHmac('sha1', keyBuf).update(username, 'utf8').digest('base64');
  };
}

function algorithmListsEqual(a: PasswordAlgorithmEntry[], b: PasswordAlgorithmEntry[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i].algorithm !== b[i].algorithm) return false;
    if (!a[i].parameters.equals(b[i].parameters)) return false;
  }
  return true;
}

/**
 * Full RFC 8489 §9.1 (short-term) and §9.2 (long-term) STUN/TURN authenticator,
 * supporting MD5/HMAC-SHA1, SHA-256/HMAC-SHA256, USERHASH, PASSWORD-ALGORITHM(S),
 * and `obMatJos2` bid-down prevention cookies.
 */
export class Authenticator {
  readonly mode: AuthMode;
  readonly realm: string;
  readonly enablePasswordAlgorithms: boolean;
  readonly enableUserhash: boolean;
  readonly offeredAlgorithms: PasswordAlgorithmEntry[];
  readonly nonceManager: NonceManager;

  private readonly staticCredentials: Map<string, string>;
  private readonly userhashIndex: Map<string, { username: string; password: string }>;
  private readonly credentialLookup?: CredentialLookupFn;
  private readonly userhashLookup?: UserhashLookupFn;

  constructor(config: AuthConfig) {
    this.mode = config.mode;
    this.realm = config.realm !== undefined ? prepareOpaqueString(config.realm, { allowEmpty: true }) : '';
    this.enablePasswordAlgorithms = config.enablePasswordAlgorithms ?? true;
    this.enableUserhash = config.enableUserhash ?? true;

    const algIds = config.passwordAlgorithms ?? [
      PasswordAlgorithmId.SHA256,
      PasswordAlgorithmId.MD5,
    ];
    this.offeredAlgorithms = algIds.map((algorithm) => ({
      algorithm,
      parameters: Buffer.alloc(0),
    }));

    this.staticCredentials = new Map();
    this.userhashIndex = new Map();

    if (config.credentials) {
      for (const [rawUser, rawPass] of Object.entries(config.credentials)) {
        const preparedUser = prepareOpaqueString(rawUser);
        this.staticCredentials.set(preparedUser, rawPass);
        if (this.mode === 'long-term' && this.realm.length > 0) {
          const hashHex = computeUserhash(preparedUser, this.realm).toString('hex');
          this.userhashIndex.set(hashHex, { username: preparedUser, password: rawPass });
        }
      }
    }

    this.credentialLookup = config.credentialLookup;
    this.userhashLookup = config.userhashLookup;

    const securityFeatures: SecurityFeature[] = [];
    if (this.mode === 'long-term') {
      if (this.enablePasswordAlgorithms) {
        securityFeatures.push(SecurityFeature.PASSWORD_ALGORITHMS);
      }
      if (this.enableUserhash) {
        securityFeatures.push(SecurityFeature.USERNAME_ANONYMITY);
      }
    }

    this.nonceManager = new NonceManager({
      secret: config.nonceSecret,
      lifetimeSeconds: config.nonceLifetime,
      securityFeatures,
      now: config.now,
    });
  }

  /**
   * Builds RFC 8489 §9.2 challenge attributes (REALM, NONCE, and optional PASSWORD-ALGORITHMS).
   */
  buildChallenge(clientIp = ''): StunAttribute[] {
    const attrs: StunAttribute[] = [
      { type: AttributeType.REALM, value: this.realm },
      { type: AttributeType.NONCE, value: this.nonceManager.generate(clientIp) },
    ];
    if (this.enablePasswordAlgorithms) {
      attrs.push({
        type: AttributeType.PASSWORD_ALGORITHMS,
        value: this.offeredAlgorithms.map((e) => ({
          algorithm: e.algorithm,
          parameters: Buffer.from(e.parameters),
        })),
      });
    }
    return attrs;
  }

  /**
   * Authenticates an incoming STUN or TURN request message.
   */
  async authenticate(msg: StunMessage, clientIp = ''): Promise<AuthResult> {
    if (this.mode === 'none') {
      return { ok: true };
    }
    if (this.mode === 'short-term') {
      return this.authenticateShortTerm(msg);
    }
    return this.authenticateLongTerm(msg, clientIp);
  }

  private async lookupPassword(username: string, realm: string): Promise<string | undefined> {
    let preparedUser: string;
    try {
      preparedUser = prepareOpaqueString(username);
    } catch {
      return undefined;
    }
    if (this.staticCredentials.has(preparedUser)) {
      return this.staticCredentials.get(preparedUser);
    }
    if (this.credentialLookup) {
      return this.credentialLookup(preparedUser, realm);
    }
    return undefined;
  }

  private async lookupByUserhash(
    userhash: Buffer,
    realm: string,
  ): Promise<{ username: string; password: string } | undefined> {
    const hex = userhash.toString('hex');
    const cached = this.userhashIndex.get(hex);
    if (cached) {
      return cached;
    }
    if (this.userhashLookup) {
      return this.userhashLookup(userhash, realm);
    }
    return undefined;
  }

  private async authenticateShortTerm(msg: StunMessage): Promise<AuthResult> {
    const usernameAttr = getAttribute(msg, AttributeType.USERNAME);
    const hasMi = msg.messageIntegrityOffset !== undefined && msg.messageIntegrityValue !== undefined;
    const hasMi256 =
      msg.messageIntegritySha256Offset !== undefined &&
      msg.messageIntegritySha256Value !== undefined;

    // RFC 8489 §9.1.2: Missing USERNAME or MI/MI-SHA256 -> 400 Bad Request
    if (!usernameAttr || (!hasMi && !hasMi256)) {
      return { ok: false, code: StunErrorCode.BAD_REQUEST, challengeAttributes: [] };
    }

    const password = await this.lookupPassword(usernameAttr.value, '');
    if (password === undefined) {
      return { ok: false, code: StunErrorCode.UNAUTHORIZED, challengeAttributes: [] };
    }

    let key: Buffer;
    try {
      key = deriveShortTermKey(password);
    } catch {
      return { ok: false, code: StunErrorCode.UNAUTHORIZED, challengeAttributes: [] };
    }

    const responseIntegrity: IntegritySpec[] = [];
    if (hasMi) {
      const valid = verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegrityOffset!,
        msg.messageIntegrityValue!,
        key,
        'sha1',
      );
      if (!valid) {
        return { ok: false, code: StunErrorCode.UNAUTHORIZED, challengeAttributes: [] };
      }
      responseIntegrity.push({ key, algorithm: 'sha1' });
    }
    if (hasMi256) {
      const valid = verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegritySha256Offset!,
        msg.messageIntegritySha256Value!,
        key,
        'sha256',
      );
      if (!valid) {
        return { ok: false, code: StunErrorCode.UNAUTHORIZED, challengeAttributes: [] };
      }
      responseIntegrity.push({ key, algorithm: 'sha256' });
    }

    return {
      ok: true,
      username: usernameAttr.value,
      responseIntegrity,
    };
  }

  private async authenticateLongTerm(msg: StunMessage, clientIp: string): Promise<AuthResult> {
    const hasMi = msg.messageIntegrityOffset !== undefined && msg.messageIntegrityValue !== undefined;
    const hasMi256 =
      msg.messageIntegritySha256Offset !== undefined &&
      msg.messageIntegritySha256Value !== undefined;

    // RFC 8489 §9.2.2: Missing MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256 -> 401 + challenge
    if (!hasMi && !hasMi256) {
      return {
        ok: false,
        code: StunErrorCode.UNAUTHORIZED,
        challengeAttributes: this.buildChallenge(clientIp),
      };
    }

    const usernameAttr = getAttribute(msg, AttributeType.USERNAME);
    const userhashAttr = getAttribute(msg, AttributeType.USERHASH);
    const realmAttr = getAttribute(msg, AttributeType.REALM);
    const nonceAttr = getAttribute(msg, AttributeType.NONCE);

    // Must have REALM, NONCE, and exactly one of USERNAME or USERHASH (RFC 8489 §9.2.2)
    if (!realmAttr || !nonceAttr) {
      return { ok: false, code: StunErrorCode.BAD_REQUEST, challengeAttributes: [] };
    }
    if ((!usernameAttr && !userhashAttr) || (usernameAttr && userhashAttr)) {
      return { ok: false, code: StunErrorCode.BAD_REQUEST, challengeAttributes: [] };
    }

    // Validate NONCE (invalid or expired -> 438 Stale Nonce + fresh challenge)
    const nonceResult = this.nonceManager.validate(nonceAttr.value, clientIp);
    if (!nonceResult.valid) {
      return {
        ok: false,
        code: StunErrorCode.STALE_NONCE,
        challengeAttributes: this.buildChallenge(clientIp),
      };
    }

    // Check REALM matches server realm
    if (realmAttr.value !== this.realm) {
      return {
        ok: false,
        code: StunErrorCode.UNAUTHORIZED,
        challengeAttributes: this.buildChallenge(clientIp),
      };
    }

    // RFC 8489 §9.2.2: Password algorithm negotiation & bid-down detection
    const pwAlgAttr = getAttribute(msg, AttributeType.PASSWORD_ALGORITHM);
    const pwAlgsAttr = getAttribute(msg, AttributeType.PASSWORD_ALGORITHMS);
    const nonceFeatures = parseNonceSecurityFeatures(nonceAttr.value);
    const serverUsesPwAlgs =
      this.enablePasswordAlgorithms &&
      nonceFeatures !== null &&
      nonceFeatures.has(SecurityFeature.PASSWORD_ALGORITHMS);

    let keyAlg: PasswordAlgorithmId = PasswordAlgorithmId.MD5;

    if (pwAlgsAttr) {
      if (!serverUsesPwAlgs || !algorithmListsEqual(pwAlgsAttr.value, this.offeredAlgorithms)) {
        return { ok: false, code: StunErrorCode.BAD_REQUEST, challengeAttributes: [] };
      }
    }

    if (pwAlgAttr) {
      const algId = pwAlgAttr.value.algorithm;
      const supported = this.offeredAlgorithms.some(
        (entry) => entry.algorithm === algId && entry.parameters.equals(pwAlgAttr.value.parameters),
      );
      if (!supported) {
        return { ok: false, code: StunErrorCode.BAD_REQUEST, challengeAttributes: [] };
      }
      keyAlg = algId as PasswordAlgorithmId;
    } else if (serverUsesPwAlgs && hasMi256 && !hasMi) {
      // If client used only MESSAGE-INTEGRITY-SHA256 without explicit PASSWORD-ALGORITHM,
      // check whether SHA-256 key derivation is offered or default to MD5 per RFC 8489 §9.2.2.
      keyAlg = PasswordAlgorithmId.MD5;
    }

    // Lookup user credentials
    let resolvedUsername: string;
    let resolvedPassword: string;

    if (usernameAttr) {
      const pw = await this.lookupPassword(usernameAttr.value, this.realm);
      if (pw === undefined) {
        return {
          ok: false,
          code: StunErrorCode.UNAUTHORIZED,
          challengeAttributes: this.buildChallenge(clientIp),
        };
      }
      resolvedUsername = usernameAttr.value;
      resolvedPassword = pw;
    } else {
      const found = await this.lookupByUserhash(userhashAttr!.value, this.realm);
      if (!found) {
        return {
          ok: false,
          code: StunErrorCode.UNAUTHORIZED,
          challengeAttributes: this.buildChallenge(clientIp),
        };
      }
      resolvedUsername = found.username;
      resolvedPassword = found.password;
    }

    // Derive key using negotiated password algorithm
    let key: Buffer;
    try {
      key =
        keyAlg === PasswordAlgorithmId.SHA256
          ? deriveLongTermKeySha256(resolvedUsername, this.realm, resolvedPassword)
          : deriveLongTermKeyMd5(resolvedUsername, this.realm, resolvedPassword);
    } catch {
      return {
        ok: false,
        code: StunErrorCode.UNAUTHORIZED,
        challengeAttributes: this.buildChallenge(clientIp),
      };
    }

    // Verify all present integrity attributes
    const responseIntegrity: IntegritySpec[] = [];
    if (hasMi) {
      const valid = verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegrityOffset!,
        msg.messageIntegrityValue!,
        key,
        'sha1',
      );
      if (!valid) {
        return {
          ok: false,
          code: StunErrorCode.UNAUTHORIZED,
          challengeAttributes: this.buildChallenge(clientIp),
        };
      }
      responseIntegrity.push({ key, algorithm: 'sha1' });
    }
    if (hasMi256) {
      const valid = verifyMessageIntegrity(
        msg.raw,
        msg.messageIntegritySha256Offset!,
        msg.messageIntegritySha256Value!,
        key,
        'sha256',
      );
      if (!valid) {
        return {
          ok: false,
          code: StunErrorCode.UNAUTHORIZED,
          challengeAttributes: this.buildChallenge(clientIp),
        };
      }
      responseIntegrity.push({ key, algorithm: 'sha256' });
    }

    // RFC 8489 §9.2.2: If both were sent, prefer replying with MESSAGE-INTEGRITY-SHA256
    // (or keep whichever algorithm(s) matched the request).
    return {
      ok: true,
      username: resolvedUsername,
      responseIntegrity,
    };
  }
}
