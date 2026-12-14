import { randomBytes } from 'node:crypto';
import type {
  AuthSession,
  ISessionStore,
  ITokenCipher,
  OAuthTokens,
  OAuthTransaction,
} from '../contracts/auth.js';

interface StoredSessionRecord {
  readonly sessionId: string;
  readonly user: AuthSession['user'];
  readonly encryptedTokens: string;
  readonly frontendApp: AuthSession['frontendApp'];
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly lastRotatedAt: number;
}

export interface InMemorySessionStoreOptions {
  readonly maxSessions?: number;
  readonly maxTransactions?: number;
  readonly sweepIntervalMs?: number;
}

/**
 * Bounded, TTL-swept server-side session vault storing AES-256-GCM encrypted OAuth tokens.
 * Prevents OOM DoS via expired entry accumulation and supports session rotation.
 */
export class EncryptedInMemorySessionStore implements ISessionStore {
  private readonly sessions = new Map<string, StoredSessionRecord>();
  private readonly transactions = new Map<string, OAuthTransaction>();
  private readonly cipher: ITokenCipher;
  private readonly maxSessions: number;
  private readonly maxTransactions: number;
  private readonly sweepTimer: ReturnType<typeof setInterval>;

  constructor(cipher: ITokenCipher, options?: InMemorySessionStoreOptions) {
    this.cipher = cipher;
    this.maxSessions = options?.maxSessions ?? 10_000;
    this.maxTransactions = options?.maxTransactions ?? 10_000;
    const sweepIntervalMs = options?.sweepIntervalMs ?? 60_000;

    this.sweepTimer = setInterval(() => this.sweepExpired(), sweepIntervalMs);
    this.sweepTimer.unref();
  }

  sweepExpired(now = Date.now()): void {
    for (const [sid, rec] of this.sessions) {
      if (now >= rec.expiresAt) {
        this.sessions.delete(sid);
      }
    }
    for (const [state, tx] of this.transactions) {
      if (now >= tx.expiresAt) {
        this.transactions.delete(state);
      }
    }
  }

  destroy(): void {
    clearInterval(this.sweepTimer);
    this.sessions.clear();
    this.transactions.clear();
  }

  async createSession(
    input: Omit<AuthSession, 'sessionId' | 'createdAt' | 'lastRotatedAt'>
  ): Promise<AuthSession> {
    const now = Date.now();
    if (this.sessions.size >= this.maxSessions) {
      this.sweepExpired(now);
      if (this.sessions.size >= this.maxSessions) {
        // Evict oldest session (FIFO Map insertion order) to bound memory
        const oldestKey = this.sessions.keys().next().value;
        if (oldestKey) this.sessions.delete(oldestKey);
      }
    }

    const sessionId = randomBytes(32).toString('base64url');
    const record: StoredSessionRecord = {
      sessionId,
      user: input.user,
      encryptedTokens: this.cipher.encrypt(JSON.stringify(input.tokens)),
      frontendApp: input.frontendApp,
      createdAt: now,
      expiresAt: input.expiresAt,
      lastRotatedAt: now,
    };
    this.sessions.set(sessionId, record);
    return this.toAuthSession(record);
  }

  async getSession(sessionId: string): Promise<AuthSession | null> {
    const record = this.sessions.get(sessionId);
    if (!record) return null;
    if (Date.now() >= record.expiresAt) {
      this.sessions.delete(sessionId);
      return null;
    }
    return this.toAuthSession(record);
  }

  async updateTokens(sessionId: string, tokens: OAuthTokens): Promise<AuthSession | null> {
    const existing = this.sessions.get(sessionId);
    if (!existing) return null;
    const updated: StoredSessionRecord = {
      ...existing,
      encryptedTokens: this.cipher.encrypt(JSON.stringify(tokens)),
    };
    this.sessions.set(sessionId, updated);
    return this.toAuthSession(updated);
  }

  async rotateSession(sessionId: string): Promise<AuthSession | null> {
    const existing = await this.getSession(sessionId);
    if (!existing) return null;
    this.sessions.delete(sessionId);
    const newSessionId = randomBytes(32).toString('base64url');
    const rotated: StoredSessionRecord = {
      sessionId: newSessionId,
      user: existing.user,
      encryptedTokens: this.cipher.encrypt(JSON.stringify(existing.tokens)),
      frontendApp: existing.frontendApp,
      createdAt: existing.createdAt,
      expiresAt: existing.expiresAt,
      lastRotatedAt: Date.now(),
    };
    this.sessions.set(newSessionId, rotated);
    return this.toAuthSession(rotated);
  }

  async deleteSession(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
  }

  async saveTransaction(tx: OAuthTransaction): Promise<void> {
    const now = Date.now();
    if (this.transactions.size >= this.maxTransactions) {
      this.sweepExpired(now);
      if (this.transactions.size >= this.maxTransactions) {
        const oldestKey = this.transactions.keys().next().value;
        if (oldestKey) this.transactions.delete(oldestKey);
      }
    }
    this.transactions.set(tx.state, tx);
  }

  async consumeTransaction(state: string): Promise<OAuthTransaction | null> {
    const tx = this.transactions.get(state);
    if (!tx) return null;
    this.transactions.delete(state);
    if (Date.now() >= tx.expiresAt) {
      return null;
    }
    return tx;
  }

  private toAuthSession(record: StoredSessionRecord): AuthSession {
    const tokens = JSON.parse(this.cipher.decrypt(record.encryptedTokens)) as OAuthTokens;
    return {
      sessionId: record.sessionId,
      user: record.user,
      tokens,
      frontendApp: record.frontendApp,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      lastRotatedAt: record.lastRotatedAt,
    };
  }
}

/**
 * Minimal Redis/Valkey client contract for horizontal Kubernetes scaling.
 */
export interface IRedisClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  getDel(key: string): Promise<string | null>;
  del(key: string): Promise<void>;
}

/**
 * Production multi-replica session vault backed by Redis/Valkey with AES-256-GCM
 * encrypted tokens and atomic one-time PKCE transaction consumption.
 */
export class RedisSessionStore implements ISessionStore {
  private readonly redis: IRedisClient;
  private readonly cipher: ITokenCipher;
  private readonly keyPrefix: string;

  constructor(redis: IRedisClient, cipher: ITokenCipher, keyPrefix = 'bff:') {
    this.redis = redis;
    this.cipher = cipher;
    this.keyPrefix = keyPrefix;
  }

  async createSession(
    input: Omit<AuthSession, 'sessionId' | 'createdAt' | 'lastRotatedAt'>
  ): Promise<AuthSession> {
    const now = Date.now();
    const sessionId = randomBytes(32).toString('base64url');
    const record: StoredSessionRecord = {
      sessionId,
      user: input.user,
      encryptedTokens: this.cipher.encrypt(JSON.stringify(input.tokens)),
      frontendApp: input.frontendApp,
      createdAt: now,
      expiresAt: input.expiresAt,
      lastRotatedAt: now,
    };
    const ttlSeconds = Math.max(1, Math.ceil((input.expiresAt - now) / 1000));
    await this.redis.set(`${this.keyPrefix}sess:${sessionId}`, JSON.stringify(record), ttlSeconds);
    return { ...input, sessionId, createdAt: now, lastRotatedAt: now };
  }

  async getSession(sessionId: string): Promise<AuthSession | null> {
    const raw = await this.redis.get(`${this.keyPrefix}sess:${sessionId}`);
    if (!raw) return null;
    const record = JSON.parse(raw) as StoredSessionRecord;
    if (Date.now() >= record.expiresAt) {
      await this.redis.del(`${this.keyPrefix}sess:${sessionId}`);
      return null;
    }
    const tokens = JSON.parse(this.cipher.decrypt(record.encryptedTokens)) as OAuthTokens;
    return {
      sessionId: record.sessionId,
      user: record.user,
      tokens,
      frontendApp: record.frontendApp,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      lastRotatedAt: record.lastRotatedAt,
    };
  }

  async updateTokens(sessionId: string, tokens: OAuthTokens): Promise<AuthSession | null> {
    const existing = await this.getSession(sessionId);
    if (!existing) return null;
    const record: StoredSessionRecord = {
      sessionId,
      user: existing.user,
      encryptedTokens: this.cipher.encrypt(JSON.stringify(tokens)),
      frontendApp: existing.frontendApp,
      createdAt: existing.createdAt,
      expiresAt: existing.expiresAt,
      lastRotatedAt: existing.lastRotatedAt,
    };
    const ttlSeconds = Math.max(1, Math.ceil((existing.expiresAt - Date.now()) / 1000));
    await this.redis.set(`${this.keyPrefix}sess:${sessionId}`, JSON.stringify(record), ttlSeconds);
    return { ...existing, tokens };
  }

  async rotateSession(sessionId: string): Promise<AuthSession | null> {
    const existing = await this.getSession(sessionId);
    if (!existing) return null;
    await this.redis.del(`${this.keyPrefix}sess:${sessionId}`);
    return this.createSession({
      user: existing.user,
      tokens: existing.tokens,
      frontendApp: existing.frontendApp,
      expiresAt: existing.expiresAt,
    });
  }

  async deleteSession(sessionId: string): Promise<void> {
    await this.redis.del(`${this.keyPrefix}sess:${sessionId}`);
  }

  async saveTransaction(tx: OAuthTransaction): Promise<void> {
    const ttlSeconds = Math.max(1, Math.ceil((tx.expiresAt - Date.now()) / 1000));
    await this.redis.set(`${this.keyPrefix}tx:${tx.state}`, JSON.stringify(tx), ttlSeconds);
  }

  async consumeTransaction(state: string): Promise<OAuthTransaction | null> {
    const raw = await this.redis.getDel(`${this.keyPrefix}tx:${state}`);
    if (!raw) return null;
    const tx = JSON.parse(raw) as OAuthTransaction;
    return Date.now() >= tx.expiresAt ? null : tx;
  }
}
