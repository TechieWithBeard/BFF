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

/**
 * Server-side session vault storing AES-256-GCM encrypted OAuth tokens.
 * Supports session rotation on privilege transitions and one-time PKCE transactions.
 * Swap with a RedisSessionStore implementation in multi-replica Kubernetes clusters.
 */
export class EncryptedInMemorySessionStore implements ISessionStore {
  private readonly sessions = new Map<string, StoredSessionRecord>();
  private readonly transactions = new Map<string, OAuthTransaction>();
  private readonly cipher: ITokenCipher;

  constructor(cipher: ITokenCipher) {
    this.cipher = cipher;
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
