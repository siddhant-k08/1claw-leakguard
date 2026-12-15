import { createHash, randomBytes } from "node:crypto";

export const REDACTION_MARKER = "[REDACTED by 1Claw]";
export const DEFAULT_MIN_WINDOW = 12;
export const PATTERN_MATCH_LABEL = "pattern match";

/**
 * Common API key and private key formats detected even if absent from vault.
 */
const KEY_PATTERNS = [
  /\bocv_[A-Za-z0-9_-]{12,}\b/g,
  /\bsk[-_](?:proj-|ant-api\d*-|svcacct-|live_|test_|live-|test-)?[A-Za-z0-9_-]{14,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b0x[0-9a-fA-F]{64}\b/g,
];

const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{16,}={0,2}/g;

/**
 * Collapse all whitespace while recording each character's original index.
 * @param {string} text
 * @returns {{ compact: string, origIndices: number[] }}
 */
function stripWhitespaceWithMap(text) {
  let compact = "";
  const origIndices = [];
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (
      ch !== " " &&
      ch !== "\n" &&
      ch !== "\r" &&
      ch !== "\t" &&
      ch !== "\f" &&
      ch !== "\v"
    ) {
      compact += ch;
      origIndices.push(i);
    }
  }
  return { compact, origIndices };
}

/**
 * Decode a candidate base64 or base64url string into UTF-8 text if plausible.
 * @param {string} token
 * @returns {string | null}
 */
function tryDecodeBase64(token) {
  if (token.length < 16 || token.length % 4 === 1) {
    return null;
  }
  let normalized = token.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod !== 0) {
    normalized += "=".repeat(4 - mod);
  }
  try {
    const buf = Buffer.from(normalized, "base64");
    if (buf.length < 12) {
      return null;
    }
    const decoded = buf.toString("utf8");
    if (decoded.includes("\uFFFD")) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Merge overlapping or adjacent spans while voting on the most likely secret path.
 * @param {Array<{ start: number, end: number, paths: string[] }>} rawSpans
 * @returns {Array<{ start: number, end: number, path: string }>}
 */
function mergeVaultSpans(rawSpans) {
  if (rawSpans.length === 0) {
    return [];
  }

  const sorted = [...rawSpans].sort((a, b) =>
    a.start !== b.start ? a.start - b.start : a.end - b.end
  );

  const groups = [];
  let current = {
    start: sorted[0].start,
    end: sorted[0].end,
    votes: new Map(),
  };
  for (const p of sorted[0].paths) {
    current.votes.set(p, (current.votes.get(p) || 0) + 1);
  }

  for (let i = 1; i < sorted.length; i += 1) {
    const span = sorted[i];
    if (span.start <= current.end) {
      if (span.end > current.end) {
        current.end = span.end;
      }
      for (const p of span.paths) {
        current.votes.set(p, (current.votes.get(p) || 0) + 1);
      }
    } else {
      groups.push(current);
      current = {
        start: span.start,
        end: span.end,
        votes: new Map(),
      };
      for (const p of span.paths) {
        current.votes.set(p, (current.votes.get(p) || 0) + 1);
      }
    }
  }
  groups.push(current);

  return groups.map((group) => {
    let bestPath = "";
    let bestScore = -1;
    for (const [path, score] of group.votes.entries()) {
      if (score > bestScore || (score === bestScore && path < bestPath)) {
        bestScore = score;
        bestPath = path;
      }
    }
    return { start: group.start, end: group.end, path: bestPath };
  });
}

function overlapsAny(start, end, spans) {
  for (const s of spans) {
    if (start < s.end && end > s.start) {
      return true;
    }
  }
  return false;
}

/**
 * LeakGuard stores only salted SHA-256 hashes of loaded secrets and their
 * sliding windows (minimum 12 chars), dropping plaintext values from memory.
 */
export class LeakGuard {
  /**
   * @param {{ minWindow?: number }} [options]
   */
  constructor(options = {}) {
    const minWindow = options.minWindow ?? DEFAULT_MIN_WINDOW;
    if (!Number.isInteger(minWindow) || minWindow < DEFAULT_MIN_WINDOW) {
      throw new Error(`minWindow must be an integer >= ${DEFAULT_MIN_WINDOW}`);
    }

    this.minWindow = minWindow;
    this.salt = randomBytes(16);

    /** @type {Map<string, string[]>} */
    this.exactHashes = new Map();
    /** @type {Map<string, string[]>} */
    this.windowHashes = new Map();
    /** @type {Set<number>} */
    this.shortLengths = new Set();
    /** @type {Array<{ path: string, length: number }>} */
    this.registeredSecrets = [];
    this.hasSecretWithWhitespace = false;
  }

  /**
   * Compute salted SHA-256 hex digest of a string or Buffer.
   * @param {string | Buffer} input
   * @returns {string}
   */
  hashValue(input) {
    return createHash("sha256").update(this.salt).update(input).digest("hex");
  }

  addToIndex(map, digest, path) {
    const list = map.get(digest);
    if (!list) {
      map.set(digest, [path]);
    } else if (!list.includes(path)) {
      list.push(path);
    }
  }

  /**
   * Register secrets and immediately drop plaintext values.
   * @param {Array<{ path: string, value: string }>} secrets
   */
  loadSecrets(secrets) {
    for (let i = 0; i < secrets.length; i += 1) {
      const entry = secrets[i];
      if (!entry || typeof entry.value !== "string" || entry.value.length === 0) {
        continue;
      }

      const path = entry.path;
      const rawBuf = Buffer.from(entry.value, "utf8");
      const length = entry.value.length;

      // Drop reference on caller-supplied mutable container when possible
      entry.value = "";

      const fullDigest = this.hashValue(rawBuf);
      this.addToIndex(this.exactHashes, fullDigest, path);

      const textVal = rawBuf.toString("utf8");
      if (/\s/.test(textVal)) {
        this.hasSecretWithWhitespace = true;
      }

      if (textVal.length < this.minWindow) {
        this.shortLengths.add(textVal.length);
      } else {
        for (let offset = 0; offset <= textVal.length - this.minWindow; offset += 1) {
          const winDigest = this.hashValue(
            textVal.slice(offset, offset + this.minWindow)
          );
          this.addToIndex(this.windowHashes, winDigest, path);
        }
      }

      rawBuf.fill(0);
      this.registeredSecrets.push({ path, length });
    }
  }

  /**
   * Build a LeakGuard instance directly from an array of { path, value }.
   * @param {Array<{ path: string, value: string }>} secrets
   * @param {{ minWindow?: number }} [options]
   */
  static fromSecrets(secrets, options = {}) {
    const instance = new LeakGuard(options);
    instance.loadSecrets(secrets);
    return instance;
  }

  getStats() {
    return {
      secretCount: this.registeredSecrets.length,
      windowHashCount: this.windowHashes.size,
      exactHashCount: this.exactHashes.size,
      minWindow: this.minWindow,
      paths: this.registeredSecrets.map((s) => s.path),
    };
  }

  /**
   * Find salted SHA-256 matches in a string (both whitespace-collapsed and,
   * when needed, raw text).
   * @param {string} text
   * @returns {Array<{ start: number, end: number, path: string }>}
   */
  findVaultHashSpans(text) {
    /** @type {Array<{ start: number, end: number, paths: string[] }>} */
    const rawSpans = [];

    const { compact, origIndices } = stripWhitespaceWithMap(text);

    if (compact.length >= this.minWindow && this.windowHashes.size > 0) {
      for (let i = 0; i <= compact.length - this.minWindow; i += 1) {
        const digest = this.hashValue(compact.slice(i, i + this.minWindow));
        const paths = this.windowHashes.get(digest);
        if (paths) {
          rawSpans.push({
            start: origIndices[i],
            end: origIndices[i + this.minWindow - 1] + 1,
            paths,
          });
        }
      }
    }

    for (const shortLen of this.shortLengths) {
      if (compact.length >= shortLen) {
        for (let i = 0; i <= compact.length - shortLen; i += 1) {
          const digest = this.hashValue(compact.slice(i, i + shortLen));
          const paths = this.exactHashes.get(digest);
          if (paths) {
            rawSpans.push({
              start: origIndices[i],
              end: origIndices[i + shortLen - 1] + 1,
              paths,
            });
          }
        }
      }
    }

    if (this.hasSecretWithWhitespace && text.length >= this.minWindow) {
      for (let i = 0; i <= text.length - this.minWindow; i += 1) {
        const digest = this.hashValue(text.slice(i, i + this.minWindow));
        const paths = this.windowHashes.get(digest);
        if (paths) {
          rawSpans.push({
            start: i,
            end: i + this.minWindow,
            paths,
          });
        }
      }
    }

    return mergeVaultSpans(rawSpans);
  }

  /**
   * Find pattern matches in text for common key formats.
   * @param {string} text
   * @param {Array<{ start: number, end: number, path: string }>} existingSpans
   * @returns {Array<{ start: number, end: number, path: string }>}
   */
  findPatternSpans(text, existingSpans = []) {
    const matches = [];
    for (const regex of KEY_PATTERNS) {
      regex.lastIndex = 0;
      let match;
      while ((match = regex.exec(text)) !== null) {
        const start = match.index;
        const end = start + match[0].length;
        if (!overlapsAny(start, end, existingSpans) && !overlapsAny(start, end, matches)) {
          matches.push({ start, end, path: PATTERN_MATCH_LABEL });
        }
      }
    }
    return matches;
  }

  /**
   * Scan candidate base64 tokens by decoding and running hash + pattern checks.
   * @param {string} text
   * @param {Array<{ start: number, end: number, path: string }>} existingSpans
   * @returns {Array<{ start: number, end: number, path: string }>}
   */
  findBase64Spans(text, existingSpans = []) {
    const matches = [];
    BASE64_CANDIDATE_RE.lastIndex = 0;
    let match;
    while ((match = BASE64_CANDIDATE_RE.exec(text)) !== null) {
      const start = match.index;
      const end = start + match[0].length;
      if (overlapsAny(start, end, existingSpans)) {
        continue;
      }

      const decoded = tryDecodeBase64(match[0]);
      if (!decoded) {
        continue;
      }

      const vaultSpans = this.findVaultHashSpans(decoded);
      if (vaultSpans.length > 0) {
        matches.push({ start, end, path: vaultSpans[0].path });
        continue;
      }

      const patternSpans = this.findPatternSpans(decoded);
      if (patternSpans.length > 0) {
        matches.push({ start, end, path: PATTERN_MATCH_LABEL });
      }
    }
    return matches;
  }

  /**
   * Scan text for vault secret leaks (exact, partial >= 12 chars, whitespace-split,
   * base64-encoded) and common key format patterns.
   *
   * @param {string} text
   * @returns {{ text: string, redactions: Array<{ path: string, position: number }> }}
   */
  guard(text) {
    if (typeof text !== "string" || text.length === 0) {
      return { text: text ?? "", redactions: [] };
    }

    const vaultSpans = this.findVaultHashSpans(text);
    const base64Spans = this.findBase64Spans(text, vaultSpans);
    const combined = [...vaultSpans, ...base64Spans];
    const patternSpans = this.findPatternSpans(text, combined);

    const allSpans = [...combined, ...patternSpans].sort((a, b) =>
      a.start !== b.start ? a.start - b.start : a.end - b.end
    );

    if (allSpans.length === 0) {
      return { text, redactions: [] };
    }

    let result = "";
    let cursor = 0;
    const redactions = [];

    for (const span of allSpans) {
      if (span.start < cursor) {
        continue;
      }
      result += text.slice(cursor, span.start);
      result += REDACTION_MARKER;
      redactions.push({ path: span.path, position: span.start });
      cursor = span.end;
    }
    result += text.slice(cursor);

    return { text: result, redactions };
  }
}
