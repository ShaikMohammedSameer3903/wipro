import FingerprintJS from '@fingerprintjs/fingerprintjs';

let fpAgentPromise = null;
let cachedVisitorId = null;

/**
 * Initializes the open-source FingerprintJS agent once.
 * Never throws; returns null if fingerprinting is blocked or unavailable.
 */
export function initializeFingerprint() {
  if (!fpAgentPromise) {
    fpAgentPromise = FingerprintJS.load().catch(() => null);
  }
  return fpAgentPromise;
}

/**
 * Returns the browser visitorId asynchronously, caching it for the session.
 * Returns null if unavailable so authentication flows are never blocked.
 */
export async function getVisitorId() {
  if (cachedVisitorId) {
    return cachedVisitorId;
  }
  try {
    const agent = await initializeFingerprint();
    if (!agent) {
      return null;
    }
    const result = await agent.get();
    cachedVisitorId = result?.visitorId || null;
    return cachedVisitorId;
  } catch {
    return null;
  }
}

/**
 * Alias for getVisitorId() for semantic clarity.
 */
export async function getDeviceIdentifier() {
  return getVisitorId();
}

/**
 * Clears the cached visitorId (e.g., on sign-out).
 */
export function clearFingerprintCache() {
  cachedVisitorId = null;
}
