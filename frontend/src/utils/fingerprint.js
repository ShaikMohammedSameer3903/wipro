import FingerprintJS from '@fingerprintjs/fingerprintjs';

let fpPromise = null;

function getAgent() {
  if (!fpPromise) {
    fpPromise = FingerprintJS.load();
  }
  return fpPromise;
}

/**
 * Computes a stable browser visitorId using FingerprintJS.
 * Returns null if blocked or unavailable so authentication never breaks.
 */
export async function getVisitorId() {
  try {
    const fp = await getAgent();
    const result = await fp.get();
    return result?.visitorId || null;
  } catch {
    return null;
  }
}
