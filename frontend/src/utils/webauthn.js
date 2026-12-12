function base64UrlToUint8Array(base64Url) {
  const padding = '='.repeat((4 - (base64Url.length % 4)) % 4);
  const base64 = (base64Url + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

function arrayBufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function formatWebAuthnError(err) {
  if (!err) {
    return "We couldn't complete the request. Please try again.";
  }
  const name = err.name || '';
  const msg = (err.message || '').toLowerCase();

  if (name === 'NotAllowedError' || name === 'AbortError' || msg.includes('cancelled')) {
    return "Biometric setup was cancelled. You can enable it whenever you're ready.";
  }
  if (name === 'TimeoutError' || msg.includes('timed out')) {
    return 'The request took too long. Please try again.';
  }
  if (name === 'NotSupportedError' || msg.includes('not supported')) {
    return "Your device or browser doesn't currently support passkeys.";
  }
  if (name === 'InvalidStateError' || msg.includes('already registered')) {
    return 'This passkey is already registered.';
  }
  if (err instanceof TypeError && msg.includes('fetch')) {
    return "We couldn't connect to the server. Please check your connection and try again.";
  }
  return err.message && !err.message.includes('w3.org')
    ? err.message
    : "We couldn't complete the request. Please try again.";
}

export function isWebAuthnSupported() {
  return (
    typeof window !== 'undefined' &&
    Boolean(window.PublicKeyCredential) &&
    typeof navigator?.credentials?.create === 'function' &&
    typeof navigator?.credentials?.get === 'function'
  );
}

export async function enrollBiometric(apiBase, email) {
  if (!isWebAuthnSupported()) {
    throw new Error('Biometric authentication (WebAuthn) is not supported in this browser.');
  }

  const optRes = await fetch(`${apiBase}/webauthn/register/options`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  });
  const options = await optRes.json().catch(() => ({}));
  if (!optRes.ok) {
    throw new Error(options.message || 'Unable to start biometric enrollment.');
  }

  const publicKey = {
    ...options,
    challenge: base64UrlToUint8Array(options.challenge),
    user: {
      ...options.user,
      id: base64UrlToUint8Array(options.user.id),
    },
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({
      ...c,
      id: base64UrlToUint8Array(c.id),
    })),
  };

  try {
    const credential = await navigator.credentials.create({ publicKey });
    if (!credential) {
      throw new Error('Biometric setup was cancelled.');
    }

    const response = credential.response;
    const publicKeyBuffer = response.getPublicKey?.();
    if (!publicKeyBuffer) {
      throw new Error("Your device or browser doesn't currently support passkeys.");
    }

    const verifyRes = await fetch(`${apiBase}/webauthn/register/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        credentialId: arrayBufferToBase64Url(credential.rawId),
        clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
        authenticatorData: arrayBufferToBase64Url(response.getAuthenticatorData()),
        publicKeySpki: arrayBufferToBase64Url(publicKeyBuffer),
        algorithm: response.getPublicKeyAlgorithm(),
      }),
    });
    const verifyData = await verifyRes.json().catch(() => ({}));
    if (!verifyRes.ok) {
      throw new Error(verifyData.message || "We couldn't complete the request. Please try again.");
    }
    return verifyData;
  } catch (err) {
    throw new Error(formatWebAuthnError(err), { cause: err });
  }
}

export async function verifyBiometric(apiBase, email, visitorId) {
  if (!isWebAuthnSupported()) {
    throw new Error('Biometric authentication (WebAuthn) is not supported in this browser.');
  }

  const optRes = await fetch(`${apiBase}/webauthn/login/options`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email }),
  });
  const options = await optRes.json().catch(() => ({}));
  if (!optRes.ok) {
    throw new Error(options.message || 'Unable to start biometric verification.');
  }

  const publicKey = {
    ...options,
    challenge: base64UrlToUint8Array(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((c) => ({
      ...c,
      id: base64UrlToUint8Array(c.id),
    })),
  };

  try {
    const assertion = await navigator.credentials.get({ publicKey });
    if (!assertion) {
      throw new Error('Biometric verification was cancelled.');
    }

    const response = assertion.response;
    const verifyRes = await fetch(`${apiBase}/webauthn/login/verify`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email,
        visitorId,
        credentialId: arrayBufferToBase64Url(assertion.rawId),
        clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
        authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
        signature: arrayBufferToBase64Url(response.signature),
      }),
    });
    const verifyData = await verifyRes.json().catch(() => ({}));
    if (!verifyRes.ok) {
      throw new Error(verifyData.message || "We couldn't complete the request. Please try again.");
    }
    return verifyData;
  } catch (err) {
    throw new Error(formatWebAuthnError(err), { cause: err });
  }
}
