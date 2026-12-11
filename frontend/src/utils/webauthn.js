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

  const credential = await navigator.credentials.create({ publicKey });
  if (!credential) {
    throw new Error('Biometric enrollment was cancelled.');
  }

  const response = credential.response;
  const publicKeyBuffer = response.getPublicKey?.();
  if (!publicKeyBuffer) {
    throw new Error('Browser did not return a public key for biometric enrollment.');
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
    throw new Error(verifyData.message || 'Biometric enrollment verification failed.');
  }
  return verifyData;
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

  const assertion = await navigator.credentials.get({ publicKey });
  if (!assertion) {
    throw new Error('Biometric verification was cancelled.');
  }

  const response = assertion.response;
  const verifyRes = await fetch(`${apiBase}/webauthn/login/verify`, {
    method: 'POST',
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
    throw new Error(verifyData.message || 'Biometric verification failed.');
  }
  return verifyData;
}
