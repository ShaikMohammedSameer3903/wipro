import { isWebAuthnSupported } from '../utils/webauthn';

export default function BiometricVerifyPanel({
  mode,
  email,
  loading,
  error,
  onAuthenticate,
  onCancel,
  onRecovery,
}) {
  const supported = isWebAuthnSupported();
  const isEnroll = mode === 'enroll';

  return (
    <div className="auth-panel biometric-panel">
      <p className="auth-eyebrow">{isEnroll ? 'Device Enrollment' : 'Two-Factor Security'}</p>
      <h1 className="auth-title">Verify Your Identity</h1>
      <p className="auth-subtitle">
        {isEnroll
          ? `Register your device's biometric authenticator (Windows Hello, Touch ID, or fingerprint) for ${email}.`
          : `Confirm your identity using your device's biometric authentication for ${email}.`}
      </p>

      <div className="biometric-icon-wrap" aria-hidden="true">
        <svg
          className={`biometric-icon ${loading ? 'biometric-icon--active' : ''}`}
          width="52"
          height="52"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4" />
          <path d="M14 13.12c0 2.38 0 6.38-1 8.88" />
          <path d="M17.29 21.02c.12-.6.43-2.3.5-3.02" />
          <path d="M2 12a10 10 0 0 1 18-6" />
          <path d="M2 16h.01" />
          <path d="M21.8 16c.2-2 .131-5.354 0-6" />
          <path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2" />
          <path d="M8.65 22c.21-.66.45-1.32.57-2" />
          <path d="M9 6.8a6 6 0 0 1 9 5.2v2" />
        </svg>
      </div>

      {!supported && (
        <div role="status" className="status-banner status-banner--error">
          This browser does not support WebAuthn biometric authentication. Please use a modern browser with Windows Hello, Touch ID, or platform biometrics.
        </div>
      )}

      {error && (
        <div role="alert" className="status-banner status-banner--error">
          {error}
        </div>
      )}

      <button
        type="button"
        className="btn-primary"
        disabled={loading || !supported}
        onClick={onAuthenticate}
      >
        {loading ? (
          <span className="btn-loading">
            <span className="btn-spinner" aria-hidden="true" />
            {isEnroll ? 'Enrolling Device...' : 'Verifying Biometrics...'}
          </span>
        ) : isEnroll ? (
          'Enroll Device Biometric'
        ) : (
          'Authenticate with Device'
        )}
      </button>

      <div className="panel-actions-row panel-actions-row--footer">
        <button type="button" className="link-button" onClick={onRecovery}>
          Authenticator unavailable? Recover account
        </button>
      </div>
      <div className="panel-actions-row">
        <button type="button" className="link-button" onClick={onCancel}>
          Back to Sign In
        </button>
      </div>
    </div>
  );
}
