import { useCallback, useEffect, useState } from 'react';
import { enrollBiometric, isWebAuthnSupported } from '../utils/webauthn';

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8082/api/auth';

export default function Dashboard({ user, onSignOut }) {
  const [passkeys, setPasskeys] = useState([]);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState(null);
  const [renamingId, setRenamingId] = useState(null);
  const [renameValue, setRenameValue] = useState('');

  const webAuthnSupported = isWebAuthnSupported();

  const loadPasskeys = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/webauthn/credentials`, {
        credentials: 'include',
      });
      if (res.ok) {
        const data = await res.json();
        setPasskeys(Array.isArray(data) ? data : []);
      }
    } catch {
      // Ignore transient load errors
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetch(`${API_BASE}/webauthn/credentials`, {
      credentials: 'include',
    })
      .then((res) => (res.ok ? res.json() : []))
      .then((data) => {
        if (active && Array.isArray(data)) {
          setPasskeys(data);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [user.email]);

  async function handleAddPasskey() {
    if (loading) return;
    setLoading(true);
    setMessage(null);
    try {
      await enrollBiometric(API_BASE, user.email);
      setMessage({ type: 'success', text: 'Passkey added successfully.' });
      await loadPasskeys();
    } catch (err) {
      setMessage({ type: 'error', text: err?.message || 'Unable to add passkey.' });
    } finally {
      setLoading(false);
    }
  }

  async function handleRenameSubmit(id) {
    const trimmed = renameValue.trim();
    if (!trimmed) return;
    setLoading(true);
    setMessage(null);
    try {
      const res = await fetch(
        `${API_BASE}/webauthn/credentials/${id}`,
        {
          method: 'PATCH',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceName: trimmed }),
        }
      );
      if (res.ok) {
        setRenamingId(null);
        setRenameValue('');
        await loadPasskeys();
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleRemovePasskey(id) {
    setLoading(true);
    setMessage(null);
    try {
      const res = await fetch(
        `${API_BASE}/webauthn/credentials/${id}`,
        { method: 'DELETE', credentials: 'include' }
      );
      if (res.ok) {
        setMessage({ type: 'success', text: 'Passkey removed.' });
        await loadPasskeys();
      }
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="auth-shell">
      <section className="dashboard-card">
        <p className="auth-eyebrow">Member Portal</p>
        <h1 className="auth-title">Welcome, {user.username}</h1>
        <p className="auth-subtitle">
          You are signed in to your workspace.
        </p>

        <div className="dashboard-info">
          <div className="dashboard-row">
            <span className="dashboard-label">Name</span>
            <span className="dashboard-value">{user.username}</span>
          </div>
          <div className="dashboard-row">
            <span className="dashboard-label">Email</span>
            <span className="dashboard-value">{user.email}</span>
          </div>
          <div className="dashboard-row">
            <span className="dashboard-label">Biometric Login</span>
            <span className={`status-badge ${passkeys.length > 0 ? 'status-badge--enabled' : 'status-badge--disabled'}`}>
              {passkeys.length > 0 ? 'Enabled' : 'Not enabled'}
            </span>
          </div>
        </div>

        <div className="security-section">
          <h2 className="security-section__title">Security Settings</h2>
          <p className="security-section__desc">
            Manage your account&apos;s sign-in methods and registered devices. Passkeys are optional and can use fingerprint, Face ID, Windows Hello, or your device PIN.
          </p>

          {message && (
            <div role="status" className={`status-banner status-banner--${message.type}`}>
              {message.text}
            </div>
          )}

          {passkeys.length > 0 && (
            <ul className="passkey-list">
              {passkeys.map((pk) => (
                <li key={pk.id} className="passkey-item">
                  {renamingId === pk.id ? (
                    <div className="passkey-rename">
                      <input
                        type="text"
                        className="passkey-rename__input"
                        value={renameValue}
                        onChange={(e) => setRenameValue(e.target.value)}
                        placeholder="Device name"
                      />
                      <button
                        type="button"
                        className="link-button"
                        onClick={() => handleRenameSubmit(pk.id)}
                        disabled={loading}
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        className="link-button"
                        onClick={() => setRenamingId(null)}
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <>
                      <span className="passkey-item__name">{pk.deviceName}</span>
                      <div className="passkey-item__actions">
                        <button
                          type="button"
                          className="link-button"
                          onClick={() => {
                            setRenamingId(pk.id);
                            setRenameValue(pk.deviceName);
                          }}
                        >
                          Rename
                        </button>
                        <button
                          type="button"
                          className="link-button"
                          onClick={() => handleRemovePasskey(pk.id)}
                          disabled={loading}
                        >
                          Remove
                        </button>
                      </div>
                    </>
                  )}
                </li>
              ))}
            </ul>
          )}

          {webAuthnSupported ? (
            <button
              type="button"
              className="btn-secondary"
              disabled={loading}
              onClick={handleAddPasskey}
            >
              {loading ? 'Processing...' : 'Register a New Passkey'}
            </button>
          ) : (
            <p className="security-section__desc">
              Your device or browser doesn&apos;t currently support passkeys. You can always sign in using your email address and password.
            </p>
          )}
          <p className="security-section__note">
            You can always sign in using your email address and password, even if you remove every passkey.
          </p>
        </div>

        <button
          type="button"
          className="btn-primary"
          onClick={onSignOut}
        >
          Sign Out
        </button>
      </section>
    </main>
  );
}
