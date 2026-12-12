import { useState } from 'react';
import { isWebAuthnSupported } from '../utils/webauthn';
import PasswordEyeIcon from './PasswordEyeIcon';

export default function SignInForm({
  isActive,
  status,
  fieldErrors,
  loading,
  loginData,
  emailRef,
  passwordRef,
  onChange,
  onSubmit,
  onSwitchToRegister,
  onForgotPassword,
  onPasskeyLogin,
}) {
  const [showPassword, setShowPassword] = useState(false);
  const webAuthnSupported = isWebAuthnSupported();

  return (
    <div
      className="auth-panel"
      aria-hidden={!isActive}
      inert={!isActive}
    >
      <p className="auth-eyebrow">Welcome Back</p>
      <h1 className="auth-title">Sign In</h1>
      <p className="auth-subtitle">
        Enter your credentials to access your account.
      </p>

      {isActive && status && (
        <div
          role="status"
          className={`status-banner status-banner--${status.type}`}
        >
          {status.message}
          {status.showCreateLink && (
            <button
              type="button"
              className="status-banner__link"
              onClick={onSwitchToRegister}
            >
              Create Account
            </button>
          )}
        </div>
      )}

      <form className="auth-form" onSubmit={onSubmit} noValidate>
        <div className="field">
          <input
            ref={emailRef}
            id="login-email"
            className={`field-input ${isActive && fieldErrors.email ? 'field-input--error' : ''}`}
            type="email"
            autoComplete="email"
            placeholder=" "
            required
            value={loginData.email}
            onChange={(e) => onChange('email', e.target.value)}
          />
          <label className="field-label" htmlFor="login-email">
            Email Address
          </label>
          {isActive && fieldErrors.email && (
            <p className="field-error">{fieldErrors.email}</p>
          )}
        </div>

        <div className="field">
          <input
            ref={passwordRef}
            id="login-password"
            className={`field-input field-input--password ${isActive && fieldErrors.password ? 'field-input--error' : ''}`}
            type={showPassword ? 'text' : 'password'}
            autoComplete="current-password"
            placeholder=" "
            required
            value={loginData.password}
            onChange={(e) => onChange('password', e.target.value)}
          />
          <label className="field-label" htmlFor="login-password">
            Password
          </label>
          <button
            type="button"
            className="field-toggle field-toggle--icon"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
            aria-pressed={showPassword}
          >
            <PasswordEyeIcon visible={showPassword} />
          </button>
          {isActive && fieldErrors.password && (
            <p className="field-error">{fieldErrors.password}</p>
          )}
        </div>

        <div className="forgot-row">
          <button
            type="button"
            className="link-button"
            onClick={onForgotPassword}
          >
            Forgot Password?
          </button>
        </div>

        <button className="btn-primary" type="submit" disabled={loading}>
          {loading ? 'Signing In...' : 'Sign In'}
        </button>

        {webAuthnSupported && onPasskeyLogin && (
          <button
            type="button"
            className="btn-secondary"
            disabled={loading}
            onClick={onPasskeyLogin}
          >
            Sign in with Passkey
          </button>
        )}
      </form>

      <p className="mobile-switch">
        New here?
        <button type="button" onClick={onSwitchToRegister}>
          Create an account
        </button>
      </p>
    </div>
  );
}
