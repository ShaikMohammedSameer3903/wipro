import { useState } from 'react';

export default function RegisterForm({
  isActive,
  status,
  fieldErrors,
  loading,
  registerData,
  onChange,
  onSubmit,
  onSwitchToLogin,
}) {
  const [showPassword, setShowPassword] = useState(false);

  return (
    <div
      className="auth-panel"
      aria-hidden={!isActive}
      inert={!isActive}
    >
      <p className="auth-eyebrow">Get Started</p>
      <h1 className="auth-title">Create Account</h1>
      <p className="auth-subtitle">
        Join with your name and email to get started.
      </p>

      {isActive && status && (
        <div
          role="status"
          className={`status-banner status-banner--${status.type}`}
        >
          {status.message}
        </div>
      )}

      <form className="auth-form" onSubmit={onSubmit} noValidate>
        <div className="field">
          <input
            id="register-name"
            className={`field-input ${isActive && fieldErrors.name ? 'field-input--error' : ''}`}
            type="text"
            autoComplete="name"
            placeholder=" "
            required
            value={registerData.name}
            onChange={(e) => onChange('name', e.target.value)}
          />
          <label className="field-label" htmlFor="register-name">
            Full Name
          </label>
          {isActive && fieldErrors.name && (
            <p className="field-error">{fieldErrors.name}</p>
          )}
        </div>

        <div className="field">
          <input
            id="register-email"
            className={`field-input ${isActive && fieldErrors.email ? 'field-input--error' : ''}`}
            type="email"
            autoComplete="email"
            placeholder=" "
            required
            value={registerData.email}
            onChange={(e) => onChange('email', e.target.value)}
          />
          <label className="field-label" htmlFor="register-email">
            Email Address
          </label>
          {isActive && fieldErrors.email && (
            <p className="field-error">{fieldErrors.email}</p>
          )}
        </div>

        <div className="field">
          <input
            id="register-password"
            className={`field-input field-input--password ${isActive && fieldErrors.password ? 'field-input--error' : ''}`}
            type={showPassword ? 'text' : 'password'}
            autoComplete="new-password"
            placeholder=" "
            required
            value={registerData.password}
            onChange={(e) => onChange('password', e.target.value)}
          />
          <label className="field-label" htmlFor="register-password">
            Password
          </label>
          <button
            type="button"
            className="field-toggle"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? 'Hide password' : 'Show password'}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
          {isActive && fieldErrors.password && (
            <p className="field-error">{fieldErrors.password}</p>
          )}
        </div>

        <button className="btn-primary" type="submit" disabled={loading}>
          {loading ? 'Creating Account...' : 'Register'}
        </button>
      </form>

      <p className="mobile-switch">
        Already have an account?
        <button type="button" onClick={onSwitchToLogin}>
          Sign in
        </button>
      </p>
    </div>
  );
}
