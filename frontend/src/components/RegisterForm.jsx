import { useState } from 'react';
import { evaluatePassword } from '../utils/passwordValidation';
import PasswordEyeIcon from './PasswordEyeIcon';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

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
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [touched, setTouched] = useState({});
  const [submitted, setSubmitted] = useState(false);

  const passwordEval = evaluatePassword(registerData.password);
  const hasPasswordInput = registerData.password.length > 0;

  const trimmedName = registerData.name.trim();
  const trimmedEmail = registerData.email.trim();

  const liveNameError =
    (touched.name || submitted) && !trimmedName ? 'Full name is required.' : '';
  const liveEmailError =
    (touched.email || submitted) && !trimmedEmail
      ? 'Email address is required.'
      : (touched.email || submitted) && !EMAIL_REGEX.test(trimmedEmail)
        ? 'Please enter a valid email address.'
        : '';
  const livePasswordError =
    (touched.password || submitted) && !registerData.password
      ? 'Password is required.'
      : (touched.password || submitted) && !passwordEval.allMet
        ? 'Password does not meet all security requirements.'
        : '';

  const passwordsMatch =
    registerData.confirmPassword.length > 0 &&
    registerData.password === registerData.confirmPassword;
  const confirmMismatch =
    registerData.confirmPassword.length > 0 &&
    registerData.password !== registerData.confirmPassword;
  const liveConfirmError =
    (touched.confirmPassword || submitted) && !registerData.confirmPassword
      ? 'Please confirm your password.'
      : confirmMismatch
        ? 'Passwords do not match.'
        : '';

  const nameError = (isActive && fieldErrors.name) || liveNameError;
  const emailError = (isActive && fieldErrors.email) || liveEmailError;
  const passwordError = (isActive && fieldErrors.password) || livePasswordError;
  const confirmError = (isActive && fieldErrors.confirmPassword) || liveConfirmError;

  const isFormValid =
    Boolean(trimmedName) &&
    EMAIL_REGEX.test(trimmedEmail) &&
    passwordEval.allMet &&
    passwordsMatch;

  function markTouched(field) {
    setTouched((prev) => (prev[field] ? prev : { ...prev, [field]: true }));
  }

  function handleFormSubmit(e) {
    setSubmitted(true);
    onSubmit(e);
  }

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

      <form className="auth-form" onSubmit={handleFormSubmit} noValidate>
        <div className="field">
          <input
            id="register-name"
            className={`field-input ${nameError ? 'field-input--error' : ''}`}
            type="text"
            autoComplete="name"
            placeholder=" "
            required
            aria-invalid={Boolean(nameError)}
            value={registerData.name}
            onChange={(e) => onChange('name', e.target.value)}
            onBlur={() => markTouched('name')}
          />
          <label className="field-label" htmlFor="register-name">
            Full Name
          </label>
          {nameError && <p className="field-error" role="alert">{nameError}</p>}
        </div>

        <div className="field">
          <input
            id="register-email"
            className={`field-input ${emailError ? 'field-input--error' : ''}`}
            type="email"
            autoComplete="email"
            placeholder=" "
            required
            aria-invalid={Boolean(emailError)}
            value={registerData.email}
            onChange={(e) => onChange('email', e.target.value)}
            onBlur={() => markTouched('email')}
          />
          <label className="field-label" htmlFor="register-email">
            Email Address
          </label>
          {emailError && <p className="field-error" role="alert">{emailError}</p>}
        </div>

        <div className="field">
          <input
            id="register-password"
            className={`field-input field-input--password ${passwordError ? 'field-input--error' : ''}`}
            type={showPassword ? 'text' : 'password'}
            autoComplete="new-password"
            placeholder=" "
            required
            aria-invalid={Boolean(passwordError)}
            value={registerData.password}
            onChange={(e) => onChange('password', e.target.value)}
            onBlur={() => markTouched('password')}
          />
          <label className="field-label" htmlFor="register-password">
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
          {passwordError && (
            <p className="field-error" role="alert">{passwordError}</p>
          )}

          {hasPasswordInput && (
            <div className="password-strength" aria-live="polite">
              <div className="password-strength__header">
                <span className="password-strength__title">Password Strength</span>
                <span className={`password-strength__label password-strength__label--${passwordEval.strength}`}>
                  {passwordEval.strengthLabel}
                </span>
              </div>
              <div className="password-strength__track">
                <div
                  className={`password-strength__fill password-strength__fill--${passwordEval.strength}`}
                />
              </div>
            </div>
          )}

          <ul className="password-rules" aria-label="Password requirements">
            {passwordEval.results.map((rule) => {
              const stateClass = rule.met
                ? 'password-rule--met'
                : submitted
                  ? 'password-rule--invalid'
                  : 'password-rule--unmet';
              const icon = rule.met ? '✓' : submitted ? '✕' : '•';

              return (
                <li key={rule.id} className={`password-rule ${stateClass}`}>
                  <span className="password-rule__icon" aria-hidden="true">
                    {icon}
                  </span>
                  <span>{rule.label}</span>
                </li>
              );
            })}
          </ul>
        </div>

        <div className="field">
          <input
            id="register-confirm-password"
            className={`field-input field-input--password ${confirmError ? 'field-input--error' : passwordsMatch ? 'field-input--success' : ''}`}
            type={showConfirmPassword ? 'text' : 'password'}
            autoComplete="new-password"
            placeholder=" "
            required
            aria-invalid={Boolean(confirmError)}
            value={registerData.confirmPassword}
            onChange={(e) => onChange('confirmPassword', e.target.value)}
            onBlur={() => markTouched('confirmPassword')}
          />
          <label className="field-label" htmlFor="register-confirm-password">
            Confirm Password
          </label>
          <button
            type="button"
            className="field-toggle field-toggle--icon"
            onClick={() => setShowConfirmPassword((prev) => !prev)}
            aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
            aria-pressed={showConfirmPassword}
          >
            <PasswordEyeIcon visible={showConfirmPassword} />
          </button>
          {confirmError && (
            <p className="field-error" role="alert">
              {confirmError}
            </p>
          )}
          {!confirmError && passwordsMatch && (
            <p className="field-success" role="status">
              ✓ Passwords match
            </p>
          )}
        </div>

        <button
          className="btn-primary"
          type="submit"
          disabled={loading || !isFormValid}
        >
          {loading ? (
            <span className="btn-loading">
              <span className="btn-spinner" aria-hidden="true" />
              Creating account...
            </span>
          ) : (
            'Register'
          )}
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
