import { useEffect, useState } from 'react';
import { evaluatePassword } from '../utils/passwordValidation';
import PasswordEyeIcon from './PasswordEyeIcon';

function formatCountdown(secondsLeft) {
  const mins = Math.floor(secondsLeft / 60);
  const secs = secondsLeft % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export default function ForgotPasswordForm({
  isActive,
  step,
  status,
  fieldErrors,
  loading,
  email,
  otp,
  expiresAt,
  newPassword,
  confirmPassword,
  onEmailChange,
  onOtpChange,
  onNewPasswordChange,
  onConfirmPasswordChange,
  onSendOtp,
  onVerifyOtp,
  onResetPassword,
  onResendOtp,
  onChangeEmail,
  onBackToSignIn,
}) {
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [resetSubmitted, setResetSubmitted] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const passwordEval = evaluatePassword(newPassword);
  const hasNewPasswordInput = newPassword.length > 0;
  const passwordsMatch =
    confirmPassword.length > 0 && newPassword === confirmPassword;
  const confirmMismatch =
    confirmPassword.length > 0 && newPassword !== confirmPassword;
  const confirmError =
    (isActive && fieldErrors.confirmPassword) ||
    (confirmMismatch ? 'Passwords do not match.' : '');
  const isResetValid = passwordEval.allMet && passwordsMatch;

  useEffect(() => {
    if (!isActive || step !== 'otp' || !expiresAt) {
      return;
    }

    const interval = setInterval(() => {
      setNow(Date.now());
    }, 1000);
    return () => clearInterval(interval);
  }, [isActive, step, expiresAt]);

  const secondsLeft =
    isActive && step === 'otp' && expiresAt
      ? Math.max(0, Math.ceil((expiresAt - now) / 1000))
      : 0;
  const isExpired = step === 'otp' && Boolean(expiresAt) && secondsLeft === 0;

  const stepMeta = {
    email: {
      eyebrow: 'Account Recovery',
      title: 'Forgot Password',
      subtitle: 'Enter your registered email address to receive a 6-digit OTP in Gmail.',
    },
    otp: {
      eyebrow: 'Verify Identity',
      title: 'Enter 6-Digit OTP',
      subtitle: `Enter the 6-digit code sent to ${email}.`,
    },
    reset: {
      eyebrow: 'Almost Done',
      title: 'Create New Password',
      subtitle: 'Set a new password with at least 6 characters for your account.',
    },
  }[step];

  return (
    <div
      className="auth-panel"
      aria-hidden={!isActive}
      inert={!isActive}
    >
      <p className="auth-eyebrow">{stepMeta.eyebrow}</p>
      <h1 className="auth-title">{stepMeta.title}</h1>
      <p className="auth-subtitle">{stepMeta.subtitle}</p>

      {isActive && status && (
        <div
          role="status"
          className={`status-banner status-banner--${status.type}`}
        >
          {status.message}
        </div>
      )}

      {step === 'email' && (
        <form className="auth-form" onSubmit={onSendOtp} noValidate>
          <div className="field">
            <input
              id="forgot-email"
              className={`field-input ${isActive && fieldErrors.email ? 'field-input--error' : ''}`}
              type="email"
              autoComplete="email"
              placeholder=" "
              required
              value={email}
              onChange={(e) => onEmailChange(e.target.value)}
            />
            <label className="field-label" htmlFor="forgot-email">
              Registered Email Address
            </label>
            {isActive && fieldErrors.email && (
              <p className="field-error">{fieldErrors.email}</p>
            )}
          </div>

          <button className="btn-primary" type="submit" disabled={loading}>
            {loading ? 'Sending OTP...' : 'Send 6-Digit OTP'}
          </button>
        </form>
      )}

      {step === 'otp' && (
        <form className="auth-form" onSubmit={onVerifyOtp} noValidate>
          <div className="otp-meta">
            <span className={`otp-timer ${isExpired ? 'otp-timer--expired' : ''}`}>
              {isExpired ? 'OTP expired' : `Expires in ${formatCountdown(secondsLeft)}`}
            </span>
            <button
              type="button"
              className="link-button"
              disabled={loading}
              onClick={onResendOtp}
            >
              Resend OTP
            </button>
          </div>

          <div className="field">
            <input
              id="forgot-otp"
              className={`field-input field-input--otp ${isActive && fieldErrors.otp ? 'field-input--error' : ''}`}
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              placeholder=" "
              required
              value={otp}
              onChange={(e) => onOtpChange(e.target.value.replace(/\D/g, '').slice(0, 6))}
            />
            <label className="field-label" htmlFor="forgot-otp">
              6-Digit OTP
            </label>
            {isActive && fieldErrors.otp && (
              <p className="field-error">{fieldErrors.otp}</p>
            )}
          </div>

          <button
            className="btn-primary"
            type="submit"
            disabled={loading || isExpired}
          >
            {loading ? 'Verifying OTP...' : 'Verify OTP'}
          </button>

          <div className="panel-actions-row">
            <button
              type="button"
              className="link-button"
              onClick={onChangeEmail}
            >
              Change email
            </button>
          </div>
        </form>
      )}

      {step === 'reset' && (
        <form
          className="auth-form"
          onSubmit={(e) => {
            setResetSubmitted(true);
            onResetPassword(e);
          }}
          noValidate
        >
          <div className="field">
            <input
              id="forgot-new-password"
              className={`field-input field-input--password ${isActive && fieldErrors.newPassword ? 'field-input--error' : ''}`}
              type={showNewPassword ? 'text' : 'password'}
              autoComplete="new-password"
              placeholder=" "
              required
              value={newPassword}
              onChange={(e) => onNewPasswordChange(e.target.value)}
            />
            <label className="field-label" htmlFor="forgot-new-password">
              New Password
            </label>
            <button
              type="button"
              className="field-toggle field-toggle--icon"
              onClick={() => setShowNewPassword((prev) => !prev)}
              aria-label={showNewPassword ? 'Hide password' : 'Show password'}
              aria-pressed={showNewPassword}
            >
              <PasswordEyeIcon visible={showNewPassword} />
            </button>
            {isActive && fieldErrors.newPassword && (
              <p className="field-error" role="alert">{fieldErrors.newPassword}</p>
            )}

            {hasNewPasswordInput && (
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
                  : resetSubmitted
                    ? 'password-rule--invalid'
                    : 'password-rule--unmet';
                const icon = rule.met ? '✓' : resetSubmitted ? '✕' : '•';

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
              id="forgot-confirm-password"
              className={`field-input field-input--password ${confirmError ? 'field-input--error' : passwordsMatch ? 'field-input--success' : ''}`}
              type={showConfirmPassword ? 'text' : 'password'}
              autoComplete="new-password"
              placeholder=" "
              required
              value={confirmPassword}
              onChange={(e) => onConfirmPasswordChange(e.target.value)}
            />
            <label className="field-label" htmlFor="forgot-confirm-password">
              Confirm New Password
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
              <p className="field-error" role="alert">{confirmError}</p>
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
            disabled={loading || !isResetValid}
          >
            {loading ? (
              <span className="btn-loading">
                <span className="btn-spinner" aria-hidden="true" />
                Updating Password...
              </span>
            ) : (
              'Reset Password'
            )}
          </button>
        </form>
      )}

      <div className="panel-actions-row panel-actions-row--footer">
        <button type="button" className="link-button" onClick={onBackToSignIn}>
          Back to Sign In
        </button>
      </div>
    </div>
  );
}
