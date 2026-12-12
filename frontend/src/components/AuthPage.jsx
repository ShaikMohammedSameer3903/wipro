import { useEffect, useRef, useState } from 'react';
import AuthModal from './AuthModal';
import BiometricVerifyPanel from './BiometricVerifyPanel';
import Dashboard from './Dashboard';
import ForgotPasswordForm from './ForgotPasswordForm';
import RegisterForm from './RegisterForm';
import SignInForm from './SignInForm';
import { evaluatePassword } from '../utils/passwordValidation';
import { getVisitorId, initializeFingerprint } from '../utils/fingerprintService';
import { enrollBiometric, verifyBiometric } from '../utils/webauthn';
import './AuthPage.css';

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8082/api/auth';
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SESSION_KEY = 'authUser';

function getStoredUser() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export default function AuthPage() {
  const [user, setUser] = useState(getStoredUser);
  const [mode, setMode] = useState('register');
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState(null);
  const [fieldErrors, setFieldErrors] = useState({});
  const [modalState, setModalState] = useState(null);
  const [biometricState, setBiometricState] = useState({
    active: false,
    mode: 'verify',
    email: '',
    username: '',
    error: '',
  });

  const [loginData, setLoginData] = useState({ email: '', password: '' });
  const [registerData, setRegisterData] = useState({
    name: '',
    email: '',
    password: '',
    confirmPassword: '',
  });
  const [forgotState, setForgotState] = useState({
    active: false,
    step: 'email',
    email: '',
    otp: '',
    expiresAt: null,
    newPassword: '',
    confirmPassword: '',
  });

  const loginEmailRef = useRef(null);
  const loginPasswordRef = useRef(null);

  useEffect(() => {
    initializeFingerprint();
  }, []);

  const isRegister = mode === 'register';
  const isForgot = !isRegister && forgotState.active;

  useEffect(() => {
    if (modalState?.type !== 'register-success') return;

    const timer = setTimeout(() => {
      setModalState(null);
      setMode('login');
      setStatus(null);
      setFieldErrors({});
      setLoginData({ email: modalState.email || '', password: '' });
    }, 2000);

    return () => clearTimeout(timer);
  }, [modalState]);

  function switchMode(nextMode) {
    setMode(nextMode);
    setForgotState((prev) => ({ ...prev, active: false }));
    setStatus(null);
    setFieldErrors({});
  }

  function openForgotPassword() {
    setMode('login');
    setStatus(null);
    setFieldErrors({});
    setForgotState({
      active: true,
      step: 'email',
      email: loginData.email.trim(),
      otp: '',
      expiresAt: null,
      newPassword: '',
      confirmPassword: '',
    });
  }

  function closeForgotPassword(prefillEmail = '') {
    setForgotState({
      active: false,
      step: 'email',
      email: '',
      otp: '',
      expiresAt: null,
      newPassword: '',
      confirmPassword: '',
    });
    setStatus(null);
    setFieldErrors({});
    if (prefillEmail) {
      setLoginData({ email: prefillEmail, password: '' });
    }
  }

  async function handleBiometricAuthenticate() {
    if (loading) return;
    setLoading(true);
    setBiometricState((prev) => ({ ...prev, error: '' }));
    try {
      if (biometricState.mode === 'enroll') {
        await enrollBiometric(API_BASE, biometricState.email);
        setBiometricState({ active: false, mode: 'verify', email: '', username: '', error: '' });
        setMode('login');
        setLoginData({ email: biometricState.email, password: '' });
        setStatus({
          type: 'success',
          message: 'Biometric device enrolled! Please sign in and verify with your device.',
        });
      } else {
        const visitorId = await getVisitorId();
        const data = await verifyBiometric(API_BASE, biometricState.email, visitorId);
        const loggedInUser = {
          username: data.username || biometricState.username,
          email: data.email || biometricState.email,
        };
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(loggedInUser));
        setBiometricState({ active: false, mode: 'verify', email: '', username: '', error: '' });
        setUser(loggedInUser);
      }
    } catch (err) {
      setBiometricState((prev) => ({
        ...prev,
        error: err?.message || 'Biometric verification failed. Please try again.',
      }));
    } finally {
      setLoading(false);
    }
  }

  async function handlePasskeyLogin() {
    if (loading) return;
    const trimmedEmail = loginData.email.trim();
    if (!trimmedEmail || !EMAIL_REGEX.test(trimmedEmail)) {
      setFieldErrors({ email: 'Please enter your registered email address first.' });
      setStatus({
        type: 'error',
        message: 'Enter your email address to sign in with your passkey.',
      });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const visitorId = await getVisitorId();
      const data = await verifyBiometric(API_BASE, trimmedEmail, visitorId);
      const loggedInUser = {
        username: data.username || trimmedEmail,
        email: data.email || trimmedEmail,
      };
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(loggedInUser));
      setUser(loggedInUser);
    } catch (err) {
      setStatus({
        type: 'error',
        message: err?.message || 'Passkey sign-in failed. You can sign in with your password.',
      });
    } finally {
      setLoading(false);
    }
  }

  function handleSignOut() {
    fetch(`${API_BASE}/logout`, { method: 'POST', credentials: 'include' }).catch(() => {});
    sessionStorage.removeItem(SESSION_KEY);
    setUser(null);
    setMode('login');
    setStatus(null);
    setFieldErrors({});
    setLoginData({ email: '', password: '' });
  }

  function validateLogin() {
    const errors = {};
    if (!loginData.email.trim()) {
      errors.email = 'Email address is required.';
    } else if (!EMAIL_REGEX.test(loginData.email.trim())) {
      errors.email = 'Please enter a valid email address.';
    }
    if (!loginData.password) {
      errors.password = 'Password is required.';
    }
    return errors;
  }

  function validateRegister() {
    const errors = {};
    if (!registerData.name.trim()) {
      errors.name = 'Full name is required.';
    }
    if (!registerData.email.trim()) {
      errors.email = 'Email address is required.';
    } else if (!EMAIL_REGEX.test(registerData.email.trim())) {
      errors.email = 'Please enter a valid email address.';
    }
    if (!registerData.password) {
      errors.password = 'Password is required.';
    } else if (!evaluatePassword(registerData.password).allMet) {
      errors.password = 'Password does not meet all security requirements.';
    }
    if (!registerData.confirmPassword) {
      errors.confirmPassword = 'Please confirm your password.';
    } else if (registerData.password !== registerData.confirmPassword) {
      errors.confirmPassword = 'Passwords do not match.';
    }
    return errors;
  }

  async function handleLogin(e) {
    e.preventDefault();
    if (loading) return;

    const errors = validateLogin();
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setStatus({
        type: 'error',
        message: 'Please fix the highlighted fields before signing in.',
      });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const visitorId = await getVisitorId();
      const res = await fetch(`${API_BASE}/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...loginData, visitorId }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 404) {
        setModalState({ type: 'account-not-found' });
        return;
      }
      if (res.status === 401) {
        setModalState({ type: 'incorrect-password' });
        return;
      }
      if (!res.ok) {
        setStatus({
          type: 'error',
          message: data.message || 'Sign in failed. Please try again.',
        });
        return;
      }

      const loggedInUser = {
        username: data.username || loginData.email,
        email: data.email || loginData.email,
      };
      sessionStorage.setItem(SESSION_KEY, JSON.stringify(loggedInUser));
      setUser(loggedInUser);
    } catch {
      setStatus({
        type: 'error',
        message: 'Unable to reach the authentication server.',
      });
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e) {
    e.preventDefault();
    if (loading) return;

    const errors = validateRegister();
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setStatus({
        type: 'error',
        message: 'Please fix the highlighted fields before registering.',
      });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const visitorId = await getVisitorId();
      const res = await fetch(`${API_BASE}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: registerData.name.trim(),
          email: registerData.email.trim(),
          password: registerData.password,
          confirmPassword: registerData.confirmPassword,
          visitorId,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 409) {
        const msg = data.message || 'An account with this email already exists. Please sign in.';
        if (msg.toLowerCase().includes('email')) {
          setMode('login');
          setLoginData({ email: registerData.email.trim(), password: '' });
        }
        setStatus({
          type: 'error',
          message: msg,
        });
        return;
      }
      if (!res.ok) {
        setStatus({
          type: 'error',
          message: data.message || 'Registration failed. Please try again.',
        });
        return;
      }

      const registeredEmail = registerData.email.trim();
      const registeredName = registerData.name.trim();
      setRegisterData({ name: '', email: '', password: '', confirmPassword: '' });
      setFieldErrors({});
      setStatus(null);
      setMode('login');
      setBiometricState({
        active: true,
        mode: 'enroll',
        email: registeredEmail,
        username: registeredName,
        error: '',
      });
    } catch {
      setStatus({
        type: 'error',
        message: 'Unable to reach the authentication server.',
      });
    } finally {
      setLoading(false);
    }
  }

  async function requestResetOtp(emailToUse) {
    const trimmedEmail = emailToUse.trim();
    if (!trimmedEmail) {
      setFieldErrors({ email: 'Email address is required.' });
      setStatus({ type: 'error', message: 'Please enter your registered email address.' });
      return;
    }
    if (!EMAIL_REGEX.test(trimmedEmail)) {
      setFieldErrors({ email: 'Please enter a valid email address.' });
      setStatus({ type: 'error', message: 'Please enter a valid email address.' });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const visitorId = await getVisitorId();
      const res = await fetch(`${API_BASE}/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: trimmedEmail, visitorId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus({
          type: 'error',
          message: data.message || 'Unable to send OTP. Please try again.',
        });
        return;
      }

      const expiresInMs = (data.expiresInSeconds || 300) * 1000;
      setForgotState((prev) => ({
        ...prev,
        step: 'otp',
        email: trimmedEmail,
        otp: '',
        expiresAt: Date.now() + expiresInMs,
      }));
      setStatus({
        type: 'success',
        message: data.message || 'A 6-digit OTP has been sent to your Gmail.',
      });
    } catch {
      setStatus({
        type: 'error',
        message: 'Unable to reach the authentication server.',
      });
    } finally {
      setLoading(false);
    }
  }

  async function handleSendOtp(e) {
    e.preventDefault();
    if (loading) return;
    await requestResetOtp(forgotState.email);
  }

  async function handleVerifyOtp(e) {
    e.preventDefault();
    if (loading) return;

    const trimmedOtp = forgotState.otp.trim();
    if (!/^\d{6}$/.test(trimmedOtp)) {
      setFieldErrors({ otp: 'Please enter the 6-digit numeric OTP.' });
      setStatus({ type: 'error', message: 'Please enter a valid 6-digit OTP.' });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const res = await fetch(`${API_BASE}/verify-otp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: forgotState.email, otp: trimmedOtp }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus({
          type: 'error',
          message: data.message || 'Invalid or expired OTP.',
        });
        return;
      }

      setForgotState((prev) => ({ ...prev, step: 'reset' }));
      setStatus({
        type: 'success',
        message: data.message || 'OTP verified. Create your new password.',
      });
    } catch {
      setStatus({
        type: 'error',
        message: 'Unable to reach the authentication server.',
      });
    } finally {
      setLoading(false);
    }
  }

  async function handleResetPassword(e) {
    e.preventDefault();
    if (loading) return;

    const errors = {};
    if (!forgotState.newPassword) {
      errors.newPassword = 'New password is required.';
    } else if (!evaluatePassword(forgotState.newPassword).allMet) {
      errors.newPassword = 'Password does not meet all security requirements.';
    }
    if (!forgotState.confirmPassword) {
      errors.confirmPassword = 'Please confirm your new password.';
    } else if (forgotState.newPassword !== forgotState.confirmPassword) {
      errors.confirmPassword = 'Passwords do not match.';
    }

    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setStatus({
        type: 'error',
        message: 'Please fix the highlighted fields before resetting your password.',
      });
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setStatus(null);
    try {
      const res = await fetch(`${API_BASE}/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: forgotState.email,
          otp: forgotState.otp.trim(),
          newPassword: forgotState.newPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus({
          type: 'error',
          message: data.message || 'Could not reset password. Please try again.',
        });
        return;
      }

      setModalState({
        type: 'reset-success',
        email: forgotState.email,
      });
    } catch {
      setStatus({
        type: 'error',
        message: 'Unable to reach the authentication server.',
      });
    } finally {
      setLoading(false);
    }
  }

  if (user) {
    return <Dashboard user={user} onSignOut={handleSignOut} />;
  }

  return (
    <main className="auth-shell">
      <section className={`auth-card ${isRegister ? 'is-register' : ''}`}>
        {biometricState.active ? (
          <BiometricVerifyPanel
            mode={biometricState.mode}
            email={biometricState.email}
            loading={loading}
            error={biometricState.error}
            onAuthenticate={handleBiometricAuthenticate}
            onCancel={() => {
              const email = biometricState.email;
              setBiometricState({ active: false, mode: 'verify', email: '', username: '', error: '' });
              setMode('login');
              if (email) {
                setLoginData({ email, password: '' });
              }
              setStatus({
                type: 'success',
                message: 'Your account has been created successfully. Please sign in to continue.',
              });
            }}
            onRecovery={() => {
              const email = biometricState.email;
              setBiometricState({ active: false, mode: 'verify', email: '', username: '', error: '' });
              setLoginData((prev) => ({ ...prev, email }));
              openForgotPassword();
            }}
          />
        ) : isForgot ? (
          <ForgotPasswordForm
            key={forgotState.expiresAt || 'idle'}
            isActive={isForgot}
            step={forgotState.step}
            status={status}
            fieldErrors={fieldErrors}
            loading={loading}
            email={forgotState.email}
            otp={forgotState.otp}
            expiresAt={forgotState.expiresAt}
            newPassword={forgotState.newPassword}
            confirmPassword={forgotState.confirmPassword}
            onEmailChange={(value) => {
              setForgotState((prev) => ({ ...prev, email: value }));
              setFieldErrors((prev) => ({ ...prev, email: undefined }));
            }}
            onOtpChange={(value) => {
              setForgotState((prev) => ({ ...prev, otp: value }));
              setFieldErrors((prev) => ({ ...prev, otp: undefined }));
            }}
            onNewPasswordChange={(value) => {
              setForgotState((prev) => ({ ...prev, newPassword: value }));
              setFieldErrors((prev) => ({ ...prev, newPassword: undefined }));
            }}
            onConfirmPasswordChange={(value) => {
              setForgotState((prev) => ({ ...prev, confirmPassword: value }));
              setFieldErrors((prev) => ({ ...prev, confirmPassword: undefined }));
            }}
            onSendOtp={handleSendOtp}
            onVerifyOtp={handleVerifyOtp}
            onResetPassword={handleResetPassword}
            onResendOtp={() => requestResetOtp(forgotState.email)}
            onChangeEmail={() => {
              setForgotState((prev) => ({
                ...prev,
                step: 'email',
                otp: '',
                expiresAt: null,
              }));
              setStatus(null);
              setFieldErrors({});
            }}
            onBackToSignIn={() => closeForgotPassword()}
          />
        ) : (
          <SignInForm
            isActive={!isRegister}
            status={status}
            fieldErrors={fieldErrors}
            loading={loading}
            loginData={loginData}
            emailRef={loginEmailRef}
            passwordRef={loginPasswordRef}
            onChange={(field, value) => {
              setLoginData((prev) => ({ ...prev, [field]: value }));
              setFieldErrors((prev) => ({ ...prev, [field]: undefined }));
            }}
            onSubmit={handleLogin}
            onSwitchToRegister={() => switchMode('register')}
            onForgotPassword={openForgotPassword}
            onPasskeyLogin={handlePasskeyLogin}
          />
        )}

        <RegisterForm
          isActive={isRegister}
          status={status}
          fieldErrors={fieldErrors}
          loading={loading}
          registerData={registerData}
          onChange={(field, value) => {
            setRegisterData((prev) => ({ ...prev, [field]: value }));
            setFieldErrors((prev) => ({ ...prev, [field]: undefined }));
          }}
          onSubmit={handleRegister}
          onSwitchToLogin={() => switchMode('login')}
        />

        <aside className="curtain" aria-live="polite">
          <div className="curtain-inner">
            <span className="curtain-badge">Member Portal</span>
            {isRegister ? (
              <>
                <h2 className="curtain-title">
                  Already <em>with us?</em>
                </h2>
                <p className="curtain-copy">
                  Sign in with your existing account to pick up right where you
                  left off.
                </p>
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => switchMode('login')}
                >
                  Sign In
                </button>
              </>
            ) : (
              <>
                <h2 className="curtain-title">
                  New <em>around here?</em>
                </h2>
                <p className="curtain-copy">
                  Create your account in moments and unlock your personalized
                  workspace.
                </p>
                <button
                  type="button"
                  className="btn-ghost"
                  onClick={() => switchMode('register')}
                >
                  Create Account
                </button>
              </>
            )}
          </div>
        </aside>
      </section>

      <AuthModal
        isOpen={modalState?.type === 'account-not-found'}
        variant="warning"
        title="Account Not Found"
        message="We couldn't find an account associated with this email address. Please create an account to continue."
        primaryAction={{
          label: 'Create Account',
          onClick: () => {
            setModalState(null);
            switchMode('register');
          },
        }}
        secondaryAction={{
          label: 'Try Again',
          onClick: () => {
            setModalState(null);
            setTimeout(() => loginEmailRef.current?.focus(), 0);
          },
        }}
        onClose={() => {
          setModalState(null);
          setTimeout(() => loginEmailRef.current?.focus(), 0);
        }}
      />

      <AuthModal
        isOpen={modalState?.type === 'incorrect-password'}
        variant="warning"
        title="Incorrect Password"
        message="The password you entered is incorrect. Please try again or reset your password."
        primaryAction={{
          label: 'Try Again',
          onClick: () => {
            setModalState(null);
            setTimeout(() => loginPasswordRef.current?.focus(), 0);
          },
        }}
        secondaryAction={{
          label: 'Forgot Password?',
          onClick: () => {
            setModalState(null);
            openForgotPassword();
          },
        }}
        onClose={() => {
          setModalState(null);
          setTimeout(() => loginPasswordRef.current?.focus(), 0);
        }}
      />

      <AuthModal
        isOpen={modalState?.type === 'reset-success'}
        variant="success"
        title="Password Reset Successful!"
        message="Your password has been updated. Please sign in with your new password."
        primaryAction={{
          label: 'Sign In Now',
          onClick: () => {
            const savedEmail = modalState?.email || '';
            setModalState(null);
            closeForgotPassword(savedEmail);
            setTimeout(() => loginPasswordRef.current?.focus(), 0);
          },
        }}
        onClose={() => {
          const savedEmail = modalState?.email || '';
          setModalState(null);
          closeForgotPassword(savedEmail);
          setTimeout(() => loginPasswordRef.current?.focus(), 0);
        }}
      />

      <AuthModal
        isOpen={modalState?.type === 'register-success'}
        variant="success"
        title="Registration Successful!"
        message="Your account has been created successfully. Please sign in to continue."
        closeOnBackdrop={false}
        onClose={() => {
          const savedEmail = modalState?.email || '';
          setModalState(null);
          setMode('login');
          setStatus(null);
          setFieldErrors({});
          setLoginData({ email: savedEmail, password: '' });
        }}
      />
    </main>
  );
}
