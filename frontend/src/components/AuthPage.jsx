import { useEffect, useRef, useState } from 'react';
import AuthModal from './AuthModal';
import Dashboard from './Dashboard';
import RegisterForm from './RegisterForm';
import SignInForm from './SignInForm';
import './AuthPage.css';

const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080/api/auth';
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 6;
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

  const [loginData, setLoginData] = useState({ email: '', password: '' });
  const [registerData, setRegisterData] = useState({
    name: '',
    email: '',
    password: '',
  });

  const loginEmailRef = useRef(null);
  const loginPasswordRef = useRef(null);

  const isRegister = mode === 'register';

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
    setStatus(null);
    setFieldErrors({});
  }

  function handleSignOut() {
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
    } else if (loginData.password.length < MIN_PASSWORD_LENGTH) {
      errors.password = `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`;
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
    } else if (registerData.password.length < MIN_PASSWORD_LENGTH) {
      errors.password = `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`;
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
      const res = await fetch(`${API_BASE}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(loginData),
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
      const res = await fetch(`${API_BASE}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: registerData.name,
          email: registerData.email,
          password: registerData.password,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 409) {
        setStatus({
          type: 'error',
          message: data.message || 'Account already exists. Please sign in.',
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

      setModalState({
        type: 'register-success',
        email: registerData.email,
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
        />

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
        message="The password you entered is incorrect. Please try again."
        primaryAction={{
          label: 'Try Again',
          onClick: () => {
            setModalState(null);
            setTimeout(() => loginPasswordRef.current?.focus(), 0);
          },
        }}
        onClose={() => {
          setModalState(null);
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
