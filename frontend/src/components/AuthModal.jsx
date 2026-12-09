import { useEffect, useRef } from 'react';
import './AuthModal.css';

export default function AuthModal({
  isOpen,
  variant = 'warning',
  title,
  message,
  primaryAction,
  secondaryAction,
  onClose,
  closeOnBackdrop = true,
}) {
  const primaryBtnRef = useRef(null);

  useEffect(() => {
    if (!isOpen) return;

    const handleKeyDown = (e) => {
      if (e.key === 'Escape' && onClose) {
        onClose();
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    if (primaryBtnRef.current) {
      primaryBtnRef.current.focus();
    }

    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = prevOverflow;
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const isSuccess = variant === 'success';

  return (
    <div
      className="auth-modal-backdrop"
      onClick={(e) => {
        if (closeOnBackdrop && e.target === e.currentTarget && onClose) {
          onClose();
        }
      }}
    >
      <div
        className="auth-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="auth-modal-title"
        aria-describedby="auth-modal-desc"
      >
        <div
          className={`auth-modal__icon ${
            isSuccess ? 'auth-modal__icon--success' : 'auth-modal__icon--warning'
          }`}
          aria-hidden="true"
        >
          {isSuccess ? (
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <polyline points="20 6 9 17 4 12" />
            </svg>
          ) : (
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="10" />
              <line x1="12" y1="8" x2="12" y2="12" />
              <line x1="12" y1="16" x2="12.01" y2="16" />
            </svg>
          )}
        </div>

        <h2 id="auth-modal-title" className="auth-modal__title">
          {title}
        </h2>
        <p id="auth-modal-desc" className="auth-modal__message">
          {message}
        </p>

        {(primaryAction || secondaryAction) && (
          <div className="auth-modal__actions">
            {primaryAction && (
              <button
                ref={primaryBtnRef}
                type="button"
                className="auth-modal__btn-primary"
                onClick={primaryAction.onClick}
              >
                {primaryAction.label}
              </button>
            )}
            {secondaryAction && (
              <button
                type="button"
                className="auth-modal__btn-secondary"
                onClick={secondaryAction.onClick}
              >
                {secondaryAction.label}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
