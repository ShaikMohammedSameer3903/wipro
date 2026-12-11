export const PASSWORD_RULES = [
  {
    id: 'length',
    label: '6+ characters',
    test: (pw) => pw.length >= 6,
  },
  {
    id: 'uppercase',
    label: 'Uppercase (A–Z)',
    test: (pw) => /[A-Z]/.test(pw),
  },
  {
    id: 'lowercase',
    label: 'Lowercase (a–z)',
    test: (pw) => /[a-z]/.test(pw),
  },
  {
    id: 'number',
    label: 'Number (0–9)',
    test: (pw) => /[0-9]/.test(pw),
  },
  {
    id: 'special',
    label: 'Special char (@#$%&*!)',
    test: (pw) => /[^A-Za-z0-9\s]/.test(pw),
  },
];

export function evaluatePassword(password = '') {
  const results = PASSWORD_RULES.map((rule) => ({
    ...rule,
    met: rule.test(password),
  }));

  const metCount = results.filter((r) => r.met).length;
  const allMet = metCount === PASSWORD_RULES.length;

  let strength = 'weak';
  let strengthLabel = 'Weak';
  if (allMet) {
    strength = 'strong';
    strengthLabel = 'Strong';
  } else if (metCount >= 3 && password.length >= 6) {
    strength = 'medium';
    strengthLabel = 'Medium';
  }

  return {
    results,
    metCount,
    allMet,
    strength,
    strengthLabel,
  };
}
