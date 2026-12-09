export default function Dashboard({ user, onSignOut }) {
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
