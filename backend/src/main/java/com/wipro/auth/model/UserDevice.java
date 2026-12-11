package com.wipro.auth.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(
        name = "user_devices",
        uniqueConstraints = @UniqueConstraint(columnNames = {"user_id", "visitor_id"}),
        indexes = {
                @Index(name = "idx_user_devices_user_id", columnList = "user_id"),
                @Index(name = "idx_user_devices_visitor_id", columnList = "visitor_id")
        }
)
public class UserDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "visitor_id", nullable = false, length = 128)
    private String visitorId;

    @Column(name = "first_seen_at", nullable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "user_agent", length = 256)
    private String userAgent;

    @Column(nullable = false)
    private boolean recognized = true;

    @Column(name = "risk_status", nullable = false, length = 16)
    private String riskStatus = "LOW";

    @Column(nullable = false)
    private boolean revoked = false;

    public UserDevice() {
    }

    public UserDevice(Long userId, String visitorId, String userAgent, String riskStatus) {
        Instant now = Instant.now();
        this.userId = userId;
        this.visitorId = visitorId;
        this.firstSeenAt = now;
        this.lastSeenAt = now;
        this.userAgent = userAgent;
        this.riskStatus = riskStatus;
    }

    public Long getId() { return id; }
    public Long getUserId() { return userId; }
    public String getVisitorId() { return visitorId; }
    public Instant getFirstSeenAt() { return firstSeenAt; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }
    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }
    public boolean isRecognized() { return recognized; }
    public void setRecognized(boolean recognized) { this.recognized = recognized; }
    public String getRiskStatus() { return riskStatus; }
    public void setRiskStatus(String riskStatus) { this.riskStatus = riskStatus; }
    public boolean isRevoked() { return revoked; }
    public void setRevoked(boolean revoked) { this.revoked = revoked; }
}
