package com.wipro.auth.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(
        name = "auth_security_events",
        indexes = {
                @Index(name = "idx_auth_events_user_id", columnList = "user_id"),
                @Index(name = "idx_auth_events_visitor_id", columnList = "visitor_id"),
                @Index(name = "idx_auth_events_created_at", columnList = "created_at")
        }
)
public class AuthSecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id")
    private Long userId;

    @Column(length = 160)
    private String email;

    @Column(name = "visitor_id", length = 128)
    private String visitorId;

    @Column(name = "event_type", nullable = false, length = 32)
    private String eventType;

    @Column(name = "risk_level", nullable = false, length = 16)
    private String riskLevel;

    @Column(length = 256)
    private String details;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public AuthSecurityEvent() {
    }

    public AuthSecurityEvent(Long userId, String email, String visitorId, String eventType, String riskLevel, String details) {
        this.userId = userId;
        this.email = email;
        this.visitorId = visitorId;
        this.eventType = eventType;
        this.riskLevel = riskLevel;
        this.details = details;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public Long getUserId() { return userId; }
    public String getEmail() { return email; }
    public String getVisitorId() { return visitorId; }
    public String getEventType() { return eventType; }
    public String getRiskLevel() { return riskLevel; }
    public String getDetails() { return details; }
    public Instant getCreatedAt() { return createdAt; }
}
