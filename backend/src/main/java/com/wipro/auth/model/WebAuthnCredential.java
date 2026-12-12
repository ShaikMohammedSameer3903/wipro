package com.wipro.auth.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(
        name = "webauthn_credentials",
        indexes = {
                @Index(name = "idx_webauthn_user_id", columnList = "user_id"),
                @Index(name = "idx_webauthn_cred_id", columnList = "credential_id", unique = true)
        }
)
public class WebAuthnCredential {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "credential_id", nullable = false, unique = true, length = 512)
    private String credentialId;

    @Column(name = "public_key_spki", nullable = false, length = 1024)
    private String publicKeySpki;

    @Column(nullable = false)
    private int algorithm;

    @Column(name = "sign_count", nullable = false)
    private long signCount;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "device_name", length = 100)
    private String deviceName = "Passkey Device";

    public WebAuthnCredential() {
    }

    public WebAuthnCredential(Long userId, String credentialId, String publicKeySpki, int algorithm, long signCount) {
        this.userId = userId;
        this.credentialId = credentialId;
        this.publicKeySpki = publicKeySpki;
        this.algorithm = algorithm;
        this.signCount = signCount;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public Long getUserId() { return userId; }
    public String getCredentialId() { return credentialId; }
    public String getPublicKeySpki() { return publicKeySpki; }
    public int getAlgorithm() { return algorithm; }
    public long getSignCount() { return signCount; }
    public void setSignCount(long signCount) { this.signCount = signCount; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }
    public String getDeviceName() { return deviceName; }
    public void setDeviceName(String deviceName) { this.deviceName = deviceName; }
}
