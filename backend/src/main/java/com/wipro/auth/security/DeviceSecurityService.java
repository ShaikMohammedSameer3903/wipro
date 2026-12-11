package com.wipro.auth.security;

import com.wipro.auth.model.AuthSecurityEvent;
import com.wipro.auth.model.UserDevice;
import com.wipro.auth.repository.AuthSecurityEventRepository;
import com.wipro.auth.repository.UserDeviceRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages per-device (FingerprintJS visitorId) rate limiting, device recognition,
 * risk assessment, and security event auditing.
 */
@Service
public class DeviceSecurityService {

    private static final int MAX_FAILED_ATTEMPTS = 10;
    private static final long WINDOW_SECONDS = 300;
    private static final int MULTI_ACCOUNT_THRESHOLD = 2;

    private record AttemptWindow(int count, Instant windowStart) {
    }

    private final Map<String, AttemptWindow> failedAttempts = new ConcurrentHashMap<>();
    private final UserDeviceRepository userDeviceRepository;
    private final AuthSecurityEventRepository eventRepository;

    public DeviceSecurityService(
            UserDeviceRepository userDeviceRepository,
            AuthSecurityEventRepository eventRepository
    ) {
        this.userDeviceRepository = userDeviceRepository;
        this.eventRepository = eventRepository;
    }

    public boolean isBlocked(String visitorId) {
        if (visitorId == null || visitorId.isBlank()) {
            return false;
        }
        AttemptWindow window = failedAttempts.get(visitorId);
        if (window == null) {
            return false;
        }
        if (Instant.now().isAfter(window.windowStart().plusSeconds(WINDOW_SECONDS))) {
            failedAttempts.remove(visitorId);
            return false;
        }
        return window.count() >= MAX_FAILED_ATTEMPTS;
    }

    public void recordFailure(String visitorId) {
        if (visitorId == null || visitorId.isBlank()) {
            return;
        }
        Instant now = Instant.now();
        failedAttempts.compute(visitorId, (key, existing) -> {
            if (existing == null || now.isAfter(existing.windowStart().plusSeconds(WINDOW_SECONDS))) {
                return new AttemptWindow(1, now);
            }
            return new AttemptWindow(existing.count() + 1, existing.windowStart());
        });
    }

    public void recordSuccess(String visitorId) {
        if (visitorId == null || visitorId.isBlank()) {
            return;
        }
        failedAttempts.remove(visitorId);
    }

    @Transactional
    public void recordRegistration(Long userId, String email, String visitorId, String userAgent) {
        String riskLevel = "LOW";
        String details = "Account registered";

        if (visitorId != null && !visitorId.isBlank()) {
            long existingAccounts = userDeviceRepository.countByVisitorId(visitorId);
            if (existingAccounts >= MULTI_ACCOUNT_THRESHOLD) {
                riskLevel = "MEDIUM";
                details = "Multiple accounts registered from same browser";
            }
            final String deviceRiskLevel = riskLevel;
            UserDevice device = userDeviceRepository.findByUserIdAndVisitorId(userId, visitorId)
                    .orElseGet(() -> new UserDevice(userId, visitorId, truncateUa(userAgent), deviceRiskLevel));
            device.setLastSeenAt(Instant.now());
            device.setRiskStatus(riskLevel);
            userDeviceRepository.save(device);
        }

        eventRepository.save(new AuthSecurityEvent(userId, email, visitorId, "REGISTER", riskLevel, details));
    }

    @Transactional
    public String recordLoginSuccess(Long userId, String email, String visitorId, String userAgent) {
        recordSuccess(visitorId);
        String riskLevel = "LOW";
        String details = "Login from recognized device";

        if (visitorId != null && !visitorId.isBlank()) {
            Optional<UserDevice> existingOpt = userDeviceRepository.findByUserIdAndVisitorId(userId, visitorId);
            if (existingOpt.isEmpty()) {
                riskLevel = "MEDIUM";
                details = "Login from new device";
                UserDevice device = new UserDevice(userId, visitorId, truncateUa(userAgent), riskLevel);
                device.setLastLoginAt(Instant.now());
                userDeviceRepository.save(device);
            } else {
                UserDevice device = existingOpt.get();
                if (device.isRevoked()) {
                    riskLevel = "HIGH";
                    details = "Login from previously revoked device";
                    device.setRevoked(false);
                }
                device.setLastSeenAt(Instant.now());
                device.setLastLoginAt(Instant.now());
                device.setUserAgent(truncateUa(userAgent));
                device.setRiskStatus(riskLevel);
                userDeviceRepository.save(device);
            }
        }

        eventRepository.save(new AuthSecurityEvent(userId, email, visitorId, "LOGIN_SUCCESS", riskLevel, details));
        return riskLevel;
    }

    @Transactional
    public void recordLoginFailure(Long userId, String email, String visitorId, String reason) {
        recordFailure(visitorId);
        String riskLevel = isBlocked(visitorId) ? "HIGH" : "LOW";
        eventRepository.save(new AuthSecurityEvent(userId, email, visitorId, "LOGIN_FAILURE", riskLevel, reason));
    }

    @Transactional
    public void recordEvent(Long userId, String email, String visitorId, String eventType, String riskLevel, String details) {
        eventRepository.save(new AuthSecurityEvent(userId, email, visitorId, eventType, riskLevel, details));
    }

    public List<UserDevice> getUserDevices(Long userId) {
        return userDeviceRepository.findByUserIdOrderByLastSeenAtDesc(userId);
    }

    public List<AuthSecurityEvent> getRecentEvents(Long userId) {
        return eventRepository.findTop20ByUserIdOrderByCreatedAtDesc(userId);
    }

    @Transactional
    public boolean revokeDevice(Long userId, Long deviceId) {
        Optional<UserDevice> deviceOpt = userDeviceRepository.findById(deviceId);
        if (deviceOpt.isEmpty() || !deviceOpt.get().getUserId().equals(userId)) {
            return false;
        }
        UserDevice device = deviceOpt.get();
        device.setRevoked(true);
        device.setRecognized(false);
        device.setRiskStatus("HIGH");
        userDeviceRepository.save(device);
        eventRepository.save(new AuthSecurityEvent(userId, null, device.getVisitorId(), "DEVICE_REVOKED", "MEDIUM", "Device revoked by user"));
        return true;
    }

    private String truncateUa(String ua) {
        if (ua == null) return null;
        return ua.length() > 250 ? ua.substring(0, 250) : ua;
    }
}
