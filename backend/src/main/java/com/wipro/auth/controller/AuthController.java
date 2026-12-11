package com.wipro.auth.controller;

import com.wipro.auth.model.User;
import com.wipro.auth.repository.UserRepository;
import com.wipro.auth.security.DeviceSecurityService;
import com.wipro.auth.security.PasswordValidator;
import com.wipro.auth.security.WebAuthnService;
import jakarta.servlet.http.HttpServletRequest;
import com.wipro.auth.service.PasswordResetService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final BCryptPasswordEncoder passwordEncoder;
    private final PasswordResetService passwordResetService;
    private final DeviceSecurityService deviceSecurityService;
    private final WebAuthnService webAuthnService;

    public AuthController(
            UserRepository userRepository,
            BCryptPasswordEncoder passwordEncoder,
            PasswordResetService passwordResetService,
            DeviceSecurityService deviceSecurityService,
            WebAuthnService webAuthnService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordResetService = passwordResetService;
        this.deviceSecurityService = deviceSecurityService;
        this.webAuthnService = webAuthnService;
    }

    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> register(@RequestBody RegisterRequest request) {
        if (request.username() == null || request.username().isBlank()
                || request.email() == null || request.email().isBlank()
                || request.password() == null || request.password().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Username, email, and password are required"));
        }

        List<String> passwordErrors = PasswordValidator.validate(request.password());
        if (!passwordErrors.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of(
                    "message", passwordErrors.get(0),
                    "errors", passwordErrors
            ));
        }

        if (request.confirmPassword() != null && !request.password().equals(request.confirmPassword())) {
            return ResponseEntity.badRequest().body(Map.of("message", "Passwords do not match"));
        }

        if (userRepository.existsByUsername(request.username())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("message", "Username is already taken"));
        }

        if (userRepository.existsByEmail(request.email())) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("message", "An account with this email already exists. Please sign in."));
        }

        User user = new User(
                request.username(),
                request.email(),
                passwordEncoder.encode(request.password())
        );
        user.setBiometricEnrolled(false);
        user.setAccountStatus("PENDING_BIOMETRIC");
        User saved = userRepository.save(user);
        deviceSecurityService.recordRegistration(saved.getId(), saved.getEmail(), request.visitorId(), null);

        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "message", "User registered successfully",
                "user", Map.of(
                        "id", saved.getId(),
                        "username", saved.getUsername(),
                        "email", saved.getEmail()
                )
        ));
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody LoginRequest request) {
        if (deviceSecurityService.isBlocked(request.visitorId())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("message", "Too many failed attempts from this device. Please try again in a few minutes."));
        }

        if (request.email() == null || request.email().isBlank()
                || request.password() == null || request.password().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Email and password are required"));
        }

        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            deviceSecurityService.recordLoginFailure(null, request.email(), request.visitorId(), "Account not found");
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found. Please create an account."));
        }

        User user = userOpt.get();
        if (!passwordEncoder.matches(request.password(), user.getPassword())) {
            deviceSecurityService.recordLoginFailure(user.getId(), user.getEmail(), request.visitorId(), "Incorrect password");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Incorrect password. Please try again."));
        }

        boolean biometricEnrolled = user.isBiometricEnrolled() && webAuthnService.hasCredentials(user.getId());
        return ResponseEntity.ok(Map.of(
                "message", biometricEnrolled
                        ? "Password verified. Biometric verification required."
                        : "Secure your account by registering your device biometric.",
                "requiresBiometric", true,
                "biometricEnrolled", biometricEnrolled,
                "username", user.getUsername(),
                "email", user.getEmail()
        ));
    }

    @PostMapping("/webauthn/register/options")
    public ResponseEntity<?> webAuthnRegisterOptions(
            @RequestBody WebAuthnEmailRequest request,
            HttpServletRequest httpRequest
    ) {
        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        User user = userOpt.get();
        String rpId = resolveRpId(httpRequest);
        return ResponseEntity.ok(webAuthnService.createRegistrationOptions(
                user.getId(), user.getEmail(), user.getUsername(), rpId
        ));
    }

    @PostMapping("/webauthn/register/verify")
    public ResponseEntity<Map<String, Object>> webAuthnRegisterVerify(
            @RequestBody WebAuthnRegisterVerifyRequest request,
            HttpServletRequest httpRequest
    ) {
        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        User user = userOpt.get();
        try {
            webAuthnService.verifyRegistration(
                    user.getId(),
                    resolveRpId(httpRequest),
                    request.credentialId(),
                    request.clientDataJSON(),
                    request.authenticatorData(),
                    request.publicKeySpki(),
                    request.algorithm()
            );
            user.setBiometricEnrolled(true);
            user.setAccountStatus("ACTIVE");
            userRepository.save(user);
            return ResponseEntity.ok(Map.of("message", "Biometric credential enrolled successfully."));
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(Map.of("message", ex.getMessage()));
        }
    }

    @PostMapping("/webauthn/login/options")
    public ResponseEntity<?> webAuthnLoginOptions(
            @RequestBody WebAuthnEmailRequest request,
            HttpServletRequest httpRequest
    ) {
        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        try {
            return ResponseEntity.ok(webAuthnService.createAuthenticationOptions(
                    userOpt.get().getId(),
                    resolveRpId(httpRequest)
            ));
        } catch (IllegalStateException ex) {
            return ResponseEntity.badRequest().body(Map.of("message", ex.getMessage()));
        }
    }

    @PostMapping("/webauthn/login/verify")
    public ResponseEntity<Map<String, Object>> webAuthnLoginVerify(
            @RequestBody WebAuthnLoginVerifyRequest request,
            HttpServletRequest httpRequest
    ) {
        if (deviceSecurityService.isBlocked(request.visitorId())) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .body(Map.of("message", "Too many failed attempts from this device. Please try again in a few minutes."));
        }
        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        User user = userOpt.get();
        try {
            webAuthnService.verifyAuthentication(
                    user.getId(),
                    resolveRpId(httpRequest),
                    request.credentialId(),
                    request.clientDataJSON(),
                    request.authenticatorData(),
                    request.signature()
            );
            String riskLevel = deviceSecurityService.recordLoginSuccess(
                    user.getId(), user.getEmail(), request.visitorId(), httpRequest.getHeader("User-Agent")
            );
            return ResponseEntity.ok(Map.of(
                    "message", "Biometric verification successful.",
                    "biometricVerified", true,
                    "username", user.getUsername(),
                    "email", user.getEmail(),
                    "riskLevel", riskLevel
            ));
        } catch (IllegalArgumentException ex) {
            deviceSecurityService.recordLoginFailure(user.getId(), user.getEmail(), request.visitorId(), ex.getMessage());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", ex.getMessage()));
        }
    }

    private String resolveRpId(HttpServletRequest request) {
        String serverName = request.getServerName();
        return (serverName == null || serverName.isBlank()) ? "localhost" : serverName;
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<Map<String, Object>> forgotPassword(@RequestBody ForgotPasswordRequest request) {
        PasswordResetService.ResetResult result = passwordResetService.sendResetOtp(request.email());
        return result.isSuccess()
                ? ResponseEntity.ok(Map.of(
                        "message", result.message(),
                        "expiresInSeconds", PasswordResetService.OTP_EXPIRY_MINUTES * 60
                ))
                : ResponseEntity.status(result.status()).body(Map.of("message", result.message()));
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<Map<String, Object>> verifyOtp(@RequestBody VerifyOtpRequest request) {
        return toResponse(passwordResetService.verifyOtp(request.email(), request.otp()));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<Map<String, Object>> resetPassword(@RequestBody ResetPasswordRequest request) {
        return toResponse(passwordResetService.resetPassword(
                request.email(),
                request.otp(),
                request.newPassword()
        ));
    }

    @GetMapping("/devices")
    public ResponseEntity<?> getUserDevices(@RequestParam String email) {
        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        return ResponseEntity.ok(deviceSecurityService.getUserDevices(userOpt.get().getId()));
    }

    @GetMapping("/security-events")
    public ResponseEntity<?> getSecurityEvents(@RequestParam String email) {
        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        return ResponseEntity.ok(deviceSecurityService.getRecentEvents(userOpt.get().getId()));
    }

    @PostMapping("/devices/{deviceId}/revoke")
    public ResponseEntity<Map<String, Object>> revokeDevice(
            @PathVariable Long deviceId,
            @RequestParam String email
    ) {
        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found."));
        }
        boolean revoked = deviceSecurityService.revokeDevice(userOpt.get().getId(), deviceId);
        if (!revoked) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Device not found."));
        }
        return ResponseEntity.ok(Map.of("message", "Device revoked successfully."));
    }

    private ResponseEntity<Map<String, Object>> toResponse(PasswordResetService.ResetResult result) {
        return ResponseEntity.status(result.status()).body(Map.of("message", result.message()));
    }

    public record RegisterRequest(String username, String email, String password, String confirmPassword, String visitorId) {
    }

    public record LoginRequest(String email, String password, String visitorId) {
    }

    public record ForgotPasswordRequest(String email, String visitorId) {
    }

    public record VerifyOtpRequest(String email, String otp, String visitorId) {
    }

    public record ResetPasswordRequest(String email, String otp, String newPassword, String visitorId) {
    }

    public record WebAuthnEmailRequest(String email) {
    }

    public record WebAuthnRegisterVerifyRequest(
            String email,
            String credentialId,
            String clientDataJSON,
            String authenticatorData,
            String publicKeySpki,
            int algorithm
    ) {
    }

    public record WebAuthnLoginVerifyRequest(
            String email,
            String visitorId,
            String credentialId,
            String clientDataJSON,
            String authenticatorData,
            String signature
    ) {
    }
}
