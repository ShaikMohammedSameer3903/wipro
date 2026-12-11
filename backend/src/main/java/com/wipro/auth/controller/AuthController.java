package com.wipro.auth.controller;

import com.wipro.auth.model.User;
import com.wipro.auth.repository.UserRepository;
import com.wipro.auth.security.PasswordValidator;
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

    public AuthController(
            UserRepository userRepository,
            BCryptPasswordEncoder passwordEncoder,
            PasswordResetService passwordResetService
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordResetService = passwordResetService;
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
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("message", "Account already exists. Please sign in."));
        }

        User user = new User(
                request.username(),
                request.email(),
                passwordEncoder.encode(request.password())
        );
        User saved = userRepository.save(user);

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
        if (request.email() == null || request.email().isBlank()
                || request.password() == null || request.password().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Email and password are required"));
        }

        Optional<User> userOpt = userRepository.findByEmail(request.email());
        if (userOpt.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "Account not found. Please create an account."));
        }

        User user = userOpt.get();
        if (!passwordEncoder.matches(request.password(), user.getPassword())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Incorrect password. Please try again."));
        }

        return ResponseEntity.ok(Map.of(
                "message", "Login successful",
                "username", user.getUsername(),
                "email", user.getEmail()
        ));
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

    private ResponseEntity<Map<String, Object>> toResponse(PasswordResetService.ResetResult result) {
        return ResponseEntity.status(result.status()).body(Map.of("message", result.message()));
    }

    public record RegisterRequest(String username, String email, String password, String confirmPassword) {
    }

    public record LoginRequest(String email, String password) {
    }

    public record ForgotPasswordRequest(String email) {
    }

    public record VerifyOtpRequest(String email, String otp) {
    }

    public record ResetPasswordRequest(String email, String otp, String newPassword) {
    }
}
