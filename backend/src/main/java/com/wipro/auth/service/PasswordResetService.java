package com.wipro.auth.service;

import com.wipro.auth.model.PasswordResetOtp;
import com.wipro.auth.model.User;
import com.wipro.auth.repository.PasswordResetOtpRepository;
import com.wipro.auth.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;

/**
 * Manages 6-digit OTP generation, 5-minute expiry validation, and BCrypt password resets.
 */
@Service
public class PasswordResetService {

    private static final Logger log = LoggerFactory.getLogger(PasswordResetService.class);
    public static final long OTP_EXPIRY_MINUTES = 5;
    private static final int MAX_ATTEMPTS = 5;
    private static final int MIN_PASSWORD_LENGTH = 6;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final PasswordResetOtpRepository otpRepository;
    private final BCryptPasswordEncoder passwordEncoder;
    private final EmailService emailService;

    public PasswordResetService(
            UserRepository userRepository,
            PasswordResetOtpRepository otpRepository,
            BCryptPasswordEncoder passwordEncoder,
            EmailService emailService
    ) {
        this.userRepository = userRepository;
        this.otpRepository = otpRepository;
        this.passwordEncoder = passwordEncoder;
        this.emailService = emailService;
    }

    public record ResetResult(HttpStatus status, String message) {
        public boolean isSuccess() {
            return status.is2xxSuccessful();
        }
    }

    @Transactional
    public ResetResult sendResetOtp(String rawEmail) {
        if (rawEmail == null || rawEmail.isBlank()) {
            return new ResetResult(HttpStatus.BAD_REQUEST, "Email address is required.");
        }

        String normalizedEmail = rawEmail.trim().toLowerCase(Locale.ROOT);
        Optional<User> userOpt = userRepository.findByEmail(rawEmail.trim());
        if (userOpt.isEmpty()) {
            return new ResetResult(HttpStatus.NOT_FOUND, "No account found with this email address.");
        }

        if (!emailService.isConfigured()) {
            return new ResetResult(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "Gmail SMTP is not configured. Set MAIL_USERNAME and MAIL_PASSWORD (Gmail App Password) in backend/.env."
            );
        }

        String otp = String.format("%06d", SECURE_RANDOM.nextInt(1_000_000));
        String otpHash = passwordEncoder.encode(otp);
        Instant expiresAt = Instant.now().plus(Duration.ofMinutes(OTP_EXPIRY_MINUTES));

        PasswordResetOtp record = otpRepository.findByEmail(normalizedEmail)
                .orElseGet(() -> new PasswordResetOtp(normalizedEmail, otpHash, expiresAt));
        record.setOtpHash(otpHash);
        record.setExpiresAt(expiresAt);
        record.setVerified(false);
        record.setAttempts(0);
        otpRepository.save(record);

        try {
            emailService.sendPasswordResetOtp(userOpt.get().getEmail(), otp, OTP_EXPIRY_MINUTES);
        } catch (MailException ex) {
            log.error("Failed to send password reset OTP email to {}: {}", userOpt.get().getEmail(), ex.getMessage(), ex);
            otpRepository.delete(record);
            return new ResetResult(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Failed to send OTP email. Verify your Gmail App Password and SMTP settings."
            );
        }

        return new ResetResult(
                HttpStatus.OK,
                "A 6-digit OTP has been sent to your Gmail. It is valid for 5 minutes."
        );
    }

    @Transactional
    public ResetResult verifyOtp(String rawEmail, String rawOtp) {
        ResetValidationResult validation = validateOtpRecord(rawEmail, rawOtp, false);
        if (!validation.valid()) {
            return validation.error();
        }

        PasswordResetOtp record = validation.record();
        record.setVerified(true);
        otpRepository.save(record);

        return new ResetResult(HttpStatus.OK, "OTP verified. You can now create a new password.");
    }

    @Transactional
    public ResetResult resetPassword(String rawEmail, String rawOtp, String newPassword) {
        if (newPassword == null || newPassword.length() < MIN_PASSWORD_LENGTH) {
            return new ResetResult(
                    HttpStatus.BAD_REQUEST,
                    "Password must be at least " + MIN_PASSWORD_LENGTH + " characters."
            );
        }

        ResetValidationResult validation = validateOtpRecord(rawEmail, rawOtp, true);
        if (!validation.valid()) {
            return validation.error();
        }

        Optional<User> userOpt = userRepository.findByEmail(rawEmail.trim());
        if (userOpt.isEmpty()) {
            return new ResetResult(HttpStatus.NOT_FOUND, "Account not found.");
        }

        User user = userOpt.get();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        otpRepository.delete(validation.record());

        return new ResetResult(
                HttpStatus.OK,
                "Password reset successful. Please sign in with your new password."
        );
    }

    private ResetValidationResult validateOtpRecord(String rawEmail, String rawOtp, boolean requireVerified) {
        if (rawEmail == null || rawEmail.isBlank() || rawOtp == null || rawOtp.isBlank()) {
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "Email and 6-digit OTP are required.");
        }

        String trimmedOtp = rawOtp.trim();
        if (!trimmedOtp.matches("\\d{6}")) {
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "Please enter a valid 6-digit numeric OTP.");
        }

        String normalizedEmail = rawEmail.trim().toLowerCase(Locale.ROOT);
        Optional<PasswordResetOtp> recordOpt = otpRepository.findByEmail(normalizedEmail);
        if (recordOpt.isEmpty()) {
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "No active OTP request found. Please request a new OTP.");
        }

        PasswordResetOtp record = recordOpt.get();
        if (Instant.now().isAfter(record.getExpiresAt())) {
            otpRepository.delete(record);
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "OTP has expired (5-minute limit). Please request a new OTP.");
        }

        if (record.getAttempts() >= MAX_ATTEMPTS) {
            otpRepository.delete(record);
            return ResetValidationResult.fail(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "Too many invalid attempts. Please request a new OTP."
            );
        }

        if (!passwordEncoder.matches(trimmedOtp, record.getOtpHash())) {
            record.setAttempts(record.getAttempts() + 1);
            otpRepository.save(record);
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "Invalid OTP. Please check your Gmail and try again.");
        }

        if (requireVerified && !record.isVerified()) {
            return ResetValidationResult.fail(HttpStatus.BAD_REQUEST, "Please verify your OTP before resetting your password.");
        }

        return ResetValidationResult.ok(record);
    }

    private record ResetValidationResult(boolean valid, PasswordResetOtp record, ResetResult error) {
        static ResetValidationResult ok(PasswordResetOtp record) {
            return new ResetValidationResult(true, record, null);
        }

        static ResetValidationResult fail(HttpStatus status, String message) {
            return new ResetValidationResult(false, null, new ResetResult(status, message));
        }
    }
}
