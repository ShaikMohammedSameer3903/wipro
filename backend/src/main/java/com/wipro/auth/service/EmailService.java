package com.wipro.auth.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

/**
 * Sends transactional authentication emails via configured SMTP (Gmail).
 */
@Service
public class EmailService {

    private final JavaMailSender mailSender;

    @Value("${spring.mail.username:}")
    private String mailUsername;

    @Value("${spring.mail.password:}")
    private String mailPassword;

    public EmailService(JavaMailSender mailSender) {
        this.mailSender = mailSender;
    }

    public boolean isConfigured() {
        return mailUsername != null && !mailUsername.isBlank()
                && mailPassword != null && !mailPassword.isBlank();
    }

    public void sendPasswordResetOtp(String toEmail, String otp, long expiryMinutes) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(mailUsername);
        message.setTo(toEmail);
        message.setSubject("Your Password Reset OTP");
        message.setText(
                "Hello,\n\n"
                + "Use the following 6-digit OTP to reset your password:\n\n"
                + otp + "\n\n"
                + "This code will expire in " + expiryMinutes + " minutes.\n"
                + "If you did not request a password reset, please ignore this email.\n"
        );
        mailSender.send(message);
    }
}
