package com.wipro.auth.security;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Validates new passwords against the application's strong-password policy.
 */
public final class PasswordValidator {

    public static final int MIN_LENGTH = 6;
    private static final Pattern UPPERCASE = Pattern.compile("[A-Z]");
    private static final Pattern LOWERCASE = Pattern.compile("[a-z]");
    private static final Pattern DIGIT = Pattern.compile("[0-9]");
    private static final Pattern SPECIAL = Pattern.compile("[^A-Za-z0-9\\s]");

    private PasswordValidator() {
    }

    /**
     * Returns a list of human-readable policy violations, or an empty list if valid.
     */
    public static List<String> validate(String password) {
        List<String> errors = new ArrayList<>();
        if (password == null || password.length() < MIN_LENGTH) {
            errors.add("Password must be at least " + MIN_LENGTH + " characters long");
        }
        if (password == null || !UPPERCASE.matcher(password).find()) {
            errors.add("Password must contain at least one uppercase letter (A-Z)");
        }
        if (password == null || !LOWERCASE.matcher(password).find()) {
            errors.add("Password must contain at least one lowercase letter (a-z)");
        }
        if (password == null || !DIGIT.matcher(password).find()) {
            errors.add("Password must contain at least one number (0-9)");
        }
        if (password == null || !SPECIAL.matcher(password).find()) {
            errors.add("Password must contain at least one special character (@, #, $, %, &, *, !, etc.)");
        }
        return errors;
    }

    public static boolean isValid(String password) {
        return validate(password).isEmpty();
    }
}
