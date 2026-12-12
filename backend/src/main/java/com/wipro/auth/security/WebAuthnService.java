package com.wipro.auth.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wipro.auth.model.WebAuthnCredential;
import com.wipro.auth.repository.WebAuthnCredentialRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side WebAuthn (FIDO2) challenge generation and cryptographic assertion verification.
 */
@Service
public class WebAuthnService {

    private static final long CHALLENGE_TTL_SECONDS = 120;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private record ChallengeEntry(Long userId, String flow, Instant expiresAt) {
    }

    private final Map<String, ChallengeEntry> challenges = new ConcurrentHashMap<>();
    private final WebAuthnCredentialRepository credentialRepository;

    public WebAuthnService(WebAuthnCredentialRepository credentialRepository) {
        this.credentialRepository = credentialRepository;
    }

    public boolean hasCredentials(Long userId) {
        return credentialRepository.existsByUserId(userId);
    }

    public Map<String, Object> createRegistrationOptions(Long userId, String email, String username, String rpId) {
        String challenge = generateChallenge(userId, "register");
        String userIdB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(String.valueOf(userId).getBytes(StandardCharsets.UTF_8));

        List<Map<String, Object>> excludeCredentials = credentialRepository.findByUserId(userId).stream()
                .map(c -> Map.<String, Object>of("type", "public-key", "id", c.getCredentialId()))
                .toList();

        return Map.of(
                "challenge", challenge,
                "rp", Map.of("name", "Auth Portal", "id", rpId),
                "user", Map.of("id", userIdB64, "name", email, "displayName", username),
                "pubKeyCredParams", List.of(
                        Map.of("type", "public-key", "alg", -7),
                        Map.of("type", "public-key", "alg", -257)
                ),
                "timeout", 60000,
                "attestation", "none",
                "authenticatorSelection", Map.of(
                        "authenticatorAttachment", "platform",
                        "userVerification", "required",
                        "residentKey", "preferred"
                ),
                "excludeCredentials", excludeCredentials
        );
    }

    @Transactional
    public void verifyRegistration(
            Long userId,
            String rpId,
            String credentialId,
            String clientDataJsonB64,
            String authenticatorDataB64,
            String publicKeySpkiB64,
            int algorithm
    ) {
        if (credentialId == null || credentialId.isBlank() || publicKeySpkiB64 == null || publicKeySpkiB64.isBlank()) {
            throw new IllegalArgumentException("Invalid WebAuthn registration payload.");
        }
        if (algorithm != -7 && algorithm != -257) {
            throw new IllegalArgumentException("Unsupported public key algorithm: " + algorithm);
        }

        byte[] clientDataBytes = Base64.getUrlDecoder().decode(clientDataJsonB64);
        JsonNode clientData = parseClientData(clientDataBytes);
        if (!"webauthn.create".equals(clientData.path("type").asText())) {
            throw new IllegalArgumentException("Invalid WebAuthn ceremony type.");
        }

        String challenge = clientData.path("challenge").asText();
        consumeChallenge(challenge, userId, "register");

        String origin = clientData.path("origin").asText();
        if (origin == null || origin.isBlank() || (!origin.startsWith("http://localhost:") && !origin.startsWith("http://127.0.0.1:") && !origin.startsWith("https://"))) {
            throw new IllegalArgumentException("Untrusted WebAuthn origin.");
        }

        byte[] authData = Base64.getUrlDecoder().decode(authenticatorDataB64);
        long signCount = verifyAuthenticatorData(authData, rpId);

        if (credentialRepository.findByCredentialId(credentialId).isPresent()) {
            throw new IllegalArgumentException("Credential is already registered.");
        }

        WebAuthnCredential credential = new WebAuthnCredential(userId, credentialId, publicKeySpkiB64, algorithm, signCount);
        credentialRepository.save(credential);
    }

    public Map<String, Object> createAuthenticationOptions(Long userId, String rpId) {
        List<WebAuthnCredential> creds = credentialRepository.findByUserId(userId);
        if (creds.isEmpty()) {
            throw new IllegalStateException("No biometric credential enrolled for this account.");
        }

        String challenge = generateChallenge(userId, "login");
        List<Map<String, Object>> allowCredentials = creds.stream()
                .map(c -> Map.<String, Object>of("type", "public-key", "id", c.getCredentialId()))
                .toList();

        return Map.of(
                "challenge", challenge,
                "rpId", rpId,
                "timeout", 60000,
                "userVerification", "required",
                "allowCredentials", allowCredentials
        );
    }

    @Transactional
    public void verifyAuthentication(
            Long userId,
            String rpId,
            String credentialId,
            String clientDataJsonB64,
            String authenticatorDataB64,
            String signatureB64
    ) {
        WebAuthnCredential credential = credentialRepository.findByCredentialId(credentialId)
                .orElseThrow(() -> new IllegalArgumentException("Unknown biometric credential."));
        if (!credential.getUserId().equals(userId)) {
            throw new IllegalArgumentException("Credential does not belong to this user.");
        }

        byte[] clientDataBytes = Base64.getUrlDecoder().decode(clientDataJsonB64);
        JsonNode clientData = parseClientData(clientDataBytes);
        if (!"webauthn.get".equals(clientData.path("type").asText())) {
            throw new IllegalArgumentException("Invalid WebAuthn ceremony type.");
        }

        String challenge = clientData.path("challenge").asText();
        consumeChallenge(challenge, userId, "login");

        String origin = clientData.path("origin").asText();
        if (origin == null || origin.isBlank() || (!origin.startsWith("http://localhost:") && !origin.startsWith("http://127.0.0.1:") && !origin.startsWith("https://"))) {
            throw new IllegalArgumentException("Untrusted WebAuthn origin.");
        }

        byte[] authData = Base64.getUrlDecoder().decode(authenticatorDataB64);
        long newSignCount = verifyAuthenticatorData(authData, rpId);
        if (credential.getSignCount() > 0 && newSignCount > 0 && newSignCount <= credential.getSignCount()) {
            throw new IllegalArgumentException("Possible cloned authenticator or replayed assertion.");
        }

        byte[] signatureBytes = Base64.getUrlDecoder().decode(signatureB64);
        verifySignature(credential, authData, clientDataBytes, signatureBytes);

        credential.setSignCount(newSignCount);
        credential.setLastUsedAt(Instant.now());
        credentialRepository.save(credential);
    }

    private String generateChallenge(Long userId, String flow) {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        challenges.put(challenge, new ChallengeEntry(userId, flow, Instant.now().plusSeconds(CHALLENGE_TTL_SECONDS)));
        return challenge;
    }

    private void consumeChallenge(String challenge, Long userId, String expectedFlow) {
        if (challenge == null || challenge.isBlank()) {
            throw new IllegalArgumentException("Missing WebAuthn challenge.");
        }
        ChallengeEntry entry = challenges.remove(challenge);
        if (entry == null) {
            throw new IllegalArgumentException("Invalid or already-used WebAuthn challenge.");
        }
        if (Instant.now().isAfter(entry.expiresAt())) {
            throw new IllegalArgumentException("WebAuthn challenge has expired. Please try again.");
        }
        if (!entry.userId().equals(userId) || !entry.flow().equals(expectedFlow)) {
            throw new IllegalArgumentException("WebAuthn challenge does not match this user or ceremony.");
        }
    }

    private JsonNode parseClientData(byte[] clientDataBytes) {
        try {
            return OBJECT_MAPPER.readTree(clientDataBytes);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Malformed clientDataJSON.", ex);
        }
    }

    private long verifyAuthenticatorData(byte[] authData, String rpId) {
        if (authData == null || authData.length < 37) {
            throw new IllegalArgumentException("Invalid authenticatorData length.");
        }
        try {
            byte[] expectedRpIdHash = MessageDigest.getInstance("SHA-256")
                    .digest(rpId.getBytes(StandardCharsets.UTF_8));
            byte[] actualRpIdHash = Arrays.copyOfRange(authData, 0, 32);
            if (!MessageDigest.isEqual(expectedRpIdHash, actualRpIdHash)) {
                throw new IllegalArgumentException("RP ID hash mismatch.");
            }
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to verify RP ID hash.", ex);
        }

        byte flags = authData[32];
        boolean userPresent = (flags & 0x01) != 0;
        if (!userPresent) {
            throw new IllegalArgumentException("User presence flag not set.");
        }

        return ByteBuffer.wrap(authData, 33, 4).getInt() & 0xFFFFFFFFL;
    }

    private void verifySignature(
            WebAuthnCredential credential,
            byte[] authData,
            byte[] clientDataBytes,
            byte[] signatureBytes
    ) {
        try {
            byte[] clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientDataBytes);
            byte[] signedData = new byte[authData.length + clientDataHash.length];
            System.arraycopy(authData, 0, signedData, 0, authData.length);
            System.arraycopy(clientDataHash, 0, signedData, authData.length, clientDataHash.length);

            byte[] spkiBytes = Base64.getUrlDecoder().decode(credential.getPublicKeySpki());
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(spkiBytes);

            String keyAlg = credential.getAlgorithm() == -7 ? "EC" : "RSA";
            String sigAlg = credential.getAlgorithm() == -7 ? "SHA256withECDSA" : "SHA256withRSA";

            PublicKey publicKey = KeyFactory.getInstance(keyAlg).generatePublic(keySpec);
            Signature verifier = Signature.getInstance(sigAlg);
            verifier.initVerify(publicKey);
            verifier.update(signedData);
            if (!verifier.verify(signatureBytes)) {
                throw new IllegalArgumentException("Invalid biometric signature.");
            }
        } catch (IllegalArgumentException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalArgumentException("Failed to verify biometric signature.", ex);
        }
    }
}
