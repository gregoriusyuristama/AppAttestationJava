package com.app.attest.controller;

import com.app.attest.config.AppAttestConfig;
import com.app.attest.model.AttestationRequest;
import com.app.attest.service.AttestationService;
import com.app.attest.service.ChallengeStore;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.servlet.http.HttpServletRequest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

/**
 * REST controller for Apple App Attest attestation endpoints.
 *
 * Provides:
 * - GET  /api/attest/challenge — generate a one-time challenge nonce
 * - POST /api/attest/verify    — verify an attestation object from the iOS client
 */
@RestController
@RequestMapping("/api/attest")
public class AttestationController {

    @Autowired
    private ChallengeStore challengeStore;

    @Autowired
    private AttestationService attestationService;

    @Autowired
    private AppAttestConfig appAttestConfig;

    /**
     * Generate a random 32-byte challenge, store it server-side with TTL,
     * and return it to the iOS client for attestation.
     */
    @GetMapping("/challenge")
    public Map<String, String> getChallenge(HttpServletRequest request) {
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        String challenge = Base64.getEncoder().encodeToString(nonce);

        // Store challenge with configured TTL, keyed by session ID
        String sessionId = request.getSession().getId();
        Duration ttl = Duration.ofSeconds(appAttestConfig.getChallengeTtlSeconds());
        challengeStore.put(sessionId, challenge, ttl);

        return Map.of("challenge", challenge);
    }

    /**
     * Verify an attestation object submitted by the iOS client.
     *
     * The challenge is retrieved (and consumed) from the server-side store.
     * On success, the device's public key and metadata are persisted.
     */
    @PostMapping("/verify")
    public ResponseEntity<?> verifyAttestation(
            @RequestBody AttestationRequest body,
            HttpServletRequest request) {
        String sessionId = request.getSession().getId();
        String challenge = challengeStore.getAndRemove(sessionId);
        if (challenge == null) {
            return ResponseEntity.status(403).body(Map.of("error", "Challenge expired or missing"));
        }

        try {
            attestationService.verifyAndStore(
                body.getKeyId(),
                Base64.getDecoder().decode(body.getAttestationObject()),
                challenge,
                getCurrentUserId(request)
            );
            return ResponseEntity.ok(Map.of("status", "attested"));
        } catch (SecurityException e) {
            return ResponseEntity.status(403).body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * Extract the current user ID from the request context.
     * TODO: Replace with your actual authentication mechanism (e.g., JWT, Spring Security principal).
     */
    private String getCurrentUserId(HttpServletRequest request) {
        // Placeholder — integrate with your auth system
        String userId = request.getHeader("X-User-Id");
        return userId != null ? userId : "anonymous";
    }
}
