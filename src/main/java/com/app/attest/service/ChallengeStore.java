package com.app.attest.service;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory challenge store with TTL-based expiry.
 *
 * Stores attestation challenges keyed by session ID. Each challenge is single-use
 * and automatically expires after the configured TTL.
 *
 * For production, consider replacing this with a Redis-backed implementation.
 */
@Component
public class ChallengeStore {

    private final ConcurrentHashMap<String, ChallengeEntry> store = new ConcurrentHashMap<>();

    /**
     * Store a challenge with a time-to-live.
     *
     * @param key       the session ID or temporary token
     * @param challenge the base64-encoded challenge string
     * @param ttl       how long the challenge remains valid
     */
    public void put(String key, String challenge, Duration ttl) {
        store.put(key, new ChallengeEntry(challenge, Instant.now().plus(ttl)));
    }

    /**
     * Retrieve and atomically remove a challenge.
     *
     * @param key the session ID or temporary token
     * @return the challenge string, or null if expired or not found
     */
    public String getAndRemove(String key) {
        ChallengeEntry entry = store.remove(key);
        if (entry == null) {
            return null;
        }
        if (Instant.now().isAfter(entry.expiresAt)) {
            return null; // expired
        }
        return entry.challenge;
    }

    private static class ChallengeEntry {
        final String challenge;
        final Instant expiresAt;

        ChallengeEntry(String challenge, Instant expiresAt) {
            this.challenge = challenge;
            this.expiresAt = expiresAt;
        }
    }
}
