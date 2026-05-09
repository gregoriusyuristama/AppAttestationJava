package com.app.attest.model;

import javax.persistence.*;
import java.time.Instant;

/**
 * JPA entity representing a device's attestation record.
 *
 * Stores the public key extracted from the Apple attestation certificate,
 * along with the monotonic counter used for replay prevention.
 */
@Entity
@Table(name = "device_attestations")
public class DeviceAttestation {

    /** The key identifier provided by the iOS client. */
    @Id
    private String keyId;

    /** DER-encoded EC P-256 public key extracted from the attestation certificate. */
    @Column(nullable = false, length = 2048)
    @Lob
    private byte[] publicKey;

    /** Monotonic counter — must strictly increase with each assertion. */
    @Column(nullable = false)
    private long counter;

    /** The authenticated user ID associated with this device. */
    @Column(nullable = false)
    private String userId;

    /**
     * Attestation environment derived from the aaguid field.
     * Values: "appattestdevelop" (sandbox) or "appattestprod" (production).
     */
    @Column(nullable = false)
    private String environment;

    /** Timestamp when attestation was verified and stored. */
    @Column(nullable = false)
    private Instant attestedAt;

    /** Optimistic locking version for concurrent counter updates. */
    @Version
    private Long version;

    // --- Getters and Setters ---

    public String getKeyId() {
        return keyId;
    }

    public void setKeyId(String keyId) {
        this.keyId = keyId;
    }

    public byte[] getPublicKey() {
        return publicKey;
    }

    public void setPublicKey(byte[] publicKey) {
        this.publicKey = publicKey;
    }

    public long getCounter() {
        return counter;
    }

    public void setCounter(long counter) {
        this.counter = counter;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public Instant getAttestedAt() {
        return attestedAt;
    }

    public void setAttestedAt(Instant attestedAt) {
        this.attestedAt = attestedAt;
    }

    public Long getVersion() {
        return version;
    }

    public void setVersion(Long version) {
        this.version = version;
    }
}
