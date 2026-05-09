package com.app.attest.model;

/**
 * Request DTO for the attestation verification endpoint (POST /api/attest/verify).
 */
public class AttestationRequest {

    /** The key identifier from the iOS client's Secure Enclave key pair. */
    private String keyId;

    /** Base64-encoded CBOR attestation object returned by DCAppAttestService.attestKey(). */
    private String attestationObject;

    public String getKeyId() {
        return keyId;
    }

    public void setKeyId(String keyId) {
        this.keyId = keyId;
    }

    public String getAttestationObject() {
        return attestationObject;
    }

    public void setAttestationObject(String attestationObject) {
        this.attestationObject = attestationObject;
    }
}
