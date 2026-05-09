package com.app.attest.service;

import com.app.attest.model.DeviceAttestation;
import com.app.attest.repository.DeviceAttestationRepository;
import com.upokecenter.cbor.CBORObject;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * Assertion verification service for Apple App Attest.
 *
 * Verifies CBOR-encoded assertions from iOS clients by:
 * 1. Looking up the stored device attestation by keyId
 * 2. Decoding the CBOR assertion (authenticatorData + signature)
 * 3. Verifying the RP ID hash matches the configured App ID
 * 4. Checking the counter is strictly greater than the stored value (replay prevention)
 * 5. Computing the nonce = SHA256(authData || SHA256(clientData))
 * 6. Verifying the ECDSA signature over the nonce using the stored public key
 * 7. Updating the stored counter
 */
@Service
public class AssertionService {

    @Value("${app-attest.app-id}")
    private String appId;

    @Autowired
    private DeviceAttestationRepository repository;

    /**
     * Verify an assertion from the iOS client.
     *
     * @param keyId          the device's keyId from X-Apple-KeyId header
     * @param assertionBytes the raw assertion bytes (base64-decoded from X-Apple-Assertion)
     * @param clientData     the raw clientData bytes (base64-decoded from X-Apple-ClientData)
     * @throws SecurityException if any verification step fails
     */
    public void verifyAssertion(String keyId, byte[] assertionBytes,
                                byte[] clientData) {
        try {
            // --- Lookup stored device ---
            DeviceAttestation device = repository.findById(keyId)
                .orElseThrow(() -> new SecurityException("Unknown keyId: " + keyId));

            // --- Decode CBOR assertion ---
            CBORObject cbor = CBORObject.DecodeFromBytes(assertionBytes);
            byte[] authData = cbor.get("authenticatorData").GetByteString();
            byte[] signature = cbor.get("signature").GetByteString();

            // --- Verify RP ID hash ---
            byte[] rpIdHash = Arrays.copyOfRange(authData, 0, 32);
            byte[] expectedRpIdHash = MessageDigest.getInstance("SHA-256")
                .digest(appId.getBytes(StandardCharsets.UTF_8));
            if (!MessageDigest.isEqual(rpIdHash, expectedRpIdHash)) {
                throw new SecurityException("RP ID hash mismatch in assertion");
            }

            // --- Verify counter > stored counter ---
            int counter = ByteBuffer.wrap(authData, 33, 4).getInt();
            if (counter <= device.getCounter()) {
                throw new SecurityException(
                    "Counter replay: received " + counter + ", stored " + device.getCounter());
            }

            // --- Compute clientDataHash ---
            byte[] clientDataHash = MessageDigest.getInstance("SHA-256")
                .digest(clientData);

            // --- Compute nonce = SHA256(authData || clientDataHash) ---
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update(authData);
            sha256.update(clientDataHash);
            byte[] nonce = sha256.digest();

            // --- Verify ECDSA signature over nonce ---
            PublicKey publicKey = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(device.getPublicKey()));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(publicKey);
            sig.update(nonce);
            if (!sig.verify(signature)) {
                throw new SecurityException("Assertion signature verification failed");
            }

            // --- Update counter ---
            device.setCounter(counter);
            repository.save(device);

        } catch (SecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new SecurityException("Assertion verification failed: " + e.getMessage(), e);
        }
    }
}
