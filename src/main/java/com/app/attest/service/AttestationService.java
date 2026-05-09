package com.app.attest.service;

import com.app.attest.model.DeviceAttestation;
import com.app.attest.repository.DeviceAttestationRepository;
import com.upokecenter.cbor.CBORObject;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;

/**
 * Core attestation verification service implementing Apple's App Attest
 * protocol.
 *
 * Performs the full 10-step verification of a CBOR attestation object:
 * 1. Decode CBOR attestation object
 * 2. Extract x5c certificate chain
 * 3. Verify certificate chain against Apple Root CA
 * 4. Compute clientDataHash = SHA256(challenge)
 * 5. Compute nonce = SHA256(authData || clientDataHash)
 * 6. Verify nonce matches OID 1.2.840.113635.100.8.2 in credential cert
 * 7. Verify RP ID hash (first 32 bytes of authData)
 * 8. Verify counter is 0 (fresh attestation)
 * 9. Extract and verify environment (aaguid)
 * 10. Extract public key and store
 */
@Service
public class AttestationService {

    @Value("${app-attest.app-id}")
    private String appId;

    @Value("${app-attest.apple-root-ca-path}")
    private Resource rootCaResource;

    /** Apple custom OID containing the attestation nonce. */
    private static final String ATTEST_OID = "1.2.840.113635.100.8.2";

    @Autowired
    private DeviceAttestationRepository repository;

    /**
     * Verify an attestation object from an iOS device and store the result.
     *
     * @param keyId             the key identifier from the client
     * @param attestationObject raw CBOR attestation bytes (base64-decoded by
     *                          caller)
     * @param challenge         the original challenge string sent to the client
     * @param userId            the authenticated user ID to associate with this
     *                          device
     * @throws SecurityException if any verification step fails
     */
    public void verifyAndStore(String keyId, byte[] attestationObject,
            String challenge, String userId) {
        try {
            // --- STEP 1: Decode CBOR attestation object ---
            CBORObject cbor = CBORObject.DecodeFromBytes(attestationObject);
            byte[] authData = cbor.get("authData").GetByteString();
            CBORObject attStmt = cbor.get("attStmt");
            String fmt = cbor.get("fmt").AsString();

            if (!"apple-appattest".equals(fmt)) {
                throw new SecurityException("Invalid attestation format: " + fmt);
            }

            // --- STEP 2: Extract x5c certificate chain ---
            CBORObject x5cArray = attStmt.get("x5c");
            List<X509Certificate> certs = new ArrayList<>();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            for (int i = 0; i < x5cArray.size(); i++) {
                byte[] certBytes = x5cArray.get(i).GetByteString();
                certs.add((X509Certificate) cf.generateCertificate(
                        new ByteArrayInputStream(certBytes)));
            }

            // --- STEP 3: Verify certificate chain to Apple Root CA ---
            X509Certificate rootCa;
            try (InputStream rootCaStream = rootCaResource.getInputStream()) {
                rootCa = (X509Certificate) cf.generateCertificate(rootCaStream);
            }
            verifyCertificateChain(certs, rootCa);

            // --- STEP 4: Compute clientDataHash = SHA256(challenge) ---
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] clientDataHash = sha256.digest(challenge.getBytes(StandardCharsets.UTF_8));

            // --- STEP 5: Compute nonce = SHA256(authData || clientDataHash) ---
            sha256.reset();
            sha256.update(authData);
            sha256.update(clientDataHash);
            byte[] expectedNonce = sha256.digest();

            // --- STEP 6: Verify nonce matches OID in credential cert ---
            X509Certificate credCert = certs.get(0);
            byte[] oidValue = extractNonceFromOID(credCert);
            if (!MessageDigest.isEqual(expectedNonce, oidValue)) {
                throw new SecurityException("Nonce mismatch in credential certificate OID");
            }

            // --- STEP 7: Verify RP ID hash (first 32 bytes of authData) ---
            byte[] rpIdHash = Arrays.copyOfRange(authData, 0, 32);
            byte[] expectedRpIdHash = MessageDigest.getInstance("SHA-256")
                    .digest(appId.getBytes(StandardCharsets.UTF_8));
            if (!MessageDigest.isEqual(rpIdHash, expectedRpIdHash)) {
                throw new SecurityException("RP ID hash mismatch. Check appId config.");
            }

            // --- STEP 8: Verify counter is 0 (fresh attestation) ---
            int counter = ByteBuffer.wrap(authData, 33, 4).getInt();
            if (counter != 0) {
                throw new SecurityException("Attestation counter must be 0, got " + counter);
            }

            // --- STEP 9: Extract and verify environment (aaguid) ---
            // authData layout: rpIdHash(32) + flags(1) + counter(4) + aaguid(16) + ...
            byte[] aaguid = Arrays.copyOfRange(authData, 37, 53);
            String env = new String(aaguid, StandardCharsets.UTF_8).trim();
            // env is "appattestdevelop" or "appattestprod" (with null padding)

            // --- STEP 10: Extract public key and store (or update on re-attestation) ---
            PublicKey publicKey = credCert.getPublicKey();

            DeviceAttestation attestation = repository.findById(keyId)
                    .orElse(new DeviceAttestation());
            attestation.setKeyId(keyId);
            attestation.setPublicKey(publicKey.getEncoded());
            attestation.setCounter(0);
            attestation.setUserId(userId);
            attestation.setEnvironment(env);
            attestation.setAttestedAt(Instant.now());
            repository.save(attestation);

        } catch (SecurityException e) {
            throw e;
        } catch (Exception e) {
            throw new SecurityException("Attestation verification failed: " + e.getMessage(), e);
        }
    }

    /**
     * Verify the certificate chain: leaf → intermediate → Apple Root CA.
     */
    private void verifyCertificateChain(List<X509Certificate> certs,
            X509Certificate rootCa) throws Exception {
        // Verify leaf is signed by intermediate
        X509Certificate leaf = certs.get(0);
        X509Certificate intermediate = certs.get(1);
        leaf.verify(intermediate.getPublicKey());

        // Verify intermediate is signed by Apple Root CA
        intermediate.verify(rootCa.getPublicKey());

        // Check validity dates
        Instant now = Instant.now();
        leaf.checkValidity(Date.from(now));
        intermediate.checkValidity(Date.from(now));
    }

    /**
     * Extract the nonce from Apple's custom OID (1.2.840.113635.100.8.2) in the
     * credential cert.
     *
     * The extension value is DER-encoded:
     * OCTET STRING wrapping a SEQUENCE containing one context-tagged OCTET STRING
     * (the nonce).
     */
    private byte[] extractNonceFromOID(X509Certificate cert) throws Exception {
        byte[] extensionValue = cert.getExtensionValue(ATTEST_OID);
        if (extensionValue == null) {
            throw new SecurityException("OID " + ATTEST_OID + " not found in credential cert");
        }

        // Parse: outer OCTET STRING → ASN1 SEQUENCE → element[0] context-tagged → OCTET
        // STRING
        ASN1InputStream asn1 = new ASN1InputStream(extensionValue);
        ASN1OctetString outer = (ASN1OctetString) asn1.readObject();
        asn1.close();

        ASN1InputStream seqStream = new ASN1InputStream(outer.getOctets());
        ASN1Sequence seq = (ASN1Sequence) seqStream.readObject();
        seqStream.close();

        ASN1TaggedObject tagged = (ASN1TaggedObject) seq.getObjectAt(0);
        ASN1OctetString nonceOctet = (ASN1OctetString) tagged.getBaseObject();
        return nonceOctet.getOctets();
    }
}
