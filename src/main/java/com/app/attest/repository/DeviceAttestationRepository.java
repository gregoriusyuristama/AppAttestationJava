package com.app.attest.repository;

import com.app.attest.model.DeviceAttestation;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/**
 * JPA repository for DeviceAttestation entities.
 *
 * Keyed by String (keyId from the iOS client).
 */
@Repository
public interface DeviceAttestationRepository extends JpaRepository<DeviceAttestation, String> {
}
