package com.app.attest.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration properties for Apple App Attest verification.
 *
 * Bound to the "app-attest" prefix in application.yml.
 */
@Configuration
@ConfigurationProperties(prefix = "app-attest")
public class AppAttestConfig {

    /**
     * The full App ID: "{TeamID}.{BundleID}"
     * e.g. "A1B2C3D4E5.com.company.app"
     */
    private String appId;

    /**
     * Expected environment: "development" or "production".
     */
    private String environment;

    /**
     * Time-to-live for attestation challenges, in seconds.
     */
    private int challengeTtlSeconds = 300;

    /**
     * Path to the Apple App Attestation Root CA PEM certificate.
     * e.g. "classpath:Apple_App_Attestation_Root_CA.pem"
     */
    private String appleRootCaPath;

    public String getAppId() {
        return appId;
    }

    public void setAppId(String appId) {
        this.appId = appId;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public int getChallengeTtlSeconds() {
        return challengeTtlSeconds;
    }

    public void setChallengeTtlSeconds(int challengeTtlSeconds) {
        this.challengeTtlSeconds = challengeTtlSeconds;
    }

    public String getAppleRootCaPath() {
        return appleRootCaPath;
    }

    public void setAppleRootCaPath(String appleRootCaPath) {
        this.appleRootCaPath = appleRootCaPath;
    }
}
