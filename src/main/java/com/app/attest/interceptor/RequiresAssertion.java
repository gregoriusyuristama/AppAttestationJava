package com.app.attest.interceptor;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Annotation to mark controller methods that require Apple App Attest assertion verification.
 *
 * When applied to a handler method, the {@link AssertionInterceptor} will validate
 * the X-Apple-Assertion, X-Apple-KeyId, and X-Apple-ClientData headers before the
 * method is invoked.
 *
 * Usage:
 * <pre>
 * {@code @RequiresAssertion}
 * {@code @PostMapping("/api/transfer")}
 * public ResponseEntity<?> transfer(@RequestBody TransferRequest req) { ... }
 * </pre>
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface RequiresAssertion {
}
