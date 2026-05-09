package com.app.attest.interceptor;

import com.app.attest.service.AssertionService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.Base64;

/**
 * Spring MVC interceptor that enforces Apple App Attest assertion verification
 * on handler methods annotated with {@link RequiresAssertion}.
 *
 * Extracts the following HTTP headers:
 * - X-Apple-Assertion:  Base64-encoded CBOR assertion object
 * - X-Apple-KeyId:      The device's key identifier
 * - X-Apple-ClientData: Base64-encoded JSON client data
 *
 * If any header is missing or assertion verification fails, returns HTTP 403.
 */
@Component
public class AssertionInterceptor implements HandlerInterceptor {

    @Autowired
    private AssertionService assertionService;

    @Override
    public boolean preHandle(HttpServletRequest request,
                             HttpServletResponse response,
                             Object handler) throws Exception {
        if (!(handler instanceof HandlerMethod)) {
            return true;
        }

        HandlerMethod method = (HandlerMethod) handler;
        if (!method.hasMethodAnnotation(RequiresAssertion.class)) {
            return true;
        }

        String assertionB64 = request.getHeader("X-Apple-Assertion");
        String keyId = request.getHeader("X-Apple-KeyId");
        String clientDataB64 = request.getHeader("X-Apple-ClientData");

        if (assertionB64 == null || keyId == null || clientDataB64 == null) {
            response.sendError(403, "Missing App Attest assertion headers");
            return false;
        }

        try {
            byte[] assertionBytes = Base64.getDecoder().decode(assertionB64);
            byte[] clientData = Base64.getDecoder().decode(clientDataB64);
            assertionService.verifyAssertion(keyId, assertionBytes, clientData);
            return true;
        } catch (SecurityException e) {
            response.sendError(403, "Assertion failed: " + e.getMessage());
            return false;
        }
    }
}
