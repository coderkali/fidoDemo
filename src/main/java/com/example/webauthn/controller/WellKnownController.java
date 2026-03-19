package com.example.webauthn.controller;

import com.example.webauthn.config.WebAuthnProperties;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.util.*;

@RestController
public class WellKnownController {

    private final WebAuthnProperties webAuthnProperties;

    public WellKnownController(WebAuthnProperties webAuthnProperties) {
        this.webAuthnProperties = webAuthnProperties;
    }

    /**
     * Standard FIDO Alliance endpoint — NOT a custom endpoint.
     * Browser fetches this AUTOMATICALLY when rpId does not satisfy
     * the suffix rule against the current origin.
     * Path is hardcoded in Chrome/Safari/Firefox source code.
     *
     * Host header tells us which rpId the browser is asking about.
     * Example: Host: gmail.myapp.local:8443
     *       -> strip port -> rpId = gmail.myapp.local
     *       -> return related origins configured for gmail.myapp.local
     */
    @GetMapping(value = "/.well-known/webauthn",
                produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> wellKnownWebauthn(
            HttpServletRequest request) {

        String host = request.getHeader("Host");
        String rpId = (host != null) ? host.replaceAll(":.*", "") : null;

        List<String> origins = (rpId != null)
                ? webAuthnProperties.getRelatedOrigins()
                        .getOrDefault(rpId, List.of())
                : List.of();

        System.out.println("[WellKnown] Host=" + host
                + " | rpId=" + rpId
                + " | returning origins=" + origins);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("origins", origins);

        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.maxAge(Duration.ofHours(24)))
                .body(response);
    }
}
