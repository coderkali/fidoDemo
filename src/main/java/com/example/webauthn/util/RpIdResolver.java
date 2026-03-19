package com.example.webauthn.util;

import org.springframework.stereotype.Component;
import java.net.URI;

@Component
public class RpIdResolver {

    /**
     * Extracts hostname from Origin header to use as rpId.
     * Examples:
     *   https://gmail.myapp.local:8443   -> gmail.myapp.local
     *   https://youtube.myapp.local:8443 -> youtube.myapp.local
     *   https://myapp.local:8443         -> myapp.local
     */
    public String resolveRpId(String originHeader) {
        try {
            URI uri = URI.create(originHeader);
            return uri.getHost();
        } catch (Exception e) {
            throw new IllegalArgumentException(
                "Cannot resolve rpId from origin: " + originHeader);
        }
    }
}
