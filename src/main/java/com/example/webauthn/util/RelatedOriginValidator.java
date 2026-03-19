package com.example.webauthn.util;

import com.example.webauthn.config.WebAuthnProperties;
import org.springframework.stereotype.Component;
import java.net.URI;
import java.util.*;

@Component
public class RelatedOriginValidator {

    private final WebAuthnProperties webAuthnProperties;

    public RelatedOriginValidator(WebAuthnProperties webAuthnProperties) {
        this.webAuthnProperties = webAuthnProperties;
    }

    /**
     * Returns true if the origin is allowed to use the given rpId via:
     * Rule 1: origin hostname equals rpId (direct match)
     * Rule 2: origin hostname is a subdomain of rpId (suffix rule)
     * Rule 3: origin is listed in related-origins for that rpId (.well-known)
     */
    public boolean isOriginAllowedForRpId(String origin, String rpId) {
        try {
            String originHost = URI.create(origin).getHost();

            // Rule 1 and 2: suffix rule
            if (originHost.equals(rpId) || originHost.endsWith("." + rpId)) {
                System.out.println("[RelatedOriginValidator] ALLOWED via suffix rule"
                    + " origin=" + origin + " rpId=" + rpId);
                return true;
            }

            // Rule 3: Related Origin Requests
            Map<String, List<String>> relatedOrigins =
                    webAuthnProperties.getRelatedOrigins();

            System.out.println("[RelatedOriginValidator] Checking ROR"
                    + " | rpId=" + rpId
                    + " | origin=" + origin
                    + " | relatedOrigins keys=" + relatedOrigins.keySet()
                    + " | list for this rpId=" + relatedOrigins.get(rpId));

            List<String> allowed = relatedOrigins.getOrDefault(rpId, List.of());
            boolean result = allowed.contains(origin);

            System.out.println("[RelatedOriginValidator] ROR result=" + result);
            return result;

        } catch (Exception e) {
            System.err.println("[RelatedOriginValidator] Error: " + e.getMessage());
            return false;
        }
    }
}
