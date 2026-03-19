package com.example.webauthn.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import java.util.*;

@Configuration
@ConfigurationProperties(prefix = "webauthn.rp")
public class WebAuthnProperties {

    private String name;
    private List<String> allowedOrigins = new ArrayList<>();
    private Map<String, List<String>> relatedOrigins = new HashMap<>();

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public List<String> getAllowedOrigins() { return allowedOrigins; }
    public void setAllowedOrigins(List<String> allowedOrigins) {
        this.allowedOrigins = allowedOrigins;
    }

    public Map<String, List<String>> getRelatedOrigins() { return relatedOrigins; }
    public void setRelatedOrigins(Map<String, List<String>> relatedOrigins) {
        this.relatedOrigins = relatedOrigins;
    }
}
