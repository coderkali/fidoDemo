package com.example.webauthn.controller;

import com.example.webauthn.config.WebAuthnProperties;
import com.example.webauthn.model.StoredCredential;
import com.example.webauthn.service.CredentialService;
import com.example.webauthn.util.RelatedOriginValidator;
import com.example.webauthn.util.RpIdResolver;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.*;

@RestController
@RequestMapping("/webauthn/auth")
public class AuthenticationController {

    private final WebAuthnManager webAuthnManager;
    private final CredentialService credentialService;
    private final RpIdResolver rpIdResolver;
    private final RelatedOriginValidator relatedOriginValidator;
    private final WebAuthnProperties webAuthnProperties;

    public AuthenticationController(WebAuthnManager webAuthnManager,
                                    CredentialService credentialService,
                                    RpIdResolver rpIdResolver,
                                    RelatedOriginValidator relatedOriginValidator,
                                    WebAuthnProperties webAuthnProperties) {
        this.webAuthnManager = webAuthnManager;
        this.credentialService = credentialService;
        this.rpIdResolver = rpIdResolver;
        this.relatedOriginValidator = relatedOriginValidator;
        this.webAuthnProperties = webAuthnProperties;
    }

    @PostMapping("/options")
    public ResponseEntity<?> authenticationOptions(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        String requestOrigin = request.getHeader("Origin");
        if (requestOrigin == null || !webAuthnProperties.getAllowedOrigins().contains(requestOrigin)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error", "Origin not allowed: " + requestOrigin));
        }

        // If frontend passes explicit rpId (cross-domain), use it.
        // Otherwise derive from Origin header (normal per-app case).
        String rpId = (body != null && body.containsKey("rpId"))
                ? body.get("rpId")
                : rpIdResolver.resolveRpId(requestOrigin);

        // Validate this origin is allowed to use this rpId
        if (!relatedOriginValidator.isOriginAllowedForRpId(requestOrigin, rpId)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error",
                        "Origin " + requestOrigin +
                        " is not allowed to use rpId: " + rpId));
        }

        String username = (body != null) ? body.get("username") : null;
        if (username == null || username.isBlank()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error",
                            "username is required to authenticate"));
        }

        List<StoredCredential> credentials =
                credentialService.getCredentialsByUsername(username, rpId);

        if (credentials.isEmpty()) {
            return ResponseEntity.status(401)
                    .body(Map.of(
                            "error", "User '" + username +
                                    "' is not registered on " + rpId +
                                    ". Please register first.",
                            "rpId", rpId,
                            "username", username));
        }

        System.out.println("[Auth/options]"
                + " username=" + username
                + " | rpId=" + rpId
                + " | credentials found=" + credentials.size()
                + " | proceeding with challenge generation");

        Challenge challenge = new DefaultChallenge();
        session.setAttribute("auth_challenge", challenge.getValue());
        session.setAttribute("auth_rpId", rpId);
        session.setAttribute("auth_username", username);

        List<Map<String, Object>> allowCredentials = credentials.stream()
                .map(c -> {
                    Map<String, Object> desc = new LinkedHashMap<>();
                    desc.put("type", "public-key");
                    desc.put("id", Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(c.getCredentialId()));
                    return desc;
                })
                .toList();

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("challenge", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(challenge.getValue()));
        options.put("timeout", 60000);
        options.put("rpId", rpId);
        options.put("allowCredentials", allowCredentials);
        options.put("userVerification", "preferred");

        return ResponseEntity.ok(options);
    }

    @PostMapping("/verify")
    public ResponseEntity<?> authenticationVerify(
            @RequestBody String authenticationResponseJSON,
            HttpServletRequest request,
            HttpSession session) {

        byte[] challengeBytes = (byte[]) session.getAttribute("auth_challenge");
        String rpId           = (String) session.getAttribute("auth_rpId");

        if (challengeBytes == null || rpId == null) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "No pending authentication"));
        }
        session.removeAttribute("auth_challenge");
        session.removeAttribute("auth_rpId");

        String requestOrigin = request.getHeader("Origin");
        if (requestOrigin == null || !webAuthnProperties.getAllowedOrigins().contains(requestOrigin)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error", "Origin not allowed: " + requestOrigin));
        }

        try {
            AuthenticationData authData = webAuthnManager
                    .parseAuthenticationResponseJSON(authenticationResponseJSON);

            byte[] credentialId = authData.getCredentialId();
            StoredCredential stored =
                    credentialService.getByCredentialId(credentialId, rpId);

            if (stored == null) {
                return ResponseEntity.status(401)
                        .body(Map.of("error",
                            "No credential found for this app. " +
                            "Please register on " + rpId + " first."));
            }

            Challenge challenge = new DefaultChallenge(challengeBytes);
            ServerProperty serverProperty = ServerProperty.builder()
                    .origin(new Origin(requestOrigin))
                    .rpId(rpId)
                    .challenge(challenge)
                    .build();

            AuthenticationParameters params = new AuthenticationParameters(
                    serverProperty,
                    stored.getCredentialRecord(),
                    null, false, true);

            webAuthnManager.verify(authData, params);

            long newSignCount = authData.getAuthenticatorData().getSignCount();
            credentialService.updateSignCount(credentialId, rpId, newSignCount);

            session.setAttribute("authenticated_user", stored.getUsername());

            return ResponseEntity.ok(Map.of(
                    "status", "ok",
                    "username", stored.getUsername(),
                    "rpId", rpId));

        } catch (Exception e) {
            return ResponseEntity.status(401)
                    .body(Map.of("error",
                            e.getClass().getSimpleName() + ": " + e.getMessage()));
        }
    }
}
