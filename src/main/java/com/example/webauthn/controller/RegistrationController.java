package com.example.webauthn.controller;

import com.example.webauthn.config.WebAuthnProperties;
import com.example.webauthn.service.CredentialService;
import com.example.webauthn.util.RelatedOriginValidator;
import com.example.webauthn.util.RpIdResolver;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.credential.CredentialRecord;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.PublicKeyCredentialParameters;
import com.webauthn4j.data.PublicKeyCredentialType;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

@RestController
@RequestMapping("/webauthn/register")
public class RegistrationController {

    private final WebAuthnManager webAuthnManager;
    private final CredentialService credentialService;
    private final RpIdResolver rpIdResolver;
    private final RelatedOriginValidator relatedOriginValidator;
    private final WebAuthnProperties webAuthnProperties;

    public RegistrationController(WebAuthnManager webAuthnManager,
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
    public ResponseEntity<?> registrationOptions(
            @RequestBody Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        String username = body.get("username");
        String displayName = body.getOrDefault("displayName", username);
        if (username == null || username.isBlank()) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "username is required"));
        }

        String requestOrigin = request.getHeader("Origin");
        if (requestOrigin == null || !webAuthnProperties.getAllowedOrigins().contains(requestOrigin)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error", "Origin not allowed: " + requestOrigin));
        }

        // If frontend passes explicit rpId (cross-domain case), use it.
        // Otherwise derive from Origin header (normal per-app case).
        String rpId = body.containsKey("rpId")
                ? body.get("rpId")
                : rpIdResolver.resolveRpId(requestOrigin);

        // Validate this origin is allowed to use this rpId
        if (!relatedOriginValidator.isOriginAllowedForRpId(requestOrigin, rpId)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error",
                        "Origin " + requestOrigin +
                        " is not allowed to use rpId: " + rpId));
        }

        Challenge challenge = new DefaultChallenge();
        session.setAttribute("reg_challenge", challenge.getValue());
        session.setAttribute("reg_username", username);
        session.setAttribute("reg_displayName", displayName);
        session.setAttribute("reg_rpId", rpId);

        byte[] userId = UUID.nameUUIDFromBytes(
                username.getBytes(StandardCharsets.UTF_8))
                .toString().getBytes(StandardCharsets.UTF_8);

        // Allow multiple registrations per user.
        // Each registration = new credentialId = new entry in DB.
        // excludeCredentials is intentionally empty.
        List<Map<String, Object>> excludeCredentials = List.of();

        System.out.println("[Register/options] username=" + username
            + " | rpId=" + rpId
            + " | excludeCredentials=EMPTY (multiple registration allowed)");

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("rp", Map.of("id", rpId, "name", webAuthnProperties.getName()));
        options.put("user", Map.of(
                "id", Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(userId),
                "name", username,
                "displayName", displayName));
        options.put("challenge", Base64.getUrlEncoder().withoutPadding()
                .encodeToString(challenge.getValue()));
        options.put("pubKeyCredParams", List.of(
                Map.of("type", "public-key", "alg", -7),
                Map.of("type", "public-key", "alg", -257)));
        options.put("timeout", 60000);
        options.put("excludeCredentials", excludeCredentials);
        options.put("authenticatorSelection", Map.of(
                "residentKey", "preferred",
                "userVerification", "preferred"));
        options.put("attestation", "none");

        return ResponseEntity.ok(options);
    }

    @PostMapping("/verify")
    public ResponseEntity<?> registrationVerify(
            @RequestBody String registrationResponseJSON,
            HttpServletRequest request,
            HttpSession session) {

        byte[] challengeBytes = (byte[]) session.getAttribute("reg_challenge");
        String username    = (String) session.getAttribute("reg_username");
        String displayName = (String) session.getAttribute("reg_displayName");
        String rpId        = (String) session.getAttribute("reg_rpId");

        if (challengeBytes == null || username == null || rpId == null) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error", "No pending registration"));
        }
        session.removeAttribute("reg_challenge");
        session.removeAttribute("reg_username");
        session.removeAttribute("reg_displayName");
        session.removeAttribute("reg_rpId");

        String requestOrigin = request.getHeader("Origin");
        if (requestOrigin == null || !webAuthnProperties.getAllowedOrigins().contains(requestOrigin)) {
            return ResponseEntity.status(403)
                    .body(Map.of("error", "Origin not allowed: " + requestOrigin));
        }

        try {
            RegistrationData registrationData =
                    webAuthnManager.parseRegistrationResponseJSON(
                            registrationResponseJSON);

            Challenge challenge = new DefaultChallenge(challengeBytes);
            ServerProperty serverProperty = ServerProperty.builder()
                    .origin(new Origin(requestOrigin))
                    .rpId(rpId)
                    .challenge(challenge)
                    .build();

            List<PublicKeyCredentialParameters> pubKeyCredParams = List.of(
                    new PublicKeyCredentialParameters(
                            PublicKeyCredentialType.PUBLIC_KEY,
                            COSEAlgorithmIdentifier.ES256),
                    new PublicKeyCredentialParameters(
                            PublicKeyCredentialType.PUBLIC_KEY,
                            COSEAlgorithmIdentifier.RS256));

            RegistrationParameters params = new RegistrationParameters(
                    serverProperty, pubKeyCredParams, false, true);

            webAuthnManager.verify(registrationData, params);

            byte[] credentialId = registrationData.getAttestationObject()
                    .getAuthenticatorData()
                    .getAttestedCredentialData()
                    .getCredentialId();

            CredentialRecord credentialRecord = new CredentialRecordImpl(
                    registrationData.getAttestationObject(),
                    registrationData.getCollectedClientData(),
                    registrationData.getClientExtensions(),
                    registrationData.getTransports());

            credentialService.store(username, displayName,
                    credentialId, credentialRecord, rpId);

            return ResponseEntity.ok(Map.of(
                    "status", "ok",
                    "username", username,
                    "rpId", rpId,
                    "credentialId", Base64.getUrlEncoder()
                            .withoutPadding()
                            .encodeToString(credentialId)));

        } catch (Exception e) {
            return ResponseEntity.badRequest()
                    .body(Map.of("error",
                            e.getClass().getSimpleName() + ": " + e.getMessage()));
        }
    }
}
