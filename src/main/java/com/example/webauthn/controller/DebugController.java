package com.example.webauthn.controller;

import com.example.webauthn.service.CredentialService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/debug")
public class DebugController {

    private final CredentialService credentialService;

    public DebugController(CredentialService credentialService) {
        this.credentialService = credentialService;
    }

    @GetMapping("/credentials")
    public ResponseEntity<?> listAllCredentials() {
        return ResponseEntity.ok(
            credentialService.getAllStoredKeys()
        );
    }
}
