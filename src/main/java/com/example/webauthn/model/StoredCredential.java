package com.example.webauthn.model;

import com.webauthn4j.credential.CredentialRecord;
import java.time.Instant;

public class StoredCredential {
    private final byte[] credentialId;
    private final String username;
    private final String displayName;
    private final CredentialRecord credentialRecord;
    private final Instant registeredAt;
    private long signCount;

    public StoredCredential(byte[] credentialId, String username,
                            String displayName,
                            CredentialRecord credentialRecord) {
        this.credentialId = credentialId;
        this.username = username;
        this.displayName = displayName;
        this.credentialRecord = credentialRecord;
        this.registeredAt = Instant.now();
        this.signCount = 0;
    }

    public byte[] getCredentialId() { return credentialId; }
    public String getUsername() { return username; }
    public String getDisplayName() { return displayName; }
    public CredentialRecord getCredentialRecord() { return credentialRecord; }
    public Instant getRegisteredAt() { return registeredAt; }
    public long getSignCount() { return signCount; }
    public void setSignCount(long signCount) { this.signCount = signCount; }
}
