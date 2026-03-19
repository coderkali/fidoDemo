package com.example.webauthn.service;

import com.example.webauthn.model.StoredCredential;
import com.webauthn4j.credential.CredentialRecord;
import org.springframework.stereotype.Service;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class CredentialService {

    // Key = "rpId:base64url(credentialId)" -> StoredCredential
    private final ConcurrentHashMap<String, StoredCredential> credentialStore =
            new ConcurrentHashMap<>();

    // Key = "rpId:username" -> list of store keys
    private final ConcurrentHashMap<String, List<String>> userCredentials =
            new ConcurrentHashMap<>();

    private String credKey(String rpId, byte[] credentialId) {
        return rpId + ":" + Base64.getUrlEncoder()
                .withoutPadding().encodeToString(credentialId);
    }

    private String userKey(String rpId, String username) {
        return rpId + ":" + username;
    }

    public void store(String username, String displayName,
                      byte[] credentialId,
                      CredentialRecord credentialRecord,
                      String rpId) {
        String key = credKey(rpId, credentialId);
        StoredCredential stored = new StoredCredential(
                credentialId, username, displayName, credentialRecord);
        credentialStore.put(key, stored);
        userCredentials
                .computeIfAbsent(userKey(rpId, username),
                        k -> new CopyOnWriteArrayList<>())
                .add(key);
    }

    public StoredCredential getByCredentialId(byte[] credentialId, String rpId) {
        return credentialStore.get(credKey(rpId, credentialId));
    }

    public List<StoredCredential> getCredentialsByUsername(
            String username, String rpId) {
        return userCredentials
                .getOrDefault(userKey(rpId, username), List.of())
                .stream()
                .map(credentialStore::get)
                .filter(Objects::nonNull)
                .toList();
    }

    public void updateSignCount(byte[] credentialId,
                                String rpId, long newSignCount) {
        StoredCredential stored = credentialStore
                .get(credKey(rpId, credentialId));
        if (stored != null) stored.setSignCount(newSignCount);
    }

    public boolean usernameExists(String username, String rpId) {
        return userCredentials.containsKey(userKey(rpId, username));
    }

    public Map<String, Object> getAllStoredKeys() {
        Map<String, Object> result = new LinkedHashMap<>();

        // Show credentials grouped by user
        Map<String, Object> byUser = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry :
                userCredentials.entrySet()) {
            byUser.put(entry.getKey(), entry.getValue());
        }

        result.put("byUser", byUser);
        result.put("credentialKeys",
            new ArrayList<>(credentialStore.keySet()));
        result.put("totalCredentials", credentialStore.size());
        result.put("totalUsers", userCredentials.size());
        return result;
    }
}
