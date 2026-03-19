function base64URLToBuffer(base64url) {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (base64.length % 4)) % 4;
    const padded = base64 + '='.repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
}

function bufferToBase64URL(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++)
        binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function showStatus(message, type) {
    const el = document.getElementById('status');
    el.textContent = message;
    el.className = 'status-' + type;
}

if (!window.PublicKeyCredential) {
    showStatus('WebAuthn is NOT supported in this browser.', 'err');
}

async function doRegister() {
    const username = document.getElementById('regUsername').value.trim();
    if (!username) { showStatus('Please enter a username.', 'err'); return; }

    const selectedRpId = document.getElementById('regRpId').value;
    const requestBody = { username };
    if (selectedRpId) requestBody.rpId = selectedRpId;

    try {
        showStatus('Requesting registration options...', 'info');

        const optionsResp = await fetch('/webauthn/register/options', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(requestBody),
            credentials: 'include'
        });
        if (!optionsResp.ok) throw new Error((await optionsResp.json()).error);
        const options = await optionsResp.json();

        const publicKeyOptions = {
            rp: options.rp,
            user: {
                id: base64URLToBuffer(options.user.id),
                name: options.user.name,
                displayName: options.user.displayName
            },
            challenge: base64URLToBuffer(options.challenge),
            pubKeyCredParams: options.pubKeyCredParams,
            timeout: options.timeout,
            attestation: options.attestation || 'none',
            authenticatorSelection: options.authenticatorSelection,
            excludeCredentials: (options.excludeCredentials || []).map(c => ({
                type: c.type,
                id: base64URLToBuffer(c.id)
            }))
        };

        showStatus('Waiting for authenticator...', 'info');
        const credential = await navigator.credentials.create({ publicKey: publicKeyOptions });

        const registrationResponse = {
            id: credential.id,
            rawId: bufferToBase64URL(credential.rawId),
            type: credential.type,
            response: {
                attestationObject: bufferToBase64URL(credential.response.attestationObject),
                clientDataJSON: bufferToBase64URL(credential.response.clientDataJSON),
                transports: credential.response.getTransports
                    ? credential.response.getTransports() : []
            },
            authenticatorAttachment: credential.authenticatorAttachment
        };

        showStatus('Verifying on server...', 'info');
        const verifyResp = await fetch('/webauthn/register/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(registrationResponse),
            credentials: 'include'
        });
        const result = await verifyResp.json();
        if (verifyResp.ok) {
            showStatus('✅ Registered! User: ' + result.username +
                ' | rpId: ' + result.rpId +
                ' | Credential: ' + result.credentialId?.substring(0, 20) + '...', 'ok');
        } else {
            throw new Error(result.error);
        }
    } catch (e) {
        showStatus(e.name === 'NotAllowedError'
            ? 'Registration cancelled by user.'
            : '❌ Registration failed: ' + e.message, 'err');
    }
}

async function doAuthenticate() {
    const username = document.getElementById('authUsername').value.trim();
    if (!username) {
        showStatus('Please enter your username to authenticate.', 'err');
        return;
    }

    const selectedRpId = document.getElementById('authRpId').value;

    const requestBody = { username };
    if (selectedRpId) requestBody.rpId = selectedRpId;

    try {
        showStatus('Requesting authentication options...', 'info');

        const optionsResp = await fetch('/webauthn/auth/options', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(requestBody),
            credentials: 'include'
        });
        if (!optionsResp.ok) {
            const err = await optionsResp.json();
            showStatus('❌ ' + (err.error || 'Failed to get options'), 'err');
            return;
        }
        const options = await optionsResp.json();

        const publicKeyOptions = {
            challenge: base64URLToBuffer(options.challenge),
            timeout: options.timeout,
            rpId: options.rpId,
            userVerification: options.userVerification,
            allowCredentials: (options.allowCredentials || []).map(c => ({
                type: c.type,
                id: base64URLToBuffer(c.id)
            }))
        };

        showStatus('Waiting for authenticator...', 'info');
        const assertion = await navigator.credentials.get({ publicKey: publicKeyOptions });

        // ============================================
        // AUTHENTICATOR DEBUG — READ FROM ASSERTION
        // ============================================
        console.log("=== AUTHENTICATOR RESPONSE ===");
        console.log("Credential ID used:", assertion.id);
        console.log("Raw ID (base64url):",
            bufferToBase64URL(assertion.rawId));
        console.log("Authenticator Attachment:",
            assertion.authenticatorAttachment);
            // "platform"       = Touch ID, Windows Hello, iCloud
            // "cross-platform" = YubiKey, phone via QR

        // Decode authenticatorData bytes
        const authDataBytes = new Uint8Array(
            assertion.response.authenticatorData);
        console.log("=== AUTHENTICATOR DATA ===");
        console.log("Total bytes:", authDataBytes.length);

        // First 32 bytes = rpIdHash (SHA256 of rpId)
        const rpIdHash = authDataBytes.slice(0, 32);
        console.log("rpIdHash (hex):",
            Array.from(rpIdHash)
                .map(b => b.toString(16).padStart(2, '0'))
                .join(''));

        // Byte 32 = flags
        const flags = authDataBytes[32];
        console.log("=== FLAGS ===");
        console.log("Raw flags byte:",
            flags.toString(2).padStart(8, '0'));
        console.log("UP - User Present:",
            !!(flags & 0x01));
        console.log("UV - User Verified:",
            !!(flags & 0x04));
        console.log("BE - Backup Eligible:",
            !!(flags & 0x08));
        console.log("BS - Backup State:",
            !!(flags & 0x10));
        console.log("AT - Attested Data:",
            !!(flags & 0x40));
        console.log("ED - Extension Data:",
            !!(flags & 0x80));

        // Bytes 33-36 = sign count (big endian)
        const signCount = new DataView(
            assertion.response.authenticatorData, 33, 4)
            .getUint32(0, false);
        console.log("=== SIGN COUNT ===");
        console.log("Sign count:", signCount);
        console.log("  0 = platform authenticator (Touch ID)");
        console.log("  1+ = hardware key (YubiKey) — increments each use");
        console.log("  Going backwards = CLONED KEY DETECTED");

        // Transport tells you what type of authenticator
        console.log("=== TRANSPORT ===");
        if (assertion.response.getTransports) {
            const transports = assertion.response.getTransports();
            console.log("Transports:", transports);
            console.log("  [internal]        = built-in Touch ID / iCloud");
            console.log("  [usb]             = YubiKey via USB");
            console.log("  [nfc]             = YubiKey via NFC");
            console.log("  [hybrid]          = phone via QR code");
            console.log("  [internal,hybrid] = iCloud Keychain synced");
        } else {
            console.log("getTransports() not supported in this browser");
        }

        console.log("=== SUMMARY ===");
        console.log("Credential used:    ", assertion.id);
        console.log("Attachment type:    ",
            assertion.authenticatorAttachment);
        console.log("Sign count:         ", signCount);
        console.log("Is hardware key:    ", signCount > 0);
        console.log("Is platform auth:   ", signCount === 0);
        console.log("================================");
        // ============================================
        // END AUTHENTICATOR DEBUG
        // ============================================

        const authResponse = {
            id: assertion.id,
            rawId: bufferToBase64URL(assertion.rawId),
            type: assertion.type,
            response: {
                authenticatorData: bufferToBase64URL(assertion.response.authenticatorData),
                clientDataJSON: bufferToBase64URL(assertion.response.clientDataJSON),
                signature: bufferToBase64URL(assertion.response.signature),
                userHandle: assertion.response.userHandle
                    ? bufferToBase64URL(assertion.response.userHandle) : null
            },
            authenticatorAttachment: assertion.authenticatorAttachment
        };

        showStatus('Verifying on server...', 'info');
        const verifyResp = await fetch('/webauthn/auth/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(authResponse),
            credentials: 'include'
        });
        const result = await verifyResp.json();
        if (verifyResp.ok) {
            showStatus('✅ Authenticated! Welcome ' + result.username +
                ' | rpId used: ' + result.rpId, 'ok');
        } else {
            throw new Error(result.error);
        }
    } catch (e) {
        showStatus(e.name === 'NotAllowedError'
            ? 'Authentication cancelled by user.'
            : '❌ Authentication failed: ' + e.message, 'err');
    }
}

async function checkWhichCredentialsExistInAuthenticator() {
    const username = document.getElementById('authUsername')
        .value.trim();
    if (!username) {
        showStatus('Enter username first then click Check Credentials.', 'err');
        return;
    }

    showStatus('Checking which credentials exist in your authenticator... watch the Console tab in DevTools.', 'info');
    console.log("=== AUTHENTICATOR CREDENTIAL CHECKER ===");
    console.log("Checking credentials for username:", username);

    try {
        // Step 1: Get all credentials from DB for this user
        const optionsResp = await fetch('/webauthn/auth/options', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username }),
            credentials: 'include'
        });

        if (!optionsResp.ok) {
            const err = await optionsResp.json();
            showStatus('❌ ' + (err.error || 'User not found'), 'err');
            return;
        }

        const options = await optionsResp.json();
        const totalCredentials = options.allowCredentials.length;

        console.log("DB has " + totalCredentials +
            " credential(s) for " + username + ":");
        options.allowCredentials.forEach((c, i) => {
            console.log("  [" + (i+1) + "] " + c.id);
        });

        if (totalCredentials === 0) {
            showStatus('No credentials found in DB for: ' + username, 'err');
            return;
        }

        // Step 2: Test each credential ONE BY ONE
        const results = [];

        for (let i = 0; i < totalCredentials; i++) {
            const cred = options.allowCredentials[i];
            console.log("\n--- Testing credential [" + (i+1) +
                "/" + totalCredentials + "] ---");
            console.log("ID:", cred.id);

            try {
                // Get a fresh challenge for each individual test
                const freshResp = await fetch('/webauthn/auth/options', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username }),
                    credentials: 'include'
                });
                const freshOptions = await freshResp.json();

                // Try ONLY this one specific credential
                const assertion = await navigator.credentials.get({
                    publicKey: {
                        challenge: base64URLToBuffer(freshOptions.challenge),
                        timeout: 15000,
                        rpId: freshOptions.rpId,
                        userVerification: "preferred",
                        allowCredentials: [{
                            type: "public-key",
                            id: base64URLToBuffer(cred.id)
                        }]
                    }
                });

                // Read authenticatorData details
                const authDataBytes = new Uint8Array(
                    assertion.response.authenticatorData);

                const flags = authDataBytes[32];
                const signCount = new DataView(
                    assertion.response.authenticatorData, 33, 4)
                    .getUint32(0, false);

                const backupEligible = !!(flags & 0x08);
                const backupState    = !!(flags & 0x10);

                // Determine authenticator type
                let authType = "Unknown";
                if (assertion.authenticatorAttachment === "platform") {
                    if (backupEligible && backupState) {
                        authType = "iCloud Keychain / Synced Platform";
                    } else {
                        authType = "Local Platform (Touch ID / Windows Hello)";
                    }
                } else if (assertion.authenticatorAttachment === "cross-platform") {
                    if (signCount > 0) {
                        authType = "Hardware Key (YubiKey) — sign count=" + signCount;
                    } else {
                        authType = "Cross-Platform Authenticator";
                    }
                }

                results.push({
                    index: i + 1,
                    credentialId: cred.id,
                    usedCredentialId: assertion.id,
                    status: "ALIVE",
                    attachment: assertion.authenticatorAttachment,
                    signCount: signCount,
                    backupEligible: backupEligible,
                    backupState: backupState,
                    authType: authType
                });

                console.log("Result:     ALIVE ✅");
                console.log("ID from server:  " + cred.id);
                console.log("ID used in auth: " + assertion.id);
                console.log("IDs match:       " +
                    (cred.id === assertion.id ? "✅ YES" : "❌ NO"));
                console.log("Type:       " + authType);
                console.log("Attachment: " + assertion.authenticatorAttachment);
                console.log("Sign count: " + signCount +
                    (signCount === 0
                        ? " (platform — does not increment)"
                        : " (hardware key — increments each use)"));
                console.log("Backup Eligible: " + backupEligible);
                console.log("Backup State:    " + backupState);

            } catch (e) {
                let reason = "Not found in this authenticator";
                if (e.name === "NotAllowedError") {
                    reason = "User cancelled or timed out";
                } else if (e.name === "InvalidStateError") {
                    reason = "Credential not found in this authenticator";
                }

                results.push({
                    index: i + 1,
                    credentialId: cred.id,
                    usedCredentialId: null,
                    status: "DEAD or NOT HERE",
                    error: e.name,
                    reason: reason
                });

                console.log("Result: DEAD or NOT IN THIS AUTHENTICATOR ❌");
                console.log("ID from server:  " + cred.id);
                console.log("ID used in auth: null (not found)");
                console.log("Error:  " + e.name);
                console.log("Reason: " + reason);
            }
        }

        // Step 3: Print final summary
        console.log("\n========== FINAL SUMMARY ==========");
        console.log("Username:         " + username);
        console.log("Total in DB:      " + totalCredentials);

        const alive = results.filter(r => r.status === "ALIVE");
        const dead  = results.filter(r => r.status !== "ALIVE");

        console.log("Alive in THIS authenticator: " + alive.length);
        console.log("Dead / Not here:             " + dead.length);
        console.log("");

        alive.forEach(r => {
            console.log("✅ ALIVE  [" + r.index + "] " + r.credentialId);
            console.log("         Type:       " + r.authType);
            console.log("         Sign count: " + r.signCount);
            console.log("         Backup:     " + r.backupEligible);
        });

        dead.forEach(r => {
            console.log("❌ DEAD   [" + r.index + "] " + r.credentialId);
            console.log("         Reason: " + r.reason);
        });

        console.log("====================================");

        // Step 4: Show result on screen
        const summaryLines = results.map(r =>
            (r.status === "ALIVE" ? "✅" : "❌") +
            " Credential " + r.index + "\n" +
            "   ID from server: " + r.credentialId + "\n" +
            "   ID used in auth: " + (r.usedCredentialId || "N/A") + "\n" +
            "   Match: " + (r.credentialId === r.usedCredentialId ? "✅ YES" : "❌ NO") + "\n" +
            "   Status: " + r.status + "\n" +
            (r.authType ? "   Type: "       + r.authType + "\n" : "") +
            (r.signCount !== undefined ? "   Sign count: " + r.signCount + "\n" : "") +
            (r.reason   ? "   Reason: "     + r.reason   + "\n" : "")
        );

        showStatus(
            "Results for " + username + " (" +
            alive.length + "/" + totalCredentials + " alive):\n" +
            summaryLines.join("\n"),
            alive.length > 0 ? "ok" : "err"
        );

    } catch (e) {
        showStatus("❌ Checker failed: " + e.message, "err");
        console.error("Checker error:", e);
    }
}
