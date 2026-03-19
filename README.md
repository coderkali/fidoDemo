# FIDO2 WebAuthn Multi-Domain POC

Spring Boot 3.x + webauthn4j-core passkey
authentication POC demonstrating per-app isolation
and cross-domain sharing via .well-known/webauthn.

## Quick Start

### Prerequisites
- Java 17+
- Maven 3.x
- mkcert (brew install mkcert nss)
- Chrome or Safari browser

### Local Domain Setup

Add to /etc/hosts:
  127.0.0.1   myapp.local
  127.0.0.1   gmail.myapp.local
  127.0.0.1   youtube.myapp.local
  127.0.0.1   kids.myapp.local
  127.0.0.1   google.plus.app.local.com

### Generate TLS Certificate
  mkcert -install
  cd src/main/resources
  mkcert -p12-file myapp-keystore.p12 -pkcs12 \
    myapp.local "*.myapp.local" \
    google.plus.app.local.com \
    localhost 127.0.0.1

### Run the Application
  mvn spring-boot:run

### Access
  https://gmail.myapp.local:8443
  https://youtube.myapp.local:8443
  https://kids.myapp.local:8443
  https://google.plus.app.local.com:8443

## Debug Endpoints
  GET /debug/credentials   - list all stored credentials

## Three Scenarios
  Scenario 1: Per-app isolation
  Scenario 2: Cross-domain via .well-known/webauthn
  Scenario 3: Subdomain suffix rule

## Tech Stack
  - Java 17
  - Spring Boot 3.4.3
  - webauthn4j-core 0.31.1.RELEASE
  - Vanilla HTML + JavaScript
  - In-memory storage (ConcurrentHashMap)
