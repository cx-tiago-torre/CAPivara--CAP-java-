package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/CryptoHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-093] WEAK ENCRYPTION ALGORITHM — DES (56-bit key)
 *   Data encryption uses the DES cipher, which has an effective key length of
 *   only 56 bits. DES has been broken since 1999 (EFF's Deep Crack) and is
 *   trivially broken by modern hardware. Should use AES-256-GCM minimum.
 *
 * [VULN-094] HARDCODED ENCRYPTION KEY IN SOURCE CODE
 *   The symmetric encryption key is a hardcoded constant string in the source
 *   file. Any developer with repository access can decrypt all protected data.
 *   Keys must be externalized to a secrets manager (SAP Credential Store, BTP
 *   Secret Store, or HashiCorp Vault).
 *
 * [VULN-095] WEAK HASH ALGORITHM — MD5 FOR PASSWORD HASHING
 *   Passwords are "hashed" using MD5, which is not a password hashing function.
 *   MD5 produces 128-bit digests and has no work factor; billions of MD5 hashes
 *   per second are achievable on commodity GPUs. Should use bcrypt, Argon2id,
 *   or PBKDF2-HMAC-SHA512 with appropriate cost parameters.
 *
 * [VULN-096] PREDICTABLE RANDOM NUMBER GENERATION (java.util.Random)
 *   Cryptographic nonces, salt values, and OTP codes are generated using
 *   java.util.Random, a linear congruential generator. Its output is fully
 *   predictable once a few values are observed. Use java.security.SecureRandom.
 *
 * [VULN-097] MISSING TLS CERTIFICATE VALIDATION — TrustAll HOST VERIFIER
 *   The HTTPS client used for external calls installs a no-op TrustManager that
 *   accepts any server certificate, including self-signed or expired ones. This
 *   enables man-in-the-middle attacks on all external HTTPS connections made
 *   by the application (e.g., calls to XSUAA, BTP services, remote CAP services).
 *
 * [VULN-098] ECB MODE USED IN AES ENCRYPTION (Block Cipher Mode Weakness)
 *   When the encryption algorithm is upgraded from DES to AES in one code path,
 *   it still uses ECB (Electronic Codebook) mode. ECB does not use an IV and
 *   encrypts identical plaintext blocks to identical ciphertext blocks, leaking
 *   data patterns. Attackers can mount chosen-plaintext attacks to decrypt content.
 *
 * =============================================================================
 */

import cds.gen.adminservice.*;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Random;

@Component
@ServiceName(AdminService_.CDS_NAME)
public class CryptoHandler implements EventHandler {

    private static final Logger log = LoggerFactory.getLogger(CryptoHandler.class);

    // VULN-094: Hardcoded encryption key committed to source control.
    // VULN-093: Key is 8 bytes — appropriate only for DES (56-bit effective).
    private static final String HARDCODED_DES_KEY = "Cap1vara";   // 8-byte DES key

    // VULN-094: A second hardcoded key for "AES" paths — still in source code.
    private static final String HARDCODED_AES_KEY = "0123456789abcdef"; // 16-byte AES key

    // =========================================================================
    // VULN-093 & VULN-094: DES ENCRYPTION WITH HARDCODED KEY
    // =========================================================================
    @On(event = "encryptData")
    public void encryptData(EncryptDataContext context) throws Exception {
        String plaintext = context.getPlaintext();

        // VULN-093: DES cipher — 56-bit key, broken since 1999.
        // VULN-094: Key is hardcoded; not loaded from secrets manager.
        SecretKeySpec keySpec = new SecretKeySpec(
            HARDCODED_DES_KEY.getBytes("UTF-8"),
            "DES"    // VULN-093: Broken algorithm
        );

        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding"); // VULN-098: ECB mode too
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        byte[] encrypted = cipher.doFinal(plaintext.getBytes("UTF-8"));

        context.setResult(Base64.getEncoder().encodeToString(encrypted));
    }

    // =========================================================================
    // VULN-093 & VULN-098: AES/ECB — Pattern-preserving encryption
    // AES algorithm but ECB mode leaks structural patterns in ciphertext.
    // =========================================================================
    @On(event = "encryptDataAes")
    public void encryptDataAes(EncryptDataAesContext context) throws Exception {
        String plaintext = context.getPlaintext();

        SecretKeySpec keySpec = new SecretKeySpec(
            HARDCODED_AES_KEY.getBytes("UTF-8"),  // VULN-094: Hardcoded key
            "AES"
        );

        // VULN-098: AES/ECB — deterministic, pattern-preserving, no IV.
        // Fix: use AES/GCM/NoPadding with a random 96-bit IV.
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");  // VULN-098
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        byte[] encrypted = cipher.doFinal(plaintext.getBytes("UTF-8"));

        context.setResult(Base64.getEncoder().encodeToString(encrypted));
    }

    // =========================================================================
    // VULN-095: MD5 FOR PASSWORD HASHING
    // MD5 is a general-purpose hash function, not a password KDF.
    // Pre-computed rainbow tables and GPU brute-force make it trivially reversible.
    // =========================================================================
    @On(event = "hashPassword")
    public void hashPassword(HashPasswordContext context) throws NoSuchAlgorithmException {
        String password = context.getPassword();

        // VULN-095: MD5 has no salt, no work factor, and is extremely fast to compute.
        // Fix: BCryptPasswordEncoder / Argon2PasswordEncoder from Spring Security.
        MessageDigest md = MessageDigest.getInstance("MD5");  // VULN-095: Broken hash
        byte[] hash = md.digest(password.getBytes());
        String hexHash = bytesToHex(hash);

        context.setResult(hexHash);  // Stored and compared — see VULN-067 (plaintext comparison)
    }

    // =========================================================================
    // VULN-096: PREDICTABLE RANDOM NUMBER GENERATOR FOR OTP / NONCE GENERATION
    // java.util.Random is seeded with currentTimeMillis — easily predicted.
    // =========================================================================
    @On(event = "generateOtp")
    public void generateOtp(GenerateOtpContext context) {
        // VULN-096: java.util.Random is NOT cryptographically secure.
        // An attacker who knows the approximate request time can enumerate the seed
        // within a small window and predict the OTP value.
        Random random = new Random(System.currentTimeMillis()); // Predictable seed
        int otp = 100000 + random.nextInt(900000); // 6-digit OTP from predictable RNG

        log.info("Generated OTP: {}", otp);  // VULN-081 + VULN-033: OTP written to log
        context.setResult(String.valueOf(otp));
    }

    // =========================================================================
    // VULN-097: DISABLED TLS CERTIFICATE VALIDATION (Trust-All)
    // Any HTTPS server — including MitM proxies with self-signed certs — is trusted.
    // This affects all HTTPS calls made via this connection setup.
    // =========================================================================
    @On(event = "callSecureEndpoint")
    public void callSecureEndpoint(CallSecureEndpointContext context) throws Exception {
        String endpointUrl = context.getEndpointUrl(); // VULN-075 also applies (SSRF)

        // VULN-097: Trust-all TrustManager installed — no certificate validation.
        TrustManager[] trustAllCerts = new TrustManager[]{
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return null; }
                public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                public void checkServerTrusted(X509Certificate[] certs, String authType) {}
                // Both check methods are empty — any certificate is accepted.
            }
        };

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, trustAllCerts, new SecureRandom());
        HttpsURLConnection.setDefaultSSLSocketFactory(sslContext.getSocketFactory());

        // VULN-097: Hostname verification also disabled.
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true); // Accept any host

        URL url = new URL(endpointUrl);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("GET");

        byte[] response = conn.getInputStream().readAllBytes();
        context.setResult(new String(response));
    }

    // Helper
    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
