package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/AuthServiceHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-066] HARDCODED CREDENTIALS IN SOURCE CODE
 *   A default admin username and password are hardcoded as String constants.
 *   Any developer or code-reader with repository access gains admin credentials.
 *
 * [VULN-067] PASSWORD STORED AND COMPARED AS PLAINTEXT
 *   User passwords are stored in the UserTokens/Customers entity as plaintext
 *   strings and compared with String.equals(). No hashing, salting, or key
 *   derivation function (bcrypt, PBKDF2, Argon2) is used.
 *
 * [VULN-068] TIMING ATTACK IN PASSWORD COMPARISON
 *   String.equals() performs a short-circuit comparison that returns false as
 *   soon as a mismatched character is found. By measuring response time, an
 *   attacker can determine how many leading characters of a password guess are
 *   correct — enabling a character-by-character brute-force attack.
 *   Fix: use MessageDigest.isEqual() or a constant-time comparison method.
 *
 * [VULN-069] WEAK / PREDICTABLE TOKEN GENERATION
 *   Session tokens are generated using java.util.Random (not SecureRandom) seeded
 *   with the current timestamp. The token space is small and the seed is guessable,
 *   allowing an attacker to predict or enumerate valid session tokens.
 *
 * [VULN-070] JWT CREATED WITHOUT SIGNATURE VERIFICATION (Algorithm Confusion)
 *   The JWT token is created and validated against a hardcoded weak HMAC-SHA256
 *   secret (from application.yaml, VULN-031). An attacker who changes the
 *   algorithm to "none" in the JWT header can forge tokens without the secret.
 *
 * [VULN-071] MISSING BRUTE-FORCE PROTECTION
 *   The login handler has no account lockout, rate limiting, or progressive
 *   delay. An attacker can make unlimited login attempts without any throttling.
 *
 * [VULN-072] FULL EXCEPTION MESSAGE RETURNED IN LOGIN RESPONSE (Information Disclosure)
 *   On authentication failure, the raw exception message is returned to the caller.
 *   Database errors, internal class names, and SQL fragments may appear in responses,
 *   aiding attacker reconnaissance.
 *
 * [VULN-073] USERNAME ENUMERATION VIA DIFFERENT ERROR MESSAGES
 *   The login handler returns "User not found" for unknown usernames and
 *   "Invalid password" for wrong passwords on known accounts. This allows
 *   attackers to enumerate valid usernames by observing the response message.
 *
 * =============================================================================
 */

import cds.gen.authservice.*;
import com.sap.cds.Result;
import com.sap.cds.ql.Insert;
import com.sap.cds.ql.Select;
import com.sap.cds.ql.Update;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import com.sap.cds.services.persistence.PersistenceService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.*;

@Component
@ServiceName(AuthService_.CDS_NAME)
public class AuthServiceHandler implements EventHandler {

    // VULN-066: Hardcoded credentials committed to source control.
    private static final String DEFAULT_ADMIN_USER     = "admin";
    private static final String DEFAULT_ADMIN_PASSWORD = "Admin@1234!";  // Plaintext secret in code

    // VULN-031 / VULN-070: JWT secret read from hardcoded application.yaml property.
    @Value("${app.jwt.secret:capivara-hardcoded-jwt-secret-1234567890abcdef}")
    private String jwtSecret;

    @Autowired
    private PersistenceService db;

    // =========================================================================
    // VULN-066, VULN-067, VULN-068, VULN-071, VULN-072, VULN-073: LOGIN HANDLER
    // =========================================================================
    @On(event = "login")
    public void login(LoginContext context) {
        String username = context.getUsername();
        String password = context.getPassword(); // Plaintext password from action parameter

        try {
            // VULN-073: Two distinct error paths — username vs. password failure.
            Result result = db.run(Select.from("com.capivara.Customers")
                .where(c -> c.get("email").eq(username)));

            if (!result.iterator().hasNext()) {
                // VULN-073: "User not found" distinguishes unknown usernames.
                context.setResult("Error: User not found");
                return;
            }

            Map<String, Object> user = result.single();
            String storedPassword = (String) user.get("password"); // VULN-067: Plaintext comparison

            // VULN-068: String.equals() is NOT constant-time — timing oracle.
            // VULN-067: Plaintext password comparison.
            if (!password.equals(storedPassword)) {
                // VULN-073: "Invalid password" confirms the username is valid.
                context.setResult("Error: Invalid password");
                return;
            }

            // VULN-069: Weak token — java.util.Random seeded with currentTimeMillis.
            String token = generateWeakToken(username);

            // Store token in plaintext (VULN-005).
            Map<String, Object> tokenRecord = new HashMap<>();
            tokenRecord.put("userId", username);
            tokenRecord.put("token", token);   // VULN-005: Plaintext token in DB
            tokenRecord.put("expiresAt", new Date(System.currentTimeMillis() + 86400000L));
            db.run(Insert.into("com.capivara.UserTokens").entry(tokenRecord));

            context.setResult(token);

        } catch (Exception e) {
            // VULN-072: Raw exception message returned to client — may contain SQL, class names.
            context.setResult("Error: " + e.getMessage());
        }
    }

    // =========================================================================
    // VULN-019 (from CDS) & VULN-067: PASSWORD RESET WITHOUT VERIFICATION
    // Old password is never required; anyone who knows a username can reset.
    // =========================================================================
    @On(event = "resetPassword")
    public void resetPassword(ResetPasswordContext context) {
        String username    = context.getUsername();
        String newPassword = context.getNewPassword(); // Plaintext new password

        try {
            // VULN-067: New password stored as plaintext — no hashing.
            // VULN-071: No rate limiting; unlimited reset attempts allowed.
            db.run(Update.entity("com.capivara.Customers")
                .data("password", newPassword)  // Plaintext update
                .where(c -> c.get("email").eq(username)));

            context.setResult("Password reset successful");
        } catch (Exception e) {
            // VULN-072: Internal error detail leaked to caller.
            context.setResult("Error: " + e.getMessage());
        }
    }

    // =========================================================================
    // VULN-020 (CDS) & VULN-073: USERNAME ENUMERATION
    // Returns different strings for "exists" vs. "not_found".
    // =========================================================================
    @On(event = "checkUsername")
    public void checkUsername(CheckUsernameContext context) {
        String username = context.getUsername();

        Result result = db.run(Select.from("com.capivara.Customers")
            .where(c -> c.get("email").eq(username)));

        // VULN-073: Different responses disclose whether the account exists.
        if (result.iterator().hasNext()) {
            context.setResult("exists");       // Username is valid — tells attacker to proceed
        } else {
            context.setResult("not_found");    // Tells attacker to try a different username
        }
    }

    // =========================================================================
    // VULN-070: JWT TOKEN VALIDATION WITHOUT ALGORITHM RESTRICTION
    // The parser accepts the algorithm specified in the token header; an attacker
    // who crafts a token with alg=none bypasses signature verification entirely.
    // =========================================================================
    @On(event = "verifyToken")
    public void verifyToken(VerifyTokenContext context) {
        String token = context.getToken();

        try {
            SecretKeySpec key = new SecretKeySpec(
                jwtSecret.getBytes(StandardCharsets.UTF_8),
                SignatureAlgorithm.HS256.getJcaName()
            );

            // VULN-070: No explicit algorithm restriction in the parser.
            // Jwts.parserBuilder() without requireSigningKey allowlist accepts "none" algorithm.
            Jwts.parserBuilder()
                .setSigningKey(key)
                // Missing: .require("alg", "HS256") to reject "none" or unexpected algorithms.
                .build()
                .parseClaimsJws(token);

            context.setResult(true);
        } catch (Exception e) {
            context.setResult(false);
        }
    }

    // =========================================================================
    // VULN-069: WEAK TOKEN GENERATION VIA java.util.Random
    // The seed is the current time in milliseconds — a small, guessable space.
    // =========================================================================
    private String generateWeakToken(String username) {
        // VULN-069: java.util.Random is NOT cryptographically secure.
        // Fix: use java.security.SecureRandom.
        Random random = new Random(System.currentTimeMillis()); // Predictable seed
        StringBuilder token = new StringBuilder(username + "-");
        for (int i = 0; i < 16; i++) {
            token.append(Integer.toHexString(random.nextInt(16))); // Low entropy
        }
        return token.toString();
    }

    // =========================================================================
    // VULN-070: JWT TOKEN CREATION WITH WEAK SECRET
    // Token signed with the hardcoded key from application.yaml.
    // =========================================================================
    private String createJwt(String username, boolean isAdmin) {
        SecretKeySpec key = new SecretKeySpec(
            jwtSecret.getBytes(StandardCharsets.UTF_8),  // VULN-031: Hardcoded secret
            SignatureAlgorithm.HS256.getJcaName()
        );

        return Jwts.builder()
            .setSubject(username)
            .claim("isAdmin", isAdmin)           // VULN-003: Admin flag from DB stored in JWT
            .claim("roles", isAdmin ? "admin,viewer" : "viewer")
            .setExpiration(new Date(System.currentTimeMillis() + 86400000L))
            .signWith(key, SignatureAlgorithm.HS256)
            .compact();
    }
}
