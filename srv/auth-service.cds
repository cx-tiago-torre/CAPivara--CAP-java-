/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/auth-service.cds
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-018] LOGIN ACTION ACCEPTS CREDENTIALS OVER UNPROTECTED SERVICE
 *   The 'login' action accepts username/password as plain action parameters.
 *   The AuthService has no @requires annotation, is served over HTTP (not HTTPS
 *   enforced at model level), and returns the raw token in the action result.
 *   Credentials are logged by the verbose logging configuration (see VULN-027).
 *
 * [VULN-019] PASSWORD RESET WITHOUT IDENTITY VERIFICATION
 *   The 'resetPassword' action accepts a username and a newPassword without
 *   requiring proof of old password or a time-limited secure token. Any caller
 *   who knows a username can reset that user's password.
 *
 * [VULN-020] ACCOUNT ENUMERATION VIA DISTINCT ERROR PATHS
 *   The 'checkUsername' function returns different responses for existing vs.
 *   non-existing usernames, enabling username/email enumeration attacks.
 *
 * [VULN-021] NO RATE LIMITING ANNOTATION OR THROTTLING DEFINED
 *   CAP does not natively enforce rate limits, but this service omits any
 *   application-level throttling annotation or middleware integration. All
 *   authentication actions (login, resetPassword) are unbounded, making
 *   brute-force and credential-stuffing attacks trivial.
 *
 * =============================================================================
 */

using { com.capivara as db } from '../db/schema';

// VULN-018: No @requires - auth endpoints open to unauthenticated callers.
service AuthService {

    // VULN-018: Credentials passed as plain action parameters; token returned in response.
    // An attacker can call: POST /odata/v4/AuthService/login { "username": "...", "password": "..." }
    action login(username : String, password : String) returns String;

    // VULN-019: Password reset with no old-password or token verification.
    action resetPassword(username : String, newPassword : String) returns String;

    // VULN-020: Returns 'exists'/'not_found' — enables username enumeration.
    function checkUsername(username : String) returns String;

    // Tokens stored and exposed via entity — see VULN-005 in schema.
    entity UserTokens as projection on db.UserTokens;

    // VULN-021: No throttling; unlimited calls to this brute-forceable function.
    function verifyToken(token : String) returns Boolean;
}
