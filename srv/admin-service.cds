/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/admin-service.cds
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-013] ADMIN SERVICE WITH NO AUTHENTICATION REQUIREMENT
 *   The AdminService lacks both @requires and @restrict annotations entirely.
 *   Any unauthenticated HTTP client can access all entities — including
 *   Employees (salary, SSN), SystemConfig (secrets), and UserTokens.
 *   A compliant definition requires: @requires: 'admin'
 *
 * [VULN-014] FULL CRUD ON ALL SENSITIVE ENTITIES WITHOUT ROLE CHECKS
 *   All entities in AdminService are exposed as full projections with no
 *   field-level or operation-level restrictions. An attacker can DELETE all
 *   employees, READ salary data, UPDATE system secrets, or WIPE audit logs.
 *
 * [VULN-015] AUDIT LOG ENTITY EXPOSED FOR WRITE ACCESS
 *   Exposing AuditLogs as a mutable entity allows tampering with the audit
 *   trail. An attacker can DELETE log entries or UPDATE logged events to
 *   cover their tracks. The entity should be @insertonly and never deletable.
 *
 * [VULN-016] DESTRUCTIVE BULK ACTIONS WITHOUT AUTHORIZATION
 *   The 'purgeAllOrders', 'resetSystemConfig', and 'grantAdminRole' actions
 *   have no @restrict annotation. Any caller can wipe all order data, reset
 *   system configuration, or elevate arbitrary users to admin.
 *
 * [VULN-017] USER TOKEN TABLE FULLY EXPOSED
 *   The UserTokens entity (containing plaintext auth tokens and reset tokens)
 *   is accessible without authentication, enabling session hijacking at scale.
 *
 * =============================================================================
 */

using { com.capivara as db } from '../db/schema';

// VULN-013: No @requires annotation. Completely open to unauthenticated callers.
// VULN-014: All entities fully writable with no field or operation restrictions.
service AdminService {

    // VULN-014: Full CRUD on employee sensitive data (salary, SSN, bank account).
    entity Employees    as projection on db.Employees;

    // VULN-014: Full CRUD on customers including PII and admin flag.
    entity Customers    as projection on db.Customers;

    // VULN-015: Audit logs are mutable and deletable — audit trail can be tampered.
    entity AuditLogs    as projection on db.AuditLogs;

    // VULN-014: System secrets readable and writable.
    entity SystemConfig as projection on db.SystemConfig;

    // VULN-017: All user tokens (session + reset) exposed without authentication.
    entity UserTokens   as projection on db.UserTokens;

    // VULN-014: Full order access — financial data and internal comments exposed.
    entity Orders       as projection on db.Orders;

    entity Products     as projection on db.Products;

    entity TenantData   as projection on db.TenantData;

    // VULN-016: Bulk-delete all orders — no @restrict, no confirmation.
    action purgeAllOrders() returns String;

    // VULN-016: Reset all system configuration including secrets.
    action resetSystemConfig() returns String;

    // VULN-016: Escalate arbitrary user to admin role — no auth check.
    action grantAdminRole(customerId : UUID) returns String;

    // VULN-016: Revoke all active sessions — no role restriction.
    action revokeAllTokens() returns String;

    // Export all sensitive data as CSV — no auth or data masking.
    function exportAllData(entityName : String) returns String;
}
