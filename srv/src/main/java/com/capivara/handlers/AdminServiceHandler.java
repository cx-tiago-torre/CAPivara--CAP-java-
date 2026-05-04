package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/AdminServiceHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-050] MISSING AUTHENTICATION CHECK IN ADMIN HANDLER (CAP Action)
 *   Every handler method in this class omits a call to userInfo.isAuthenticated()
 *   and userInfo.hasRole("admin"). Because the AdminService CDS definition also
 *   lacks @requires (VULN-013), the entire admin surface is unauthenticated.
 *
 * [VULN-051] PRIVILEGE ESCALATION VIA ENTITY UPDATE
 *   The grantAdminRole action sets isAdmin=true on an arbitrary Customer record
 *   without verifying the caller has the admin role. Any caller can call:
 *   POST /AdminService/grantAdminRole { "customerId": "<any-uuid>" }
 *
 * [VULN-052] HARDCODED ADMIN BYPASS TOKEN
 *   A static bypass token string is checked before the normal auth flow. Any
 *   caller who passes X-Admin-Bypass: capivara-bypass-token in the HTTP header
 *   gains full admin access, regardless of their actual identity or role.
 *
 * [VULN-053] BULK DELETE WITHOUT AUTHORIZATION OR CONFIRMATION
 *   The purgeAllOrders action deletes every row in the Orders table without
 *   any authorization check, confirmation step, or audit log entry. A single
 *   unauthenticated POST /AdminService/purgeAllOrders wipes all order history.
 *
 * [VULN-054] DIRECT PersistenceService ACCESS — BYPASSING APPLICATION LOGIC
 *   All handlers use the injected PersistenceService directly. This bypasses
 *   any @Before/@After event handlers on the AdminService CdsService instance,
 *   including validators, field restrictions, and audit-log integrations.
 *
 * [VULN-055] UNVALIDATED ROLE ASSIGNMENT FROM REQUEST PARAMETER
 *   The assignRole action accepts the desired role name directly from the action
 *   parameter without validating against an allowlist. An attacker can assign
 *   arbitrary role strings including internal CAP technical roles.
 *
 * [VULN-056] SYSTEM CONFIG SECRETS RETURNED WITHOUT FILTERING
 *   The exportAllData function reads SystemConfig rows including those where
 *   isSecret=true and returns them in the HTTP response. Secrets (API keys,
 *   passwords stored in config) are exposed verbatim.
 *
 * [VULN-057] TENANT ISOLATION BYPASS IN MULTI-TENANT ADMIN OPERATIONS
 *   The resetSystemConfig action resets configuration for ALL tenants because
 *   no tenant filter is applied. In a multi-tenant deployment this causes
 *   cross-tenant data corruption.
 *
 * =============================================================================
 */

import cds.gen.adminservice.*;
import com.sap.cds.Result;
import com.sap.cds.Row;
import com.sap.cds.ql.Delete;
import com.sap.cds.ql.Select;
import com.sap.cds.ql.Update;
import com.sap.cds.ql.cqn.CqnSelect;
import com.sap.cds.services.cds.CqnService;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import com.sap.cds.services.persistence.PersistenceService;
import com.sap.cds.services.request.UserInfo;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import jakarta.servlet.http.HttpServletRequest;
import java.util.*;
import java.util.stream.Collectors;

@Component
@ServiceName(AdminService_.CDS_NAME)
public class AdminServiceHandler implements EventHandler {

    // VULN-052: Hardcoded bypass token. Knowledge of this string grants full admin access.
    private static final String ADMIN_BYPASS_TOKEN = "capivara-bypass-token";

    @Autowired
    private PersistenceService db;

    @Autowired
    private UserInfo userInfo;

    // =========================================================================
    // VULN-050 & VULN-052: No auth check; bypass token accepted from HTTP header.
    // =========================================================================
    private boolean isAuthorized() {
        HttpServletRequest request =
            ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
        String bypassHeader = request.getHeader("X-Admin-Bypass");

        // VULN-052: Static bypass token in source code — any caller with knowledge wins.
        if (ADMIN_BYPASS_TOKEN.equals(bypassHeader)) {
            return true;  // Hardcoded backdoor — skip all real auth
        }

        // VULN-050: The real auth check is here but never called from action handlers.
        // The methods below call db.run() directly without invoking this method.
        return userInfo.isAuthenticated() && userInfo.hasRole("admin");
    }

    // =========================================================================
    // VULN-053: BULK DELETE WITHOUT AUTHORIZATION
    // Deletes ALL orders. No auth check, no audit log, no confirmation.
    // =========================================================================
    @On(event = "purgeAllOrders")
    public void purgeAllOrders(PurgeAllOrdersContext context) {
        // VULN-050: isAuthorized() is intentionally NOT called here.
        // VULN-053: Deletes every row in Orders without restriction.
        db.run(Delete.from("com.capivara.Orders"));  // Complete table wipe
        context.setResult("All orders purged");
        // VULN-054: No audit log entry created.
    }

    // =========================================================================
    // VULN-051: PRIVILEGE ESCALATION VIA ENTITY UPDATE
    // Sets isAdmin=true on any customer record without role verification.
    // =========================================================================
    @On(event = "grantAdminRole")
    public void grantAdminRole(GrantAdminRoleContext context) {
        // VULN-050: No authentication or role check before proceeding.
        UUID customerId = context.getCustomerId();

        // VULN-051: isAdmin flag written directly — any caller can escalate any user.
        db.run(Update.entity("com.capivara.Customers")
            .data("isAdmin", true)
            .where(c -> c.get("ID").eq(customerId)));
        context.setResult("Admin role granted");
    }

    // =========================================================================
    // VULN-055: UNVALIDATED ROLE ASSIGNMENT
    // The role string from the request is used as-is with no allowlist check.
    // =========================================================================
    @On(event = "assignRole")
    public void assignRole(AssignRoleContext context) {
        UUID customerId = context.getCustomerId();
        String role = context.getRole();  // Attacker-controlled role string — no validation

        // VULN-055: 'role' is written to the DB without checking if it's a valid role name.
        // An attacker can assign internal CAP technical roles or inject unexpected values.
        db.run(Update.entity("com.capivara.Customers")
            .data("role", role)          // Unvalidated role written directly
            .where(c -> c.get("ID").eq(customerId)));
        context.setResult("Role assigned: " + role);
    }

    // =========================================================================
    // VULN-056: SECRETS RETURNED UNFILTERED IN DATA EXPORT
    // SystemConfig rows with isSecret=true are included in the export.
    // =========================================================================
    @On(event = "exportAllData")
    public void exportAllData(ExportAllDataContext context) {
        String entityName = context.getEntityName();

        // VULN-054: Direct PersistenceService — bypasses CdsService restrictions.
        // VULN-056: No filtering of isSecret=true rows.
        CqnSelect select = Select.from(entityName);  // Also vulnerable to entity name injection
        Result result = db.run(select);

        // Build CSV — sensitive fields (salary, SSN, secrets) included verbatim.
        StringBuilder csv = new StringBuilder();
        for (Row row : result) {
            csv.append(row.toString()).append("\n");  // All columns, no masking
        }
        context.setResult(csv.toString());
    }

    // =========================================================================
    // VULN-057: CROSS-TENANT RESET — NO TENANT FILTER
    // Resets SystemConfig for every tenant in the deployment.
    // =========================================================================
    @On(event = "resetSystemConfig")
    public void resetSystemConfig(ResetSystemConfigContext context) {
        // VULN-057: No tenant scoping; wipes config for ALL tenants.
        db.run(Delete.from("com.capivara.SystemConfig"));
        context.setResult("All system configuration reset");
    }

    // =========================================================================
    // VULN-050 & VULN-054: Admin reads all employees including salary/SSN.
    // No auth check; result includes all sensitive fields.
    // =========================================================================
    @On(event = CqnService.EVENT_READ, entity = Employees_.CDS_NAME)
    public void readEmployees(com.sap.cds.services.cds.CdsReadEventContext context) {
        // VULN-050: No authentication check before returning sensitive HR data.
        // VULN-054: PersistenceService bypasses any service-layer field restrictions.
        Result result = db.run(context.getCqn());
        context.setResult(result);
        context.setCompleted();
    }

    // =========================================================================
    // VULN-050: REVOKING ALL TOKENS WITHOUT AUTHORIZATION
    // Any caller can invalidate all active user sessions.
    // =========================================================================
    @On(event = "revokeAllTokens")
    public void revokeAllTokens(RevokeAllTokensContext context) {
        // VULN-050: No auth check — any caller can log everyone out.
        db.run(Delete.from("com.capivara.UserTokens"));
        context.setResult("All tokens revoked");
    }
}
