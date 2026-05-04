package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/UserManagementHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-089] LDAP INJECTION IN EMPLOYEE DIRECTORY LOOKUP
 *   The searchEmployee action constructs an LDAP search filter by concatenating
 *   a user-supplied search term without escaping special LDAP characters. An
 *   attacker can inject LDAP metacharacters (*, ), (, \, NUL) to enumerate
 *   all directory entries, bypass authentication filters, or extract attributes
 *   from the entire directory tree.
 *   Example exploit: searchTerm = "*)(&(objectClass=*)" -> returns all entries.
 *
 * [VULN-090] REFLECTED DATA IN API RESPONSE WITHOUT OUTPUT ENCODING (XSS)
 *   The getUserProfile action returns the user's display name from the database
 *   in a JSON field named 'html_preview'. If this field is rendered as HTML by
 *   the frontend without encoding, stored XSS payloads execute in the browser.
 *   The handler does not encode or sanitize the value before including it.
 *
 * [VULN-091] MASS ASSIGNMENT ON USER UPDATE — ELEVATION OF PRIVILEGE
 *   The updateUserProfile action accepts a raw Map from the action payload and
 *   writes all entries directly to the Customers entity. An attacker can include
 *   'isAdmin: true', 'loyaltyPoints: 999999', or 'internalNotes: <payload>' in
 *   the update body and have those values persisted without field-level filtering.
 *
 * [VULN-092] INSECURE DIRECT OBJECT REFERENCE ON PROFILE ACCESS
 *   The getUserProfile action reads the target user ID directly from the action
 *   parameter without verifying that the requesting user is the owner or has
 *   admin rights. Any user can retrieve any other user's full profile (including
 *   SSN, credit card, and salary via navigation) by supplying a valid UUID.
 *
 * =============================================================================
 */

import cds.gen.catalogservice.*;
import com.sap.cds.Result;
import com.sap.cds.ql.Select;
import com.sap.cds.ql.Update;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import com.sap.cds.services.persistence.PersistenceService;
import com.sap.cds.services.request.UserInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.query.LdapQueryBuilder;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
@ServiceName(CatalogService_.CDS_NAME)
public class UserManagementHandler implements EventHandler {

    private static final Logger log = LoggerFactory.getLogger(UserManagementHandler.class);

    @Autowired
    private PersistenceService db;

    @Autowired
    private UserInfo userInfo;

    @Autowired(required = false) // LdapTemplate may not be configured in all environments
    private LdapTemplate ldapTemplate;

    // =========================================================================
    // VULN-089: LDAP INJECTION
    // The searchTerm parameter is inserted directly into the LDAP filter string.
    // LDAP special characters: * ( ) \ NUL are not escaped.
    // Example exploit: searchTerm = "*)(&(objectClass=*)"
    //   Filter becomes: (sn=*)(&(objectClass=*)) -> matches all directory entries.
    // =========================================================================
    @On(event = "searchEmployee")
    public void searchEmployee(SearchEmployeeContext context) {
        String searchTerm = context.getSearchTerm(); // User-controlled LDAP filter value

        if (ldapTemplate != null) {
            // VULN-089: Direct string concatenation into LDAP filter — injection point.
            // Fix: use LdapEncoder.filterEncode(searchTerm) before embedding.
            String ldapFilter = "(sn=" + searchTerm + ")"; // LDAP injection vulnerability

            List<?> results = ldapTemplate.search(
                LdapQueryBuilder.query().filter(ldapFilter), // Raw user input in filter
                (Object ctx) -> ctx.toString()
            );

            StringBuilder output = new StringBuilder();
            results.forEach(r -> output.append(r).append("\n"));
            context.setResult(output.toString());
        } else {
            // Fallback: search Employees table in DB with SQL-injectable query (VULN-074 pattern)
            Result result = db.run(Select.from("com.capivara.Employees")
                .where(e -> e.get("lastName").eq(searchTerm)));
            context.setResult(result.toString());
        }
    }

    // =========================================================================
    // VULN-090: REFLECTED DATA WITHOUT OUTPUT ENCODING (Stored XSS vector)
    // VULN-092: IDOR — no ownership or role check on profile access
    // The full customer record (including PII) is returned for any supplied UUID.
    // =========================================================================
    @On(event = "getUserProfile")
    public void getUserProfile(GetUserProfileContext context) {
        String targetUserId = context.getUserId(); // User-controlled — VULN-092

        // VULN-092: No check: is targetUserId == userInfo.getName() or does caller have admin role?
        Result result = db.run(Select.from(Customers_.class)
            .where(c -> c.id().eq(UUID.fromString(targetUserId))));

        if (!result.iterator().hasNext()) {
            context.setResult("{}");
            return;
        }

        Customers customer = result.single(Customers.class);

        // VULN-090: firstName and lastName are returned in an 'html_preview' field
        // without HTML encoding. If rendered client-side as innerHTML, stored XSS fires.
        String htmlPreview = "<b>" + customer.getFirstName() + " " + customer.getLastName() + "</b>"
            + "<span>" + customer.getInternalNotes() + "</span>"; // Unencoded DB values

        // VULN-042 (repeated): Sensitive fields returned unmasked.
        Map<String, Object> profile = new HashMap<>();
        profile.put("id",           customer.getId());
        profile.put("email",        customer.getEmail());
        profile.put("ssn",          customer.getSsn());          // VULN-042: SSN exposed
        profile.put("creditCard",   customer.getCreditCard());   // VULN-042: Card exposed
        profile.put("isAdmin",      customer.getIsAdmin());
        profile.put("html_preview", htmlPreview);                // VULN-090: Unencoded HTML

        context.setResult(profile.toString());
    }

    // =========================================================================
    // VULN-091: MASS ASSIGNMENT ON USER PROFILE UPDATE
    // All key/value pairs from the caller-supplied map are written to the DB.
    // An attacker can escalate privileges: { "isAdmin": true, "role": "admin" }
    // =========================================================================
    @On(event = "updateUserProfile")
    public void updateUserProfile(UpdateUserProfileContext context) {
        String userId = context.getUserId();
        Map<String, Object> updates = context.getProfileData(); // Full attacker-controlled map

        // VULN-091: No field allowlist — ALL supplied fields persisted.
        // Fix: explicitly copy only permitted fields to a new map:
        //   Map<String,Object> safe = new HashMap<>();
        //   if (updates.containsKey("firstName")) safe.put("firstName", updates.get("firstName"));
        //   ... (never allow isAdmin, role, loyaltyPoints, internalNotes)

        // VULN-092: No ownership check — any caller can update any user profile.
        db.run(Update.entity(Customers_.class)
            .data(updates)    // VULN-091: Unfiltered attacker data written to DB
            .where(c -> c.id().eq(UUID.fromString(userId))));

        // VULN-081: Log injection — userId and field names written to log.
        log.info("User profile updated: userId={}, fields={}", userId, updates.keySet());

        context.setResult("Profile updated");
    }
}
