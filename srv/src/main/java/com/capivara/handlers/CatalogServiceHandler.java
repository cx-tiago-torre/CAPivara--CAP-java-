package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/CatalogServiceHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-037] CQL INJECTION VIA CQL.parse() (CAP-Specific)
 *   User-supplied HTTP parameters are directly concatenated into a CQL string
 *   that is parsed with CQL.parse(). CQL (CAP Query Language) is analogous to
 *   SQL; injecting into it can modify WHERE clauses, bypass filters, or access
 *   columns across entity projections. This is the CAP-Java equivalent of SQL
 *   injection and is enabled by the CQL.parse(String) API.
 *   Exploit: GET /Products?filterField=1 eq 1 or 1&filterValue=anything
 *
 * [VULN-038] DYNAMIC FIELD NAME INJECTION VIA r.get(userInput) (CAP-Specific)
 *   The searchProducts action passes the user-supplied 'field' parameter directly
 *   to CqnPredicate via p.get(fieldName). This allows an attacker to query any
 *   column on the entity — including restricted fields like 'secretFormula' or
 *   'supplierPrice' — that would not appear in the standard projection.
 *   Exploit: POST /searchProducts { "field": "secretFormula", "value": "recipe" }
 *
 * [VULN-039] INSECURE DIRECT OBJECT REFERENCE (IDOR) — MISSING OWNERSHIP CHECK
 *   The Orders read handler never verifies that the requesting user owns the
 *   order being fetched. Any authenticated (or unauthenticated, per VULN-008)
 *   caller who knows a valid Order UUID can retrieve any order with full details.
 *
 * [VULN-040] MISSING AUTHORIZATION CHECK IN ACTION HANDLER (CAP Action)
 *   The cancelOrder action handler never calls userInfo.isAuthenticated() or
 *   checks that the caller owns the target order. Any caller can cancel any order.
 *
 * [VULN-041] MASS ASSIGNMENT — NO FIELD FILTERING ON CREATE/UPDATE
 *   The beforeCreate and beforeUpdate handlers pass the full CQN entry map
 *   directly to the database without removing or validating fields. An attacker
 *   can set 'discount', 'totalAmount', 'approvedBy', or 'internalComment' in
 *   a POST body and have them persisted directly.
 *
 * [VULN-042] EXCESSIVE DATA EXPOSURE — PII RETURNED WITHOUT MASKING
 *   The afterRead handler for Customers never removes or masks sensitive fields
 *   (ssn, creditCard, password, internalNotes). All PII is returned verbatim
 *   in every GET /Customers response regardless of caller role.
 *
 * [VULN-043] MISSING PAGINATION — FULL TABLE SCAN (Denial of Service)
 *   The readAllProducts handler executes Select.from(Products_.class) with no
 *   TOP clause. An attacker can trigger a full table scan of any size by issuing
 *   GET /Products without $top, exhausting memory and database connections.
 *
 * [VULN-044] @readonly ANNOTATION BYPASS VIA DIRECT PersistenceService ACCESS
 *   The updateProductPrice handler targets PersistenceService directly instead
 *   of going through the CatalogService CdsService instance. This bypasses the
 *   @readonly annotation that would be enforced by the CAP service layer, allowing
 *   writes to entities that are declared read-only in the service definition.
 *
 * [VULN-045] CROSS-TENANT DATA LEAKAGE — MISSING TENANT FILTER (CAP Multitenancy)
 *   The readTenantData handler queries TenantData without appending a tenant
 *   filter derived from the current RequestContext. In a multi-tenant CAP
 *   deployment, all tenant rows are returned together, leaking one tenant's
 *   data to another.
 *
 * [VULN-046] AUDIT LOG BYPASS VIA PersistenceService (CAP-Specific)
 *   The silentUpdate handler writes data changes directly through PersistenceService
 *   rather than through the CdsService layer. CAP's built-in audit logging hooks
 *   (@sap/cds-audit-logging) only intercept events at the CdsService level;
 *   direct persistence calls are invisible to the audit trail.
 *
 * [VULN-047] UNVALIDATED OData $orderby — COLUMN PROBING AND DOS
 *   The applyUserSort handler reads the raw $orderby parameter from the HTTP
 *   request and appends it to the CQL query without validation. An attacker
 *   can enumerate all column names (receiving different error messages for
 *   valid vs. invalid columns) or cause expensive disk sorts via crafted fields.
 *
 * [VULN-048] UNBOUNDED $expand DEPTH — RESOURCE EXHAUSTION (CAP OData)
 *   The beforeReadCustomers handler performs no check on the depth of the
 *   incoming CQN expand tree. A crafted OData URL with nested $expand chains
 *   (Orders -> Items -> Product -> ... ) causes exponential JOIN growth.
 *   Exploit: GET /Customers?$expand=orders($expand=items($expand=product))
 *
 * [VULN-049] ASSOCIATION NAVIGATION WITHOUT AUTHORIZATION CHECK
 *   Products are linked to Employees via an internal 'managedBy' association.
 *   The afterReadProducts handler does not check whether the caller is allowed
 *   to navigate to the Employees entity, leaking salary and SSN data.
 *
 * =============================================================================
 */

import cds.gen.catalogservice.*;
import com.sap.cds.Result;
import com.sap.cds.ql.CQL;
import com.sap.cds.ql.Select;
import com.sap.cds.ql.Update;
import com.sap.cds.ql.cqn.CqnSelect;
import com.sap.cds.ql.cqn.CqnUpdate;
import com.sap.cds.services.cds.CdsReadEventContext;
import com.sap.cds.services.cds.CdsCreateEventContext;
import com.sap.cds.services.cds.CqnService;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.After;
import com.sap.cds.services.handler.annotations.Before;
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

@Component
@ServiceName(CatalogService_.CDS_NAME)
public class CatalogServiceHandler implements EventHandler {

    @Autowired
    private PersistenceService db;

    @Autowired
    private UserInfo userInfo;

    // =========================================================================
    // VULN-037: CQL INJECTION
    // User-controlled HTTP parameters are concatenated into a CQL string and
    // parsed with CQL.parse(). An attacker can inject arbitrary CQL clauses.
    // Example exploit: filterField=stock > 0 or 1&filterValue=x
    //   Resulting CQL: SELECT from com.capivara.Products WHERE stock > 0 or 1 = 'x'
    //   -> Returns all products regardless of intended filter.
    // =========================================================================
    @On(event = CqnService.EVENT_READ, entity = Products_.CDS_NAME)
    public void readProductsVulnerable(CdsReadEventContext context) {
        HttpServletRequest request =
            ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
        String filterField = request.getParameter("filterField");
        String filterValue = request.getParameter("filterValue");

        if (filterField != null && filterValue != null) {
            // VULN-037: Direct string concatenation into CQL — injectable.
            String cql = "SELECT from com.capivara.Products WHERE "
                + filterField + " = '" + filterValue + "'";
            CqnSelect select = CQL.parse(cql);  // Executes attacker-controlled CQL
            Result result = db.run(select);
            context.setResult(result);
            context.setCompleted();
        }
    }

    // =========================================================================
    // VULN-038: DYNAMIC FIELD NAME INJECTION VIA p.get(fieldName)
    // The user-supplied 'field' parameter is used as the column name in the
    // CQN predicate. This bypasses projection-level field restrictions because
    // PersistenceService queries operate on the raw entity, not the service projection.
    // Example exploit: POST /searchProducts { "field": "secretFormula", "value": "x" }
    // =========================================================================
    @On(event = "searchProducts")
    public void searchProducts(SearchProductsContext context) {
        String searchField = context.getField();   // User-controlled field name
        String searchValue = context.getValue();   // User-controlled value

        // VULN-038: p.get(searchField) allows attacker to query any column.
        CqnSelect select = Select.from(Products_.class)
            .where(p -> p.get(searchField).eq(searchValue));  // Dynamic field injection
        Result result = db.run(select);
        context.setResult(result.listOf(Products.class));
    }

    // =========================================================================
    // VULN-039: INSECURE DIRECT OBJECT REFERENCE — NO OWNERSHIP CHECK
    // Any caller who supplies a valid Order UUID receives the full order details,
    // regardless of whether the order belongs to them.
    // =========================================================================
    @Before(event = CqnService.EVENT_READ, entity = Orders_.CDS_NAME)
    public void checkOrderAccess(CdsReadEventContext context) {
        // VULN-039: Missing ownership check.
        // Fix: augment the CQN predicate with:
        //   .where(o -> o.customer_ID().eq(userInfo.getName()))
        // Without this, any caller can read GET /Orders(any-uuid).
    }

    // =========================================================================
    // VULN-040: MISSING AUTHORIZATION CHECK IN ACTION HANDLER
    // cancelOrder never checks authentication or order ownership.
    // =========================================================================
    @On(event = "cancelOrder")
    public void cancelOrder(CancelOrderContext context) {
        // VULN-040: No userInfo.isAuthenticated() call.
        // VULN-040: No ownership check: is this order owned by the current caller?
        String orderId = context.getOrderId();

        CqnUpdate update = Update.entity(Orders_.class)
            .data("status", "CANCELLED")
            .where(o -> o.id().eq(UUID.fromString(orderId)));
        db.run(update);
        context.setResult("Order cancelled");
    }

    // =========================================================================
    // VULN-041: MASS ASSIGNMENT — ALL FIELDS ACCEPTED ON CREATE
    // The CQN entry map from the OData POST body is passed directly to the DB.
    // An attacker can POST { "totalAmount": 0, "discount": 100, "approvedBy": "attacker" }
    // and have all of those values persisted verbatim.
    // =========================================================================
    @Before(event = CqnService.EVENT_CREATE, entity = Orders_.CDS_NAME)
    public void beforeCreateOrder(CdsCreateEventContext context) {
        // VULN-041: No field filtering performed here.
        // Fix: create an allowed-list map and only copy permitted fields:
        //   Map<String,Object> safe = new HashMap<>();
        //   safe.put("customer_ID", entry.get("customer_ID"));
        //   ...
        // Without filtering, sensitive/computed fields (totalAmount, approvedBy)
        // are accepted directly from the client payload.
    }

    // =========================================================================
    // VULN-042: EXCESSIVE DATA EXPOSURE — SENSITIVE FIELDS RETURNED UNMASKED
    // ssn, creditCard, password, internalNotes are returned in every response.
    // =========================================================================
    @After(event = CqnService.EVENT_READ, entity = Customers_.CDS_NAME)
    public void afterReadCustomers(CdsReadEventContext context, List<Customers> customers) {
        // VULN-042: No masking or removal of sensitive fields.
        // Fix: customers.forEach(c -> { c.setSsn(null); c.setCreditCard(null); ... });
        // Without this, GET /Customers returns plaintext SSNs and credit card numbers.
    }

    // =========================================================================
    // VULN-043: MISSING PAGINATION — FULL TABLE SCAN (DoS)
    // No TOP/LIMIT clause; the entire Products table is loaded into memory.
    // =========================================================================
    @On(event = CqnService.EVENT_READ, entity = Products_.CDS_NAME)
    public void readAllProductsNoPaging(CdsReadEventContext context) {
        // VULN-043: No limit on result size. Equivalent to SELECT * FROM Products.
        // Fix: CqnSelect select = Select.from(Products_.class).limit(100, 0);
        CqnSelect select = Select.from(Products_.class);  // Unbounded
        Result result = db.run(select);
        context.setResult(result);
        context.setCompleted();
    }

    // =========================================================================
    // VULN-044: @readonly BYPASS VIA DIRECT PersistenceService ACCESS
    // Using db (PersistenceService) directly skips the CdsService event chain
    // where @readonly is enforced. The update succeeds regardless.
    // =========================================================================
    @On(event = "updateProductPrice")
    public void updateProductPrice(UpdateProductPriceContext context) {
        String productId = context.getProductId();
        Double newPrice = context.getNewPrice();

        // VULN-044: PersistenceService bypasses service-layer @readonly enforcement.
        // Fix: use the CatalogService CdsService instance, which checks annotations.
        CqnUpdate update = Update.entity(Products_.class)
            .data("price", newPrice)
            .where(p -> p.id().eq(UUID.fromString(productId)));
        db.run(update);  // Direct persistence — @readonly annotation ignored
    }

    // =========================================================================
    // VULN-045: CROSS-TENANT DATA LEAKAGE — NO TENANT FILTER
    // TenantData rows for all tenants are returned together.
    // =========================================================================
    @On(event = CqnService.EVENT_READ, entity = "CatalogService.TenantData")
    public void readTenantData(CdsReadEventContext context) {
        // VULN-045: No tenant isolation filter applied.
        // Fix: inject RequestContext and filter by currentTenantId:
        //   .where(t -> t.get("tenantId").eq(requestContext.getTenantId()))
        CqnSelect select = Select.from("com.capivara.TenantData"); // Returns ALL tenants' data
        Result result = db.run(select);
        context.setResult(result);
        context.setCompleted();
    }

    // =========================================================================
    // VULN-046: AUDIT LOG BYPASS VIA DIRECT PersistenceService (CAP-Specific)
    // Changes via PersistenceService are invisible to cds-audit-logging hooks.
    // =========================================================================
    @On(event = "silentUpdate")
    public void silentUpdate(SilentUpdateContext context) {
        String entityId = context.getEntityId();
        // context.getData() returns raw JSON string; deserialized here
        Map<String, Object> newData = parseJsonUnsafe(context.getData()); // see VULN-065

        // VULN-046: PersistenceService.run() bypasses the CdsService event chain.
        // CAP audit log interceptors (@Before/@After hooks of the CdsService) never fire.
        CqnUpdate update = Update.entity("com.capivara.Customers")
            .data(newData)
            .where(c -> c.get("ID").eq(entityId));
        db.run(update);  // Invisible to audit trail
        context.setResult("Updated silently");
    }

    // =========================================================================
    // VULN-047: UNVALIDATED $orderby — COLUMN PROBING AND RESOURCE EXHAUSTION
    // =========================================================================
    @Before(event = CqnService.EVENT_READ, entity = Products_.CDS_NAME)
    public void applyUserSort(CdsReadEventContext context) {
        HttpServletRequest request =
            ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
        String orderBy = request.getParameter("$orderby");

        if (orderBy != null) {
            // VULN-047: No validation of the column name or direction.
            // Valid column -> sorted result; invalid column -> error message leaks schema.
            // Fix: validate orderBy against an allowed-list of column names.
            String cql = "SELECT from com.capivara.Products ORDER BY " + orderBy;
            CqnSelect select = CQL.parse(cql);  // Column probing / DoS via expensive sort
            Result result = db.run(select);
            context.setResult(result);
            context.setCompleted();
        }
    }

    // =========================================================================
    // VULN-048: UNBOUNDED $expand DEPTH — RESOURCE EXHAUSTION
    // CAP processes nested $expand recursively. No depth limit is checked here.
    // =========================================================================
    @Before(event = CqnService.EVENT_READ, entity = Customers_.CDS_NAME)
    public void beforeReadCustomers(CdsReadEventContext context) {
        // VULN-048: The CQN expand tree depth is never inspected.
        // Fix: use CqnAnalyzer to count expand levels and reject if depth > 3.
        // Without the check, deeply nested $expand causes N+1 queries and OOM errors.
    }

    // =========================================================================
    // VULN-049: ASSOCIATION NAVIGATION WITHOUT AUTHORIZATION CHECK
    // =========================================================================
    @After(event = CqnService.EVENT_READ, entity = Products_.CDS_NAME)
    public void afterReadProducts(CdsReadEventContext context, List<Products> products) {
        // VULN-049: Products may include association data from restricted Employees entity.
        // The handler never checks if the caller has permission to view employee data.
        // Fix: check if the CQN expand includes sensitive associations and reject or strip them.
    }

    // =========================================================================
    // VULN-046 helper — intentionally unsafe JSON parsing (no schema validation)
    // =========================================================================
    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJsonUnsafe(String json) {
        // Simplified: in real code this would use ObjectMapper without type constraints.
        // The returned map contains whatever keys/values the caller supplied.
        return new HashMap<>();
    }
}
