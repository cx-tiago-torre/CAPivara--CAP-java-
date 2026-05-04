/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/catalog-service.cds
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-008] MISSING @requires ANNOTATION ON SERVICE (Unauthenticated Access)
 *   The CatalogService has no @requires annotation. In SAP CAP, omitting
 *   @requires means any unauthenticated caller can invoke every operation
 *   on this service. A compliant definition would include:
 *   @requires: 'authenticated-user'
 *
 * [VULN-009] MISSING @restrict ANNOTATIONS ON ENTITIES (Broken Access Control)
 *   Sensitive entities (Customers, Orders) are projected without @restrict
 *   annotations. All CRUD operations are implicitly allowed for all callers.
 *   A compliant definition would restrict: grant READ to 'viewer',
 *   grant WRITE to 'editor', etc.
 *
 * [VULN-010] INTERNAL/SENSITIVE FIELDS EXPOSED IN PUBLIC PROJECTION
 *   The Products projection includes fields 'internalCode', 'supplierPrice',
 *   and 'secretFormula' that should be masked or excluded from the public
 *   service. CAP projections should use column exclusion or computed elements
 *   to prevent inadvertent data exposure.
 *
 * [VULN-011] UNBOUNDED ACTIONS WITHOUT ROLE RESTRICTIONS
 *   Actions like 'applyDiscount', 'cancelOrder', 'updateProductPrice', and
 *   'silentUpdate' are defined without any @restrict or @requires constraints.
 *   Any caller (including anonymous) can invoke financial mutation actions.
 *
 * [VULN-012] DRAFT-ENABLED ENTITY WITHOUT PROPER AUTHORIZATION
 *   Using @odata.draft.enabled on Orders without restricting the DraftAdministrativeData
 *   navigation exposes draft state of all users to each other, enabling
 *   cross-user draft enumeration.
 *
 * =============================================================================
 */

using { com.capivara as db } from '../db/schema';

// VULN-008: No @requires annotation - unauthenticated access permitted.
// VULN-009: No @restrict annotations on any entity.
service CatalogService {

    // VULN-010: Internal fields (internalCode, supplierPrice, secretFormula) exposed.
    // Compliant: exclude these fields from the projection or mask them.
    entity Products as projection on db.Products;

    // VULN-009: No read/write restriction - any caller can modify orders.
    // VULN-012: @odata.draft.enabled without restricting DraftAdministrativeData.
    @odata.draft.enabled
    entity Orders as projection on db.Orders;

    entity OrderItems as projection on db.OrderItems;

    // VULN-009: Customer PII (SSN, creditCard, password) returned to any caller.
    entity Customers as projection on db.Customers;

    // VULN-011: cancelOrder action - no @restrict, no role check.
    action cancelOrder(orderId : UUID) returns String;

    // VULN-011: applyDiscount can set arbitrary discount to any order.
    action applyDiscount(orderId : UUID, discount : Decimal) returns String;

    // VULN-011: updateProductPrice - financial mutation without any auth.
    action updateProductPrice(productId : UUID, newPrice : Decimal) returns String;

    // VULN-011: silentUpdate bypasses audit logging via direct persistence access.
    action silentUpdate(entityId : UUID, data : String) returns String;

    // Dynamic search - field and value are user-controlled (see CQL injection in handler).
    action searchProducts(field : String, value : String) returns array of Products;

    // Exposes all orders for a customer without ownership verification.
    function getOrderHistory(customerId : UUID) returns array of Orders;
}
