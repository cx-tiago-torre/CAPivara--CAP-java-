/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: db/schema.cds
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-001] MISSING @PersonalData ANNOTATIONS (CDS/GDPR)
 *   Entities containing personally identifiable information (PII) lack
 *   @PersonalData.EntitySemantics and @PersonalData.FieldSemantics annotations.
 *   The CAP framework uses these annotations to integrate with SAP Personal Data
 *   Manager and to enforce GDPR-compliant data handling (right-to-erasure,
 *   data retention). Without them, PII data is untracked and undiscoverable.
 *
 * [VULN-002] SENSITIVE DATA STORED WITHOUT ENCRYPTION ANNOTATIONS
 *   Highly sensitive fields (SSN, credit card numbers, passwords, bank account
 *   numbers) are defined as plain String types with no encryption annotation
 *   or masking directive. The @Core.Masked annotation and SAP Data Custodian
 *   integration are absent. Data is stored and returned in plaintext.
 *
 * [VULN-003] ROLE FLAG STORED ON USER-EDITABLE ENTITY (Privilege Escalation)
 *   The 'isAdmin' boolean flag is stored directly on the Customers entity.
 *   Since the entity is exposed via a CAP service without field-level
 *   restrictions (@restrict on the field), any user who can PATCH /Customers
 *   can escalate their own privileges by setting isAdmin=true.
 *
 * [VULN-004] FILE PATHS PERSISTED IN DATABASE (Path Traversal Amplification)
 *   The Documents entity stores the full server-side filePath as a String.
 *   Combined with insecure read handlers, this allows an attacker to store
 *   a manipulated path (e.g., ../../etc/passwd) and later trigger its retrieval.
 *
 * [VULN-005] SECURITY TOKENS STORED IN PLAINTEXT
 *   The UserTokens entity stores authentication tokens and password reset
 *   tokens as unencrypted, unhashed strings. If the database is compromised,
 *   all active sessions and pending resets are immediately exposed.
 *
 * [VULN-006] MISSING AUDIT TRAIL FOR SENSITIVE ENTITIES
 *   The schema does not use @changelog or integrate with the SAP Audit Log
 *   service at the model level. Changes to Customers, Employees, and Orders
 *   produce no automatic audit entries. Manual AuditLogs entity is used instead
 *   but is never populated (see handler vulnerabilities).
 *
 * [VULN-007] SYSTEM CONFIGURATION SECRETS IN DATABASE
 *   The SystemConfig entity is designed to store arbitrary key/value pairs
 *   including secrets (isSecret flag). Secrets are stored as plaintext values
 *   in the same table as non-sensitive config, with no encryption at rest.
 *
 * =============================================================================
 */

namespace com.capivara;

using { managed, cuid } from '@sap/cds/common';

// =============================================================================
// VULN-001 & VULN-002: No @PersonalData annotations; sensitive fields in plain text.
// A compliant definition would use:
//   @PersonalData.EntitySemantics: 'DataSubject'
//   @PersonalData.FieldSemantics:  'DataSubjectID'  (on ID field)
// and mark sensitive fields with @PersonalData.IsPotentiallySensitive.
// =============================================================================

// VULN-003: isAdmin stored on entity - any PATCH can escalate privileges.
entity Customers : cuid, managed {
    firstName       : String(100);
    lastName        : String(100);
    email           : String(255);
    phone           : String(50);
    ssn             : String(20);        // VULN-002: SSN stored as plaintext String
    creditCard      : String(20);        // VULN-002: Credit card stored as plaintext
    password        : String(255);       // VULN-002: Password stored as plaintext String
    dateOfBirth     : Date;
    address         : String(500);
    loyaltyPoints   : Integer default 0;
    isAdmin         : Boolean default false;  // VULN-003: Admin flag user can self-assign
    internalNotes   : String(1000);           // Internal field exposed publicly
    orders          : Association to many Orders on orders.customer = $self;
    documents       : Association to many Documents on documents.customer = $self;
}

entity Orders : cuid, managed {
    customer        : Association to Customers;
    orderDate       : DateTime;
    status          : String(50) default 'NEW';
    totalAmount     : Decimal(15,2);
    discount        : Decimal(5,2) default 0;  // User-manipulable financial field
    items           : Composition of many OrderItems on items.order = $self;
    internalComment : String(1000);             // Internal field exposed in public service
    approvedBy      : String(100);
}

entity OrderItems : cuid {
    order       : Association to Orders;
    product     : Association to Products;
    quantity    : Integer;
    unitPrice   : Decimal(15,2);
    discount    : Decimal(5,2) default 0;
}

entity Products : cuid, managed {
    name            : String(200);
    description     : String(2000);
    price           : Decimal(15,2);
    stock           : Integer default 0;
    category        : String(100);
    internalCode    : String(50);      // Internal field returned in public projection
    supplierPrice   : Decimal(15,2);   // Sensitive competitor pricing data
    secretFormula   : String(1000);    // Trade secret exposed via dynamic queries
}

entity Employees : cuid, managed {
    firstName           : String(100);
    lastName            : String(100);
    email               : String(255);
    salary              : Decimal(15,2);  // VULN-002: Salary exposed without restriction
    bankAccount         : String(50);     // VULN-002: Bank account in plaintext
    socialSecurity      : String(20);     // VULN-002: SSN in plaintext
    role                : String(50);
    department          : String(100);
    managerId           : UUID;
    performanceRating   : Integer;
    terminationDate     : Date;
}

// VULN-004: filePath stored in DB; used by file handlers to serve files.
entity Documents : cuid, managed {
    customer    : Association to Customers;
    fileName    : String(500);
    filePath    : String(1000);   // VULN-004: Full server path stored & returned
    fileContent : LargeBinary;
    mimeType    : String(100);
    uploadedBy  : String(100);
    isPublic    : Boolean default false;
    tags        : String(500);
}

entity AuditLogs : cuid {
    timestamp   : DateTime;
    userId      : String(100);
    action      : String(100);
    entityName  : String(100);
    entityId    : UUID;
    oldValues   : LargeString;
    newValues   : LargeString;
    ipAddress   : String(50);
}

// VULN-007: Secrets stored as plaintext in DB, same table as non-sensitive config.
entity SystemConfig : cuid {
    key      : String(100);
    value    : String(2000);   // VULN-007: Secret values stored as plaintext
    isSecret : Boolean default false;
}

// VULN-005: Auth tokens stored without hashing.
entity UserTokens : cuid {
    userId      : String(100);
    token       : String(500);    // VULN-005: Bearer token stored as plaintext
    expiresAt   : DateTime;
    resetToken  : String(500);    // VULN-005: Password-reset token stored as plaintext
    resetExpiry : DateTime;
}

// VULN-006: No @changelog annotation - CAP change-tracking not activated.
// Changes to financial/HR records produce zero audit trail.
entity TenantData : cuid, managed {
    tenantId    : String(100);
    dataKey     : String(200);
    dataValue   : LargeString;
    classification : String(50);
}
