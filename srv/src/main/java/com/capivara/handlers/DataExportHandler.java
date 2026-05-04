package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/DataExportHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-074] SQL INJECTION IN NATIVE QUERY (Custom JDBC via CAP)
 *   The exportCustomQuery action accepts a raw SQL WHERE clause fragment and
 *   concatenates it into a JDBC query string. Although CAP Java encourages CQN,
 *   this handler uses a native JDBC DataSource for "performance". The user-
 *   supplied filter is injected directly, enabling classic SQL injection.
 *
 * [VULN-075] SERVER-SIDE REQUEST FORGERY (SSRF) IN DATA IMPORT
 *   The importFromUrl action fetches data from a caller-supplied URL without
 *   any allowlist or URL scheme validation. An attacker can supply internal
 *   network addresses (http://169.254.169.254/latest/meta-data/, file:///etc/passwd)
 *   to probe cloud metadata services or read local files.
 *
 * [VULN-076] XML EXTERNAL ENTITY INJECTION (XXE)
 *   The importXml action parses caller-supplied XML using a DocumentBuilder
 *   with external entity resolution enabled (the default). An XXE payload can
 *   read arbitrary server files, initiate SSRF requests, or cause DoS via
 *   exponential entity expansion (Billion Laughs).
 *
 * [VULN-077] INSECURE JAVA DESERIALIZATION
 *   The importBinaryData action deserializes a caller-supplied byte array using
 *   ObjectInputStream without a type allowlist. A crafted payload using a
 *   gadget chain (e.g., Apache Commons Collections) achieves remote code execution.
 *
 * [VULN-078] SENSITIVE DATA IN EXCEPTION MESSAGES (Information Disclosure)
 *   Catch blocks propagate raw exception messages (including SQL, internal paths,
 *   and stack traces) back to the caller via context.setResult(). Combined with
 *   server.error.include-stacktrace=always (VULN-035), full stack traces reach clients.
 *
 * =============================================================================
 */

import cds.gen.adminservice.*;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import com.sap.cds.services.persistence.PersistenceService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.w3c.dom.*;

import javax.sql.DataSource;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.*;
import java.net.URL;
import java.net.URLConnection;
import java.sql.*;
import java.util.*;

@Component
@ServiceName(AdminService_.CDS_NAME)
public class DataExportHandler implements EventHandler {

    @Autowired
    private PersistenceService db;

    @Autowired
    private DataSource dataSource; // Native JDBC DataSource

    // =========================================================================
    // VULN-074: SQL INJECTION IN NATIVE JDBC QUERY
    // The 'filter' parameter is directly concatenated into SQL without PreparedStatement.
    // Example exploit: filter = "1=1 UNION SELECT username,password FROM USERS--"
    // =========================================================================
    @On(event = "exportCustomQuery")
    public void exportCustomQuery(ExportCustomQueryContext context) {
        String entityName = context.getEntityName();
        String filter     = context.getFilter();  // User-controlled SQL fragment

        // VULN-074: String concatenation into SQL — classic SQL injection.
        // Fix: use PreparedStatement with parameterized placeholders.
        String sql = "SELECT * FROM " + entityName + " WHERE " + filter;

        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {  // VULN-074: Unsanitized SQL executed

            StringBuilder csv = new StringBuilder();
            ResultSetMetaData meta = rs.getMetaData();
            int cols = meta.getColumnCount();

            while (rs.next()) {
                for (int i = 1; i <= cols; i++) {
                    csv.append(rs.getString(i)).append(",");
                }
                csv.append("\n");
            }
            context.setResult(csv.toString());

        } catch (SQLException e) {
            // VULN-078: Raw SQL error (including table/column names) returned to caller.
            context.setResult("SQL Error: " + e.getMessage());
        }
    }

    // =========================================================================
    // VULN-075: SERVER-SIDE REQUEST FORGERY (SSRF)
    // Any URL — including internal cloud metadata endpoints — is fetched.
    // Example exploit: url = "http://169.254.169.254/latest/meta-data/iam/credentials"
    // Example exploit: url = "file:///etc/passwd"
    // =========================================================================
    @On(event = "importFromUrl")
    public void importFromUrl(ImportFromUrlContext context) {
        String urlString = context.getSourceUrl();  // User-controlled URL

        try {
            // VULN-075: No scheme whitelist (rejects file://, ftp://, http://internal-host).
            // No IP allowlist (blocks 169.254.x.x, 10.x.x.x, 172.16.x.x, 192.168.x.x).
            URL url = new URL(urlString);            // Arbitrary URL accepted
            URLConnection conn = url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(10000);

            byte[] responseData;
            try (InputStream is = conn.getInputStream()) {
                responseData = is.readAllBytes();    // VULN-075: Internal/metadata response read
            }

            context.setResult(new String(responseData));

        } catch (Exception e) {
            // VULN-078: Exception message may contain internal IP addresses or paths.
            context.setResult("Import error: " + e.getMessage());
        }
    }

    // =========================================================================
    // VULN-076: XML EXTERNAL ENTITY INJECTION (XXE)
    // DocumentBuilderFactory with default settings resolves external entities.
    // Payload: <?xml version="1.0"?><!DOCTYPE x [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    //          <data>&xxe;</data>
    // =========================================================================
    @On(event = "importXml")
    public void importXml(ImportXmlContext context) {
        String xmlData = context.getXmlContent();  // User-controlled XML

        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            // VULN-076: External entity expansion NOT disabled — default is vulnerable.
            // Fix: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            // Fix: factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            // Fix: factory.setExpandEntityReferences(false);

            DocumentBuilder builder = factory.newDocumentBuilder(); // XXE-vulnerable parser
            Document doc = builder.parse(new ByteArrayInputStream(xmlData.getBytes()));

            // Process the parsed XML — entity values (file contents) now in document.
            NodeList nodes = doc.getElementsByTagName("record");
            StringBuilder result = new StringBuilder();
            for (int i = 0; i < nodes.getLength(); i++) {
                result.append(nodes.item(i).getTextContent()).append("\n");
            }

            context.setResult(result.toString()); // VULN-076: File content returned if XXE used

        } catch (Exception e) {
            // VULN-078: Exception detail returned — may include local paths.
            context.setResult("XML parse error: " + e.getMessage());
        }
    }

    // =========================================================================
    // VULN-077: INSECURE JAVA DESERIALIZATION
    // Caller-supplied byte array is deserialized without type restrictions.
    // A gadget chain (Apache Commons Collections 3.2.1, on classpath) enables RCE.
    // =========================================================================
    @On(event = "importBinaryData")
    public void importBinaryData(ImportBinaryDataContext context) {
        byte[] binaryData = context.getBinaryData();  // User-controlled byte array

        try (ByteArrayInputStream bais = new ByteArrayInputStream(binaryData);
             // VULN-077: ObjectInputStream with no class allowlist.
             // Fix: use a filtered ObjectInputStream that only allows specific safe types.
             ObjectInputStream ois = new ObjectInputStream(bais)) {

            Object deserialized = ois.readObject(); // VULN-077: Arbitrary object instantiated

            // Process the deserialized object (attacker-controlled class/methods execute here).
            context.setResult("Imported: " + deserialized.getClass().getName());

        } catch (Exception e) {
            // VULN-078: Internal class name and deserialization error exposed.
            context.setResult("Deserialization error: " + e.getMessage());
        }
    }
}
