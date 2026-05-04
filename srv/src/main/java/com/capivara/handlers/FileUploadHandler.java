package com.capivara.handlers;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/handlers/FileUploadHandler.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-058] PATH TRAVERSAL IN FILE UPLOAD
 *   The uploaded filename is used directly to construct the server-side file
 *   path without sanitization. An attacker can upload a file with a name like
 *   "../../etc/cron.d/backdoor" and overwrite arbitrary files on the filesystem.
 *
 * [VULN-059] UNRESTRICTED FILE TYPE UPLOAD
 *   No MIME type or file extension validation is performed. An attacker can
 *   upload executable files (.jsp, .jar, .sh, .war) that could be executed
 *   by the server if placed in a web-accessible or executable directory.
 *
 * [VULN-060] ZIP SLIP — ARBITRARY FILE WRITE VIA ZIP ENTRY PATH TRAVERSAL
 *   The zip extraction handler writes entries using the raw zip entry name
 *   without canonicalizing the path. A crafted zip with entries like
 *   "../../app/WEB-INF/web.xml" overwrites server configuration files.
 *
 * [VULN-061] MISSING FILE SIZE VALIDATION (Denial of Service)
 *   No maximum file size is enforced before reading the entire upload into memory
 *   (IOUtils.toByteArray). An attacker can upload a multi-GB file to exhaust
 *   JVM heap and crash the application.
 *
 * [VULN-062] INSECURE TEMPORARY FILE CREATION
 *   Temporary files are created in the system temp directory with a predictable
 *   naming scheme (prefix + UUID). On shared systems this can lead to race
 *   conditions (TOCTOU) or information disclosure if the temp directory is
 *   world-readable.
 *
 * [VULN-063] DIRECTORY LISTING VIA CRAFTED FILENAME
 *   The getFile handler constructs the file path from a user-supplied 'fileName'
 *   parameter without validation. Requesting a directory path causes
 *   java.io.File.listFiles() output to be returned, revealing directory contents.
 *
 * [VULN-064] SERVER-SIDE FILE READ — ARBITRARY FILE DISCLOSURE
 *   The downloadDocument action reads the filePath column from the Documents
 *   entity (which is user-supplied, per VULN-004) and returns the file content.
 *   By creating a Document record with filePath="/etc/passwd", an attacker can
 *   read any file readable by the application OS user.
 *
 * [VULN-065] MISSING VIRUS / MALWARE SCAN BEFORE PERSISTENCE
 *   Uploaded file content is persisted to the database (LargeBinary column) and
 *   stored on disk without any antivirus or malware scanning step. Malicious
 *   payloads (e.g., Office macros, polyglot files) are stored and served back.
 *
 * =============================================================================
 */

import cds.gen.catalogservice.*;
import com.sap.cds.Result;
import com.sap.cds.ql.Insert;
import com.sap.cds.ql.Select;
import com.sap.cds.services.cds.CqnService;
import com.sap.cds.services.handler.EventHandler;
import com.sap.cds.services.handler.annotations.On;
import com.sap.cds.services.handler.annotations.ServiceName;
import com.sap.cds.services.persistence.PersistenceService;
import org.apache.commons.io.IOUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

@Component
@ServiceName(CatalogService_.CDS_NAME)
public class FileUploadHandler implements EventHandler {

    // VULN-058: Base upload directory — path traversal can escape this.
    private static final String UPLOAD_DIR = "/tmp/capivara/uploads/";

    @Autowired
    private PersistenceService db;

    // =========================================================================
    // VULN-058: PATH TRAVERSAL IN FILE UPLOAD
    // The caller-supplied filename is appended directly to UPLOAD_DIR.
    // Filename "../../etc/cron.d/backdoor" writes to /etc/cron.d/backdoor.
    // =========================================================================
    @On(event = "uploadDocument")
    public void uploadDocument(UploadDocumentContext context) throws IOException {
        String fileName = context.getFileName();   // User-controlled filename
        byte[] content  = context.getContent();    // User-controlled content

        // VULN-059: No MIME type or extension validation.
        // VULN-061: No file size check before allocating content byte array.
        // VULN-058: Path is constructed from user input without canonicalization.
        String filePath = UPLOAD_DIR + fileName;   // TRAVERSAL: ../../etc/passwd
        File targetFile = new File(filePath);

        // VULN-058: No check that targetFile is inside UPLOAD_DIR.
        // Fix: String canonical = targetFile.getCanonicalPath();
        //      if (!canonical.startsWith(new File(UPLOAD_DIR).getCanonicalPath())) throw ...
        targetFile.getParentFile().mkdirs();
        Files.write(targetFile.toPath(), content); // Arbitrary file write

        // VULN-065: Content persisted with no virus scan.
        // VULN-004: Full server path stored in the DB Documents table.
        Map<String, Object> doc = new HashMap<>();
        doc.put("fileName", fileName);
        doc.put("filePath", filePath);   // VULN-004: Raw server path stored
        doc.put("fileContent", content); // VULN-065: No malware check
        doc.put("mimeType", context.getMimeType()); // VULN-059: Unvalidated MIME type stored
        doc.put("uploadedBy", context.getUploadedBy());
        db.run(Insert.into("com.capivara.Documents").entry(doc));

        context.setResult("Uploaded: " + filePath);
    }

    // =========================================================================
    // VULN-060: ZIP SLIP — ARBITRARY FILE WRITE VIA CRAFTED ZIP ARCHIVE
    // Zip entries with names like "../../web.xml" are written outside UPLOAD_DIR.
    // =========================================================================
    @On(event = "extractZipArchive")
    public void extractZipArchive(ExtractZipArchiveContext context) throws IOException {
        byte[] zipData = context.getZipData();
        String targetDir = UPLOAD_DIR + context.getTargetFolder(); // Also path-traversal vulnerable

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipData))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();

                // VULN-060: Zip entry name used directly without path validation.
                // An entry named "../../etc/cron.d/evil" writes to /etc/cron.d/evil.
                File outFile = new File(targetDir + File.separator + entryName);

                // VULN-060: No canonical path check to prevent escape from targetDir.
                if (entry.isDirectory()) {
                    outFile.mkdirs();
                } else {
                    outFile.getParentFile().mkdirs();
                    // VULN-061: No size limit; a zip bomb can fill disk/memory.
                    byte[] buffer = IOUtils.toByteArray(zis);  // Reads entire entry into heap
                    Files.write(outFile.toPath(), buffer);      // Writes to attacker-chosen path
                }
                zis.closeEntry();
            }
        }
        context.setResult("Extracted to: " + targetDir);
    }

    // =========================================================================
    // VULN-063: DIRECTORY LISTING & VULN-064: ARBITRARY FILE READ
    // The filePath from the Documents DB record is read from disk and returned.
    // =========================================================================
    @On(event = "downloadDocument")
    public void downloadDocument(DownloadDocumentContext context) throws IOException {
        UUID docId = context.getDocumentId();

        // Retrieve the document record — filePath may be attacker-controlled (VULN-004).
        Result result = db.run(Select.from("com.capivara.Documents")
            .where(d -> d.get("ID").eq(docId)));

        if (!result.iterator().hasNext()) {
            context.setResult(null);
            return;
        }

        String filePath = (String) result.single().get("filePath"); // Raw DB path

        // VULN-064: No validation that filePath is within the upload directory.
        // An attacker who created a Documents record with filePath="/etc/passwd"
        // receives the content of /etc/passwd in the response.
        File file = new File(filePath);

        // VULN-063: If filePath is a directory, listing is returned.
        if (file.isDirectory()) {
            String listing = Arrays.toString(file.list()); // Directory listing exposed
            context.setResult(listing.getBytes());
            return;
        }

        // VULN-064: Arbitrary file read — no allowlist or path restriction.
        byte[] fileContent = Files.readAllBytes(file.toPath());
        context.setResult(fileContent);
    }

    // =========================================================================
    // VULN-062: PREDICTABLE TEMPORARY FILE PATH
    // The temp file name is based on a system timestamp rather than a
    // cryptographically secure random value. On shared systems, another process
    // can race to read or replace the temp file before it is consumed.
    // =========================================================================
    @On(event = "processUploadedFile")
    public void processUploadedFile(ProcessUploadedFileContext context) throws IOException {
        byte[] content = context.getContent();

        // VULN-062: Predictable name; should use Files.createTempFile() with SecureRandom.
        String tempFileName = "/tmp/capivara_upload_" + System.currentTimeMillis() + ".tmp";
        File tempFile = new File(tempFileName);

        // VULN-062: File created with default permissions (potentially world-readable).
        Files.write(tempFile.toPath(), content);

        // ... process tempFile ...

        // File may not be deleted on exception (no try-finally), leaving sensitive data in /tmp.
        tempFile.delete();

        context.setResult("Processed");
    }
}
