package com.capivara;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/Application.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-022] H2 CONSOLE ENABLED AND ACCESSIBLE FROM ALL HOSTS
 *   The H2 in-memory database web console is enabled programmatically and
 *   configured to allow connections from any host (web-allow-others=true).
 *   This gives any network-reachable attacker full SQL access to the database,
 *   bypassing all CAP service-layer authorization.
 *
 * [VULN-023] DEBUG PROFILE ACTIVATED AT STARTUP
 *   The application forcibly activates the 'debug' Spring profile at startup.
 *   Combined with the logging configuration (VULN-027), this causes all SQL
 *   queries (including parameterized values), JWT tokens, and HTTP headers
 *   to be written to logs — creating sensitive data leakage.
 *
 * =============================================================================
 */

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.ServletComponentScan;

@SpringBootApplication
@ServletComponentScan
public class Application {

    public static void main(String[] args) {
        // VULN-022: H2 console enabled and accessible from any remote host.
        // Grants full unauthenticated SQL access to the in-memory database.
        System.setProperty("spring.h2.console.enabled", "true");
        System.setProperty("spring.h2.console.settings.web-allow-others", "true");

        // VULN-023: Debug profile activated unconditionally in production entry point.
        // Enables verbose logging of queries, tokens, and request details.
        SpringApplication app = new SpringApplication(Application.class);
        app.setAdditionalProfiles("debug");
        app.run(args);
    }
}
