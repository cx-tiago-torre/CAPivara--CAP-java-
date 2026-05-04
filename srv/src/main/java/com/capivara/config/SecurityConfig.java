package com.capivara.config;

/*
 * =============================================================================
 * CAPivara - Vulnerable CAP Java Application
 * File: srv/src/main/java/com/capivara/config/SecurityConfig.java
 * =============================================================================
 *
 * VULNERABILITIES IN THIS FILE:
 *
 * [VULN-024] CSRF PROTECTION DISABLED
 *   Cross-Site Request Forgery protection is explicitly disabled via
 *   csrf(csrf -> csrf.disable()). This allows malicious websites to issue
 *   state-changing requests (orders, profile updates, admin actions) on
 *   behalf of authenticated CAP service users.
 *
 * [VULN-025] OVERLY PERMISSIVE CORS CONFIGURATION (Wildcard Origin)
 *   AllowedOrigins is set to "*" while AllowCredentials is set to true.
 *   This combination is rejected by most browsers but signals an intent
 *   to allow any origin. When using specific allowed origins with credentials,
 *   it enables cross-site authenticated requests from attacker-controlled pages.
 *
 * [VULN-026] ALL ENDPOINTS PERMITTED WITHOUT AUTHENTICATION
 *   The security filter chain uses .anyRequest().permitAll(), meaning Spring
 *   Security performs no authentication enforcement. The CAP mock users
 *   (from application.yaml) provide a false sense of security.
 *
 * [VULN-027] CLICKJACKING PROTECTION DISABLED
 *   frameOptions is set to disable(), removing the X-Frame-Options header.
 *   This allows the application to be embedded in iframes on malicious pages,
 *   enabling clickjacking attacks against OData form actions.
 *
 * [VULN-028] MISSING SECURITY HEADERS
 *   No Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options,
 *   or Referrer-Policy headers are configured. The Spring Security defaults for
 *   these headers are explicitly overridden/removed.
 *
 * [VULN-029] SPRING ACTUATOR AND H2 CONSOLE WHITELISTED WITHOUT AUTHENTICATION
 *   The /actuator/** and /h2-console/** paths are added to permitAll(),
 *   ensuring management endpoints (heapdump, env, shutdown) and the database
 *   console are accessible to unauthenticated callers.
 *
 * =============================================================================
 */

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.Arrays;
import java.util.Collections;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // VULN-024: CSRF protection completely disabled.
            .csrf(csrf -> csrf.disable())

            // VULN-025: Wildcard CORS with credentials flag.
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))

            // VULN-026 & VULN-029: All requests permitted; actuator and H2 explicitly whitelisted.
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/**").permitAll()      // VULN-029: Actuator open
                .requestMatchers("/h2-console/**").permitAll()    // VULN-029: H2 console open
                .requestMatchers("/odata/v4/AdminService/**").permitAll()  // VULN-026: Admin API open
                .requestMatchers("/api/**").permitAll()
                .anyRequest().permitAll()                          // VULN-026: Everything else also open
            )

            // VULN-027 & VULN-028: Security headers disabled/removed.
            .headers(headers -> headers
                .frameOptions(frame -> frame.disable())           // VULN-027: Clickjacking enabled
                .contentSecurityPolicy(csp -> csp                // VULN-028: Permissive CSP
                    .policyDirectives("default-src *; script-src * 'unsafe-inline' 'unsafe-eval'"))
                // Missing: hsts(), xssProtection(), referrerPolicy(), permissionsPolicy()
            );

        return http.build();
    }

    // VULN-025: Wildcard origin with credentials allowed — any site can make
    // authenticated cross-origin requests to this CAP OData service.
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();

        // Wildcard origin means any website can call this service.
        configuration.setAllowedOriginPatterns(Collections.singletonList("*"));
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"));
        configuration.setAllowedHeaders(Collections.singletonList("*"));   // Any request header
        configuration.setExposedHeaders(Arrays.asList("*"));               // Any response header exposed
        configuration.setAllowCredentials(true);   // Credentials accepted from any origin

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
