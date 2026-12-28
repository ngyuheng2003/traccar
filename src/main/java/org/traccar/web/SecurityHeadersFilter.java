/*
 * Copyright 2026 Anton Tananaev (anton@traccar.org)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.traccar.web;

import org.traccar.config.Config;
import org.traccar.config.Keys;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Adds browser security headers to every web response. Headers are set before the rest of the chain runs, so a later
 * filter can still replace one for its own paths (for example, MediaFilter sets a sandbox policy for media files).
 */
public class SecurityHeadersFilter implements Filter {

    private final boolean enabled;
    private final String frameOptions;
    private final String contentSecurityPolicy;
    private final String referrerPolicy;
    private final long hstsMaxAge;

    public SecurityHeadersFilter(Config config) {
        enabled = config.getBoolean(Keys.WEB_SECURITY_HEADERS);
        frameOptions = config.getString(Keys.WEB_FRAME_OPTIONS);
        contentSecurityPolicy = config.getString(Keys.WEB_CONTENT_SECURITY_POLICY);
        referrerPolicy = config.getString(Keys.WEB_REFERRER_POLICY);
        hstsMaxAge = config.getLong(Keys.WEB_HSTS_MAX_AGE);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        if (enabled) {
            HttpServletResponse httpResponse = (HttpServletResponse) response;
            httpResponse.setHeader("X-Content-Type-Options", "nosniff");
            setHeader(httpResponse, "X-Frame-Options", frameOptions);
            setHeader(httpResponse, "Content-Security-Policy", contentSecurityPolicy);
            setHeader(httpResponse, "Referrer-Policy", referrerPolicy);
            if (hstsMaxAge > 0 && isHttps((HttpServletRequest) request)) {
                httpResponse.setHeader("Strict-Transport-Security", "max-age=" + hstsMaxAge);
            }
        }

        chain.doFilter(request, response);
    }

    private static void setHeader(HttpServletResponse response, String name, String value) {
        if (value != null && !value.isBlank()) {
            response.setHeader(name, value);
        }
    }

    private static boolean isHttps(HttpServletRequest request) {
        if (request.isSecure()) {
            return true;
        }
        // Behind a TLS proxy the server sees plain HTTP. Browsers ignore HSTS on plain HTTP responses,
        // so a forged header from a client cannot turn HSTS on for a site that is not served over HTTPS.
        String forwardedProto = request.getHeader("X-Forwarded-Proto");
        return forwardedProto != null && "https".equalsIgnoreCase(forwardedProto.split(",")[0].trim());
    }

}
