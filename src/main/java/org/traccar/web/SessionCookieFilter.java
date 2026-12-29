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

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Singleton
public class SessionCookieFilter implements Filter {

    private final Config config;

    @Inject
    public SessionCookieFilter(Config config) {
        this.config = config;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (request instanceof HttpServletRequest httpRequest && response instanceof HttpServletResponse httpResponse) {
            boolean secure = isSecureRequest(httpRequest);
            String sameSite = resolveSameSite();
            boolean effectiveSecure = secure || "None".equals(sameSite);

            HttpServletResponseWrapper wrappedResponse = new HttpServletResponseWrapper(httpResponse) {
                @Override
                public void addHeader(String name, String value) {
                    if ("Set-Cookie".equalsIgnoreCase(name) && isSessionCookie(value)) {
                        super.addHeader(name, hardenCookieHeader(value, effectiveSecure, sameSite));
                    } else {
                        super.addHeader(name, value);
                    }
                }

                @Override
                public void setHeader(String name, String value) {
                    if ("Set-Cookie".equalsIgnoreCase(name) && isSessionCookie(value)) {
                        super.setHeader(name, hardenCookieHeader(value, effectiveSecure, sameSite));
                    } else {
                        super.setHeader(name, value);
                    }
                }
            };
            chain.doFilter(request, wrappedResponse);
        } else {
            chain.doFilter(request, response);
        }
    }

    private boolean isSessionCookie(String headerValue) {
        return headerValue != null && headerValue.trim().toUpperCase(Locale.ROOT).startsWith("JSESSIONID=");
    }

    private boolean isSecureRequest(HttpServletRequest request) {
        if (config.getBoolean(Keys.WEB_SESSION_COOKIE_FORCE_SECURE) || request.isSecure()) {
            return true;
        }
        String forwardedProto = request.getHeader("X-Forwarded-Proto");
        if (forwardedProto != null) {
            String firstProto = forwardedProto.split(",")[0].trim();
            if ("https".equalsIgnoreCase(firstProto)) {
                return true;
            }
        }
        String forwarded = request.getHeader("Forwarded");
        return forwarded != null && forwarded.toLowerCase(Locale.ROOT).contains("proto=https");
    }

    private String resolveSameSite() {
        String configured = config.getString(Keys.WEB_SAME_SITE_COOKIE);
        if (configured == null || configured.isBlank()) {
            return "Lax";
        }
        return switch (configured.trim().toLowerCase(Locale.ROOT)) {
            case "strict" -> "Strict";
            case "none" -> "None";
            default -> "Lax";
        };
    }

    private String hardenCookieHeader(String headerValue, boolean secure, String sameSite) {
        List<String> parts = splitOutsideQuotes(headerValue);
        List<String> attributes = new ArrayList<>();
        if (!parts.isEmpty()) {
            attributes.add(parts.get(0).trim());
        }
        for (int i = 1; i < parts.size(); i++) {
            String attr = parts.get(i).trim();
            String lower = attr.toLowerCase(Locale.ROOT);
            if (!attr.isEmpty()
                    && !lower.equals("httponly")
                    && !lower.equals("secure")
                    && !lower.startsWith("samesite=")) {
                attributes.add(attr);
            }
        }
        attributes.add("HttpOnly");
        attributes.add("SameSite=" + sameSite);
        if (secure) {
            attributes.add("Secure");
        }
        return String.join("; ", attributes);
    }

    private List<String> splitOutsideQuotes(String value) {
        List<String> result = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
                current.append(c);
            } else if (c == ';' && !inQuotes) {
                result.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        result.add(current.toString());
        return result;
    }
}
