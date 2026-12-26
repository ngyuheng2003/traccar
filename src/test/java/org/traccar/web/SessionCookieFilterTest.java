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

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.traccar.config.Config;
import org.traccar.config.Keys;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SessionCookieFilterTest {

    private static class TestConfig extends Config {
        private final Map<String, String> values = new HashMap<>();

        void set(String key, String value) {
            values.put(key, value);
        }

        @Override
        public boolean hasKey(String key) {
            return values.containsKey(key);
        }

        @Override
        public String getString(String key) {
            return values.get(key);
        }
    }

    private static HttpServletRequest mockRequest(boolean secure, Map<String, String> headers) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "isSecure" -> secure;
                    case "getHeader" -> headers.get((String) args[0]);
                    default -> null;
                });
    }

    private static HttpServletResponse mockResponse(List<String> setCookieHeaders) {
        return (HttpServletResponse) Proxy.newProxyInstance(
                HttpServletResponse.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, method, args) -> {
                    if (("addHeader".equals(method.getName()) || "setHeader".equals(method.getName()))
                            && "Set-Cookie".equalsIgnoreCase((String) args[0])) {
                        setCookieHeaders.add((String) args[1]);
                    }
                    return null;
                });
    }

    @Test
    public void testDefaultsHttpOnlyAndSameSiteLaxOnHttp() throws Exception {
        TestConfig config = new TestConfig();
        SessionCookieFilter filter = new SessionCookieFilter(config);
        List<String> cookies = new ArrayList<>();

        HttpServletRequest req = mockRequest(false, Map.of());
        HttpServletResponse res = mockResponse(cookies);
        FilterChain chain = (request, response) ->
                ((HttpServletResponse) response).addHeader("Set-Cookie", "JSESSIONID=abc123; Path=/");

        filter.doFilter(req, res, chain);

        assertTrue(cookies.get(0).contains("HttpOnly"));
        assertTrue(cookies.get(0).contains("SameSite=Lax"));
        assertFalse(cookies.get(0).contains("Secure"));
    }

    @Test
    public void testSameSiteNoneForcesSecure() throws Exception {
        TestConfig config = new TestConfig();
        config.set(Keys.WEB_SAME_SITE_COOKIE.getKey(), "None");
        SessionCookieFilter filter = new SessionCookieFilter(config);
        List<String> cookies = new ArrayList<>();

        HttpServletRequest req = mockRequest(false, Map.of());
        HttpServletResponse res = mockResponse(cookies);
        FilterChain chain = (request, response) ->
                ((HttpServletResponse) response).addHeader("Set-Cookie", "JSESSIONID=xyz789; Path=/");

        filter.doFilter(req, res, chain);

        assertTrue(cookies.get(0).contains("HttpOnly"));
        assertTrue(cookies.get(0).contains("SameSite=None"));
        assertTrue(cookies.get(0).contains("Secure"));
    }

    @Test
    public void testAddsSecureWhenForwardedHttps() throws Exception {
        TestConfig config = new TestConfig();
        SessionCookieFilter filter = new SessionCookieFilter(config);
        List<String> cookies = new ArrayList<>();

        HttpServletRequest req = mockRequest(false, Map.of("X-Forwarded-Proto", "https"));
        HttpServletResponse res = mockResponse(cookies);
        FilterChain chain = (request, response) ->
                ((HttpServletResponse) response).addHeader("Set-Cookie", "JSESSIONID=xyz789; Path=/");

        filter.doFilter(req, res, chain);

        assertTrue(cookies.get(0).contains("Secure"));
    }

    @Test
    public void testIgnoresNonSessionCookies() throws Exception {
        TestConfig config = new TestConfig();
        SessionCookieFilter filter = new SessionCookieFilter(config);
        List<String> cookies = new ArrayList<>();

        HttpServletRequest req = mockRequest(false, Map.of());
        HttpServletResponse res = mockResponse(cookies);
        FilterChain chain = (request, response) ->
                ((HttpServletResponse) response).addHeader("Set-Cookie", "theme=dark; Path=/");

        filter.doFilter(req, res, chain);

        assertEquals("theme=dark; Path=/", cookies.get(0));
    }
}