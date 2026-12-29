package org.traccar.web;

import org.junit.jupiter.api.Test;
import org.traccar.config.Config;
import org.traccar.config.Keys;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SessionCookieFilterTest {

    private static final class RecordingResponse {
        private final List<String> setCookies = new ArrayList<>();
        private final List<String> otherHeaders = new ArrayList<>();

        List<String> getSetCookies() {
            return setCookies;
        }

        void addSetCookie(String value) {
            setCookies.add(value);
        }

        void addOtherHeader(String value) {
            otherHeaders.add(value);
        }
    }

    private HttpServletRequest mockRequest(boolean secure, Map<String, String> headers) {
        return (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "isSecure" -> secure;
                    case "getHeader" -> headers.get(args[0]);
                    default -> null;
                });
    }

    private HttpServletResponse mockResponse(RecordingResponse rec) {
        return (HttpServletResponse) Proxy.newProxyInstance(
                HttpServletResponse.class.getClassLoader(),
                new Class<?>[] {HttpServletResponse.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "addHeader", "setHeader" -> {
                        String name = (String) args[0];
                        String value = (String) args[1];
                        if ("Set-Cookie".equalsIgnoreCase(name)) {
                            rec.addSetCookie(value);
                        } else {
                            rec.addOtherHeader(name + ": " + value);
                        }
                        yield null;
                    }
                    default -> null;
                });
    }

    @Test
    public void testDefaultHttpOnlyAndSameSiteLax() throws Exception {
        Config config = new Config();
        SessionCookieFilter filter = new SessionCookieFilter(config);

        HttpServletRequest request = mockRequest(false, Map.of());
        RecordingResponse rec = new RecordingResponse();
        HttpServletResponse response = mockResponse(rec);

        FilterChain chain = (req, res) -> {
            HttpServletResponse httpRes = (HttpServletResponse) res;
            httpRes.addHeader("Set-Cookie", "JSESSIONID=abc123; Path=/");
        };

        filter.doFilter(request, response, chain);

        assertEquals(1, rec.getSetCookies().size());
        String cookie = rec.getSetCookies().get(0);
        assertTrue(cookie.contains("HttpOnly"));
        assertTrue(cookie.contains("SameSite=Lax"));
        assertFalse(cookie.contains("Secure"));
    }

    @Test
    public void testSameSiteNoneForcesSecure() throws Exception {
        Config config = new Config();
        config.setString(Keys.WEB_SAME_SITE_COOKIE, "None");
        SessionCookieFilter filter = new SessionCookieFilter(config);

        HttpServletRequest request = mockRequest(false, Map.of());
        RecordingResponse rec = new RecordingResponse();
        HttpServletResponse response = mockResponse(rec);

        FilterChain chain = (req, res) ->
                ((HttpServletResponse) res).addHeader("Set-Cookie", "JSESSIONID=abc123; Path=/");

        filter.doFilter(request, response, chain);

        String cookie = rec.getSetCookies().get(0);
        assertTrue(cookie.contains("SameSite=None"));
        assertTrue(cookie.contains("Secure"));
        assertTrue(cookie.contains("HttpOnly"));
    }

    @Test
    public void testForwardedHttpsAddsSecure() throws Exception {
        Config config = new Config();
        SessionCookieFilter filter = new SessionCookieFilter(config);

        HttpServletRequest request = mockRequest(false, Map.of("X-Forwarded-Proto", "https"));
        RecordingResponse rec = new RecordingResponse();
        HttpServletResponse response = mockResponse(rec);

        FilterChain chain = (req, res) ->
                ((HttpServletResponse) res).addHeader("Set-Cookie", "JSESSIONID=abc123; Path=/");

        filter.doFilter(request, response, chain);

        assertTrue(rec.getSetCookies().get(0).contains("Secure"));
    }

    @Test
    public void testUnrelatedCookieUnchanged() throws Exception {
        Config config = new Config();
        SessionCookieFilter filter = new SessionCookieFilter(config);

        HttpServletRequest request = mockRequest(false, Map.of());
        RecordingResponse rec = new RecordingResponse();
        HttpServletResponse response = mockResponse(rec);

        String raw = "theme=dark; Path=/";
        FilterChain chain = (req, res) ->
                ((HttpServletResponse) res).addHeader("Set-Cookie", raw);

        filter.doFilter(request, response, chain);

        assertEquals(List.of(raw), rec.getSetCookies());
    }
}
