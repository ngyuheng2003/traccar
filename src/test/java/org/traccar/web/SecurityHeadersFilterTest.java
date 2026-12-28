package org.traccar.web;

import org.junit.jupiter.api.Test;
import org.traccar.config.Config;
import org.traccar.config.Keys;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

public class SecurityHeadersFilterTest {

    private static HttpServletRequest mockRequest(boolean secure, String forwardedProto) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.isSecure()).thenReturn(secure);
        when(request.getHeader("X-Forwarded-Proto")).thenReturn(forwardedProto);
        return request;
    }

    private static HttpServletResponse runFilter(Config config, HttpServletRequest request)
            throws IOException, ServletException {
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);
        new SecurityHeadersFilter(config).doFilter(request, response, chain);
        verify(chain).doFilter(request, response);
        return response;
    }

    @Test
    public void testDefaultHeaders() throws Exception {
        var response = runFilter(new Config(), mockRequest(false, null));

        verify(response).setHeader("X-Content-Type-Options", "nosniff");
        verify(response).setHeader("X-Frame-Options", "SAMEORIGIN");
        verify(response).setHeader("Content-Security-Policy", "frame-ancestors 'self'");
        verify(response).setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    }

    @Test
    public void testNoHstsOverPlainHttp() throws Exception {
        var response = runFilter(new Config(), mockRequest(false, null));
        verify(response, never()).setHeader(eq("Strict-Transport-Security"), anyString());

        response = runFilter(new Config(), mockRequest(false, "http"));
        verify(response, never()).setHeader(eq("Strict-Transport-Security"), anyString());
    }

    @Test
    public void testHstsOverHttps() throws Exception {
        var response = runFilter(new Config(), mockRequest(true, null));
        verify(response).setHeader("Strict-Transport-Security", "max-age=31536000");
    }

    @Test
    public void testHstsBehindProxy() throws Exception {
        var response = runFilter(new Config(), mockRequest(false, "https"));
        verify(response).setHeader("Strict-Transport-Security", "max-age=31536000");

        response = runFilter(new Config(), mockRequest(false, "HTTPS, http"));
        verify(response).setHeader("Strict-Transport-Security", "max-age=31536000");
    }

    @Test
    public void testCustomValues() throws Exception {
        var config = new Config();
        config.setString(Keys.WEB_FRAME_OPTIONS, "DENY");
        config.setString(Keys.WEB_CONTENT_SECURITY_POLICY, "default-src 'self'");
        config.setString(Keys.WEB_REFERRER_POLICY, "no-referrer");
        config.setString(Keys.WEB_HSTS_MAX_AGE, "600");

        var response = runFilter(config, mockRequest(true, null));

        verify(response).setHeader("X-Frame-Options", "DENY");
        verify(response).setHeader("Content-Security-Policy", "default-src 'self'");
        verify(response).setHeader("Referrer-Policy", "no-referrer");
        verify(response).setHeader("Strict-Transport-Security", "max-age=600");
    }

    @Test
    public void testEmptyValueDisablesOnlyThatHeader() throws Exception {
        var config = new Config();
        config.setString(Keys.WEB_FRAME_OPTIONS, "");
        config.setString(Keys.WEB_CONTENT_SECURITY_POLICY, "");

        var response = runFilter(config, mockRequest(false, null));

        verify(response, never()).setHeader(eq("X-Frame-Options"), anyString());
        verify(response, never()).setHeader(eq("Content-Security-Policy"), anyString());
        verify(response).setHeader("X-Content-Type-Options", "nosniff");
        verify(response).setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    }

    @Test
    public void testZeroMaxAgeDisablesHsts() throws Exception {
        var config = new Config();
        config.setString(Keys.WEB_HSTS_MAX_AGE, "0");

        var response = runFilter(config, mockRequest(true, null));

        verify(response, never()).setHeader(eq("Strict-Transport-Security"), anyString());
    }

    @Test
    public void testDisabled() throws Exception {
        var config = new Config();
        config.setString(Keys.WEB_SECURITY_HEADERS, "false");

        var response = runFilter(config, mockRequest(true, null));

        verifyNoInteractions(response);
    }

}
