package org.traccar.api.security;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.helper.LogAction;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class SessionRateLimitFilterTest {

    private static Config createConfig(int attempts, int windowSeconds) {
        Config config = mock(Config.class);
        when(config.getBoolean(Keys.WEB_SESSION_RATE_LIMIT)).thenReturn(true);
        when(config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_ATTEMPTS)).thenReturn(attempts);
        when(config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_WINDOW)).thenReturn(windowSeconds);
        return config;
    }

    private static ContainerRequestContext mockContext(String path) {
        ContainerRequestContext context = mock(ContainerRequestContext.class);
        UriInfo uriInfo = mock(UriInfo.class);
        when(uriInfo.getPath()).thenReturn(path);
        when(context.getUriInfo()).thenReturn(uriInfo);
        return context;
    }

    private static HttpServletRequest mockRequest(String remoteAddr, String forwardedFor) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(remoteAddr);
        when(request.getHeader("X-Forwarded-For")).thenReturn(forwardedFor);
        return request;
    }

    @Test
    public void testAllowsSessionRequestsWithinLimit() {
        var clock = Clock.fixed(Instant.ofEpochSecond(1_000), ZoneOffset.UTC);
        var limiter = new SessionRateLimiter(createConfig(2, 60), clock);
        var actionLogger = mock(LogAction.class);
        var filter = new SessionRateLimitFilter(limiter, actionLogger, mockRequest("192.0.2.1", null));

        var firstContext = mockContext("session");
        var secondContext = mockContext("session/token");

        filter.filter(firstContext);
        filter.filter(secondContext);

        verify(firstContext, never()).abortWith(any());
        verify(secondContext, never()).abortWith(any());
        verify(actionLogger, never()).rateLimited(any(), any());
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testBlocksSessionRequestsWhenLimitExceeded() {
        var clock = Clock.fixed(Instant.ofEpochSecond(1_000), ZoneOffset.UTC);
        var limiter = new SessionRateLimiter(createConfig(2, 60), clock);
        var actionLogger = mock(LogAction.class);
        var request = mockRequest("192.0.2.1", null);
        var filter = new SessionRateLimitFilter(limiter, actionLogger, request);

        filter.filter(mockContext("session"));
        filter.filter(mockContext("session"));

        var blockedContext = mockContext("session");
        filter.filter(blockedContext);

        var responseCaptor = ArgumentCaptor.forClass(Response.class);
        verify(blockedContext, times(1)).abortWith(responseCaptor.capture());
        verify(actionLogger, times(1)).rateLimited(request, "session");

        Response response = responseCaptor.getValue();
        assertEquals(429, response.getStatus());
        assertEquals("60", response.getHeaderString("Retry-After"));
        assertTrue(response.getEntity() instanceof Map);
        var body = (Map<String, Object>) response.getEntity();
        assertEquals("Too many requests", body.get("message"));
        assertEquals(60L, body.get("retryAfter"));
    }

    @Test
    public void testUsesForwardedIpHeader() {
        var clock = Clock.fixed(Instant.ofEpochSecond(1_000), ZoneOffset.UTC);
        var limiter = new SessionRateLimiter(createConfig(1, 60), clock);
        var actionLogger = mock(LogAction.class);

        var filterClientA = new SessionRateLimitFilter(
                limiter, actionLogger, mockRequest("10.0.0.1", "198.51.100.10, 10.0.0.1"));
        var filterClientB = new SessionRateLimitFilter(
                limiter, actionLogger, mockRequest("10.0.0.1", "198.51.100.20, 10.0.0.1"));

        var contextA1 = mockContext("session");
        var contextA2 = mockContext("session");
        var contextB1 = mockContext("session");

        filterClientA.filter(contextA1);
        filterClientA.filter(contextA2);
        filterClientB.filter(contextB1);

        verify(contextA1, never()).abortWith(any());
        verify(contextA2, times(1)).abortWith(any());
        verify(contextB1, never()).abortWith(any());
    }

    @Test
    public void testIgnoresNonSessionEndpoints() {
        var clock = Clock.fixed(Instant.ofEpochSecond(1_000), ZoneOffset.UTC);
        var limiter = new SessionRateLimiter(createConfig(1, 60), clock);
        var actionLogger = mock(LogAction.class);
        var filter = new SessionRateLimitFilter(limiter, actionLogger, mockRequest("192.0.2.1", null));

        for (int i = 0; i < 5; i++) {
            var context = mockContext("devices");
            filter.filter(context);
            verify(context, never()).abortWith(any());
        }
        verify(actionLogger, never()).rateLimited(any(), any());
    }

}
