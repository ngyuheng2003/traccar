package org.traccar.api.security;

import org.junit.jupiter.api.Test;
import org.traccar.config.Config;
import org.traccar.config.Keys;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class SessionRateLimiterTest {

    private static Config createConfig(boolean enabled, int attempts, int windowSeconds) {
        Config config = mock(Config.class);
        when(config.getBoolean(Keys.WEB_SESSION_RATE_LIMIT)).thenReturn(enabled);
        when(config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_ATTEMPTS)).thenReturn(attempts);
        when(config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_WINDOW)).thenReturn(windowSeconds);
        return config;
    }

    private static final class MutableClock extends Clock {

        private long millis;

        private MutableClock(long initialMillis) {
            this.millis = initialMillis;
        }

        private void advanceSeconds(long seconds) {
            millis += seconds * 1000L;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis);
        }

        @Override
        public long millis() {
            return millis;
        }

    }

    @Test
    public void testAllowsWithinLimitAndBlocksWhenExceeded() {
        var clock = new MutableClock(1_000_000L);
        var limiter = new SessionRateLimiter(createConfig(true, 3, 60), clock);

        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));

        long retryAfter = limiter.tryAcquire("192.0.2.1");
        assertTrue(retryAfter > 0 && retryAfter <= 60);
    }

    @Test
    public void testTracksSeparateIpsIndependently() {
        var clock = new MutableClock(1_000_000L);
        var limiter = new SessionRateLimiter(createConfig(true, 2, 60), clock);

        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertTrue(limiter.tryAcquire("192.0.2.1") > 0);

        assertEquals(0, limiter.tryAcquire("192.0.2.2"));
        assertEquals(0, limiter.tryAcquire("192.0.2.2"));
    }

    @Test
    public void testResetsAfterWindowExpires() {
        var clock = new MutableClock(1_000_000L);
        var limiter = new SessionRateLimiter(createConfig(true, 2, 60), clock);

        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        clock.advanceSeconds(30);
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(30, limiter.tryAcquire("192.0.2.1"));

        clock.advanceSeconds(30);
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
    }

    @Test
    public void testDisabledRateLimitAllowsAllRequests() {
        var clock = new MutableClock(1_000_000L);
        var limiter = new SessionRateLimiter(createConfig(false, 1, 60), clock);

        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
        assertEquals(0, limiter.tryAcquire("192.0.2.1"));
    }

}
