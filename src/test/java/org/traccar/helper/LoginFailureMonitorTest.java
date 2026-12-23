package org.traccar.helper;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class LoginFailureMonitorTest {

    private static final String ADDRESS = "192.0.2.1";
    private final AtomicLong time = new AtomicLong();
    private final LoginFailureMonitor monitor = new LoginFailureMonitor(time::get);

    private void firstFour(String address) {
        for (int i = 0; i < 4; i++) {
            assertFalse(monitor.recordFailure(address));
        }
    }

    @Test
    public void warnsOncePerAddressPerWindow() {
        String other = "2001:db8::1";
        firstFour(ADDRESS);
        firstFour(other);
        assertTrue(monitor.recordFailure(ADDRESS));
        assertFalse(monitor.recordFailure(ADDRESS));
        assertTrue(monitor.recordFailure(other));
        time.set(TimeUnit.SECONDS.toNanos(60));
        firstFour(ADDRESS);
        assertTrue(monitor.recordFailure(ADDRESS));
    }

    @Test
    public void includesLastNanosecondBeforeExpiry() {
        firstFour(ADDRESS);
        time.set(TimeUnit.SECONDS.toNanos(60) - 1);
        assertTrue(monitor.recordFailure(ADDRESS));
    }

    @Test
    public void expiresExactlyAtSixtySecondsFromFirstFailure() {
        assertFalse(monitor.recordFailure(ADDRESS));
        time.set(TimeUnit.SECONDS.toNanos(59));
        for (int i = 0; i < 3; i++) {
            assertFalse(monitor.recordFailure(ADDRESS));
        }
        time.set(TimeUnit.SECONDS.toNanos(60));
        firstFour(ADDRESS);
        assertTrue(monitor.recordFailure(ADDRESS));
    }

    @Test
    public void ignoresMissingAddresses() {
        for (int i = 0; i < 6; i++) {
            assertFalse(monitor.recordFailure(null));
            assertFalse(monitor.recordFailure("  "));
        }
    }

    @Test
    public void evictsOldestWindowEvenIfRecentlyUpdated() {
        String second = "192.0.2.2";
        assertFalse(monitor.recordFailure(ADDRESS));
        firstFour(second);
        for (int i = 0; i < 9_998; i++) {
            assertFalse(monitor.recordFailure("2001:db8::" + Integer.toHexString(i)));
        }
        for (int i = 0; i < 3; i++) {
            assertFalse(monitor.recordFailure(ADDRESS));
        }
        assertFalse(monitor.recordFailure("192.0.2.3"));
        assertTrue(monitor.recordFailure(second));
        assertFalse(monitor.recordFailure(ADDRESS));
    }

    @Test
    public void concurrentFifthFailureWarnsOnlyOnce() throws Exception {
        firstFour(ADDRESS);
        var start = new CountDownLatch(1);
        var results = new ArrayList<Future<Boolean>>();
        try (var executor = Executors.newFixedThreadPool(8)) {
            for (int i = 0; i < 32; i++) {
                results.add(executor.submit(() -> {
                    start.await();
                    return monitor.recordFailure(ADDRESS);
                }));
            }
            start.countDown();
            int warnings = 0;
            for (var result : results) {
                if (result.get(10, TimeUnit.SECONDS)) {
                    warnings++;
                }
            }
            assertEquals(1, warnings);
        }
    }
}
