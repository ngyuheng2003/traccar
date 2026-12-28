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
package org.traccar.api.security;

import org.traccar.config.Config;
import org.traccar.config.Keys;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Singleton
public class SessionRateLimiter {

    private static final int PRUNE_THRESHOLD = 1000;

    private final boolean enabled;
    private final int maxAttempts;
    private final long windowMillis;
    private final Clock clock;
    private final Map<String, Deque<Long>> attemptsByIp = new ConcurrentHashMap<>();

    @Inject
    public SessionRateLimiter(Config config) {
        this(config, Clock.systemUTC());
    }

    SessionRateLimiter(Config config, Clock clock) {
        this.enabled = config.getBoolean(Keys.WEB_SESSION_RATE_LIMIT);
        this.maxAttempts = config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_ATTEMPTS);
        this.windowMillis = config.getInteger(Keys.WEB_SESSION_RATE_LIMIT_WINDOW) * 1000L;
        this.clock = clock;
    }

    /**
     * Checks whether a request from the given IP address is allowed and records it if so.
     *
     * @param ipAddress client IP address
     * @return {@code 0} if allowed, or the number of seconds to wait before retrying
     */
    public long tryAcquire(String ipAddress) {
        if (!enabled || maxAttempts <= 0 || windowMillis <= 0 || ipAddress == null || ipAddress.isBlank()) {
            return 0;
        }

        long now = clock.millis();
        long cutoff = now - windowMillis;

        if (attemptsByIp.size() > PRUNE_THRESHOLD) {
            pruneExpired(cutoff);
        }

        Deque<Long> timestamps = attemptsByIp.computeIfAbsent(ipAddress, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst() <= cutoff) {
                timestamps.removeFirst();
            }
            if (timestamps.size() < maxAttempts) {
                timestamps.addLast(now);
                return 0;
            }
            long remainingMillis = (timestamps.peekFirst() + windowMillis) - now;
            return Math.max(1L, (remainingMillis + 999L) / 1000L);
        }
    }

    private void pruneExpired(long cutoff) {
        attemptsByIp.entrySet().removeIf(entry -> {
            Deque<Long> timestamps = entry.getValue();
            synchronized (timestamps) {
                while (!timestamps.isEmpty() && timestamps.peekFirst() <= cutoff) {
                    timestamps.removeFirst();
                }
                return timestamps.isEmpty();
            }
        });
    }

}
