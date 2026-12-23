package org.traccar.helper;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.LinkedHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** Per-process fixed windows for rejected form logins. No storage or logging under the monitor lock. */
@Singleton
public final class LoginFailureMonitor {

    static final int THRESHOLD = 5;
    static final int WINDOW_SECONDS = 60;
    private static final long WINDOW_NANOS = TimeUnit.SECONDS.toNanos(WINDOW_SECONDS);
    private static final int MAX_ENTRIES = 10_000;

    private final LinkedHashMap<String, FailureState> failures = new LinkedHashMap<>();
    private final LongSupplier nanoTime;

    private static final class FailureState {
        private final long windowStart;
        private int count = 1;

        private FailureState(long windowStart) {
            this.windowStart = windowStart;
        }
    }

    @Inject
    public LoginFailureMonitor() {
        this(System::nanoTime);
    }

    LoginFailureMonitor(LongSupplier nanoTime) {
        this.nanoTime = nanoTime;
    }

    /** Returns true only for the fifth rejection in the current window for this validated address. */
    synchronized boolean recordFailure(String address) {
        if (address == null || address.isBlank()) {
            return false;
        }

        // Sample inside the lock so insertion order is also the order of window expiry.
        long now = nanoTime.getAsLong();
        while (!failures.isEmpty() && now - failures.firstEntry().getValue().windowStart >= WINDOW_NANOS) {
            failures.pollFirstEntry();
        }

        FailureState state = failures.get(address);
        if (state == null) {
            if (failures.size() >= MAX_ENTRIES) {
                failures.pollFirstEntry();
            }
            failures.put(address, new FailureState(now));
            return false;
        }

        if (state.count >= THRESHOLD) {
            return false;
        }
        state.count++;
        return state.count == THRESHOLD;
    }
}
