package org.traccar.api.security;

import com.google.inject.Provider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.traccar.api.signature.TokenManager;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.model.User;
import org.traccar.storage.Storage;
import org.traccar.storage.StorageException;
import org.traccar.storage.query.Request;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class LoginServiceTest {

    private MutableClock clock;
    private LoginService loginService;

    private static final class MutableClock extends Clock {
        private final AtomicLong millis;

        private MutableClock(long initialMillis) {
            this.millis = new AtomicLong(initialMillis);
        }

        private void advanceMinutes(long minutes) {
            millis.addAndGet(minutes * 60_000L);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }
    }

    @BeforeEach
    @SuppressWarnings("unchecked")
    public void setUp() throws StorageException {
        Config config = mock(Config.class);
        when(config.getInteger(Keys.WEB_LOGIN_MAX_ATTEMPTS)).thenReturn(5);
        when(config.getInteger(Keys.WEB_LOGIN_LOCKOUT_MINUTES)).thenReturn(15);

        User user = new User();
        user.setId(1);
        user.setEmail("user@example.com");
        user.setPassword("correct-password");

        Storage storage = mock(Storage.class);
        when(storage.getObject(eq(User.class), any(Request.class))).thenReturn(user);

        TokenManager tokenManager = mock(TokenManager.class);
        Provider<PermissionsService> permissionsProvider = mock(Provider.class);

        clock = new MutableClock(1_700_000_000_000L);
        loginService = new LoginService(
                config, storage, tokenManager, null, permissionsProvider, clock);
    }

    @Test
    public void testNormalLoginSucceeds() throws StorageException {
        assertNotNull(loginService.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testFailuresBelowThresholdResetOnSuccess() throws StorageException {
        for (int i = 0; i < 4; i++) {
            assertNull(loginService.login("user@example.com", "wrong-password", (Integer) null));
        }

        assertNotNull(loginService.login("user@example.com", "correct-password", (Integer) null));

        for (int i = 0; i < 4; i++) {
            assertNull(loginService.login("user@example.com", "wrong-password", (Integer) null));
        }
        assertNotNull(loginService.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testAccountLockedAfterFiveFailedAttempts() throws StorageException {
        for (int i = 0; i < 5; i++) {
            assertNull(loginService.login("user@example.com", "wrong-password", (Integer) null));
        }

        assertThrows(AccountLockedException.class, () ->
                loginService.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testAccountUnlocksAfterFifteenMinutes() throws StorageException {
        for (int i = 0; i < 5; i++) {
            assertNull(loginService.login("user@example.com", "wrong-password", (Integer) null));
        }

        clock.advanceMinutes(14);
        assertThrows(AccountLockedException.class, () ->
                loginService.login("user@example.com", "correct-password", (Integer) null));

        clock.advanceMinutes(1);
        assertNotNull(loginService.login("user@example.com", "correct-password", (Integer) null));
    }
}
