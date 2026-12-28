package org.traccar.api.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.traccar.api.signature.TokenManager;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.helper.LogAction;
import org.traccar.helper.SessionHelper;
import org.traccar.helper.model.UserUtil;
import org.traccar.model.User;
import org.traccar.storage.Storage;
import org.traccar.storage.StorageException;
import org.traccar.storage.query.Request;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class LoginServiceTest {

    private User user;
    private PermissionsService permissionsService;
    private Map<String, Object> attributes;
    private HttpSession session;
    private HttpServletRequest request;
    private Storage storage;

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
    public void setUp() throws Exception {
        user = new User();
        user.setId(1);
        user.setEmail("user1@example.com");
        storage = mock(Storage.class);

        permissionsService = mock(PermissionsService.class);
        when(permissionsService.getUser(1L)).thenReturn(user);

        attributes = new HashMap<>();
        session = mock(HttpSession.class);
        when(session.getAttribute(anyString())).thenAnswer(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
                .when(session).setAttribute(anyString(), any());

        request = mock(HttpServletRequest.class);
        when(request.getSession()).thenReturn(session);
        when(request.getSession(false)).thenReturn(session);
    }

    private LoginService createLoginService(boolean invalidateOnPasswordChange) {
        Config config = new Config();
        config.setString(Keys.WEB_INVALIDATE_TOKENS_ON_PASSWORD_CHANGE, String.valueOf(invalidateOnPasswordChange));
        return new LoginService(config, storage, mock(TokenManager.class), null, () -> permissionsService);
    }

    private LoginService createLockoutLoginService(MutableClock clock) throws StorageException {
        Config config = mock(Config.class);
        when(config.getInteger(Keys.WEB_LOGIN_MAX_ATTEMPTS)).thenReturn(5);
        when(config.getInteger(Keys.WEB_LOGIN_LOCKOUT_MINUTES)).thenReturn(15);

        User lockoutUser = new User();
        lockoutUser.setId(1);
        lockoutUser.setEmail("user@example.com");
        lockoutUser.setPassword("correct-password");

        Storage lockoutStorage = mock(Storage.class);
        when(lockoutStorage.getObject(eq(User.class), any(Request.class))).thenReturn(lockoutUser);

        return new LoginService(
                config, lockoutStorage, mock(TokenManager.class), null, () -> permissionsService, clock);
    }

    private void loginSession(Date loginTime) {
        attributes.put(SessionHelper.USER_ID_KEY, user.getId());
        if (loginTime != null) {
            attributes.put(SessionHelper.LOGIN_TIME_KEY, loginTime);
        }
    }

    @Test
    public void testUserLoginKeepsOriginalLoginTime() {
        Date originalLogin = new Date(System.currentTimeMillis() - 60_000);
        SessionHelper.userLogin(mock(LogAction.class), request, user, null, null, originalLogin);

        Object loginTime = attributes.get(SessionHelper.LOGIN_TIME_KEY);
        assertInstanceOf(Date.class, loginTime);
        assertEquals(originalLogin, loginTime);
    }

    @Test
    public void testPasswordLoginRecordsLoginTime() throws Exception {
        user.setPassword("pass1");
        when(storage.getObject(eq(User.class), any())).thenReturn(user);
        long before = System.currentTimeMillis();

        LoginResult result = createLoginService(true).login("user1@example.com", "pass1", (Integer) null);

        assertNotNull(result.getLoginTime());
        assertTrue(result.getLoginTime().getTime() >= before);
        assertTrue(result.getLoginTime().getTime() <= System.currentTimeMillis());
    }

    @Test
    public void testSessionLoginReturnsOriginalLoginTime() throws Exception {
        Date originalLogin = new Date(System.currentTimeMillis() - 60_000);
        loginSession(originalLogin);

        assertEquals(originalLogin, createLoginService(true).login(request).getLoginTime());
    }

    @Test
    public void testSessionFromSameSecondInvalidated() throws Exception {
        loginSession(new Date());
        UserUtil.markPasswordChanged(user);

        assertNull(createLoginService(true).login(request));
        verify(session).invalidate();
    }

    @Test
    public void testSessionAcceptedWithoutPasswordChange() throws Exception {
        loginSession(new Date());

        LoginResult result = createLoginService(true).login(request);

        assertNotNull(result);
        assertEquals(user, result.getUser());
        verify(session, never()).invalidate();
    }

    @Test
    public void testSessionInvalidatedAfterPasswordChange() throws Exception {
        Date loginTime = new Date();
        loginSession(loginTime);
        user.setPasswordChanged(new Date(loginTime.getTime() + 1000));

        assertNull(createLoginService(true).login(request));
        verify(session).invalidate();
    }

    @Test
    public void testSessionAcceptedWhenLoggedInAfterPasswordChange() throws Exception {
        Date loginTime = new Date();
        loginSession(loginTime);
        user.setPasswordChanged(new Date(loginTime.getTime() - 1000));

        assertNotNull(createLoginService(true).login(request));
        verify(session, never()).invalidate();
    }

    @Test
    public void testLegacySessionWithoutLoginTimeInvalidatedAfterPasswordChange() throws Exception {
        loginSession(null);
        user.setPasswordChanged(new Date());

        assertNull(createLoginService(true).login(request));
        verify(session).invalidate();
    }

    @Test
    public void testSessionAcceptedWhenFeatureDisabled() throws Exception {
        Date loginTime = new Date();
        loginSession(loginTime);
        user.setPasswordChanged(new Date(loginTime.getTime() + 1000));

        assertNotNull(createLoginService(false).login(request));
        verify(session, never()).invalidate();
    }

    @Test
    public void testNormalLoginSucceeds() throws StorageException {
        var clock = new MutableClock(1_700_000_000_000L);
        var service = createLockoutLoginService(clock);
        assertNotNull(service.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testFailuresBelowThresholdResetOnSuccess() throws StorageException {
        var clock = new MutableClock(1_700_000_000_000L);
        var service = createLockoutLoginService(clock);
        for (int i = 0; i < 4; i++) {
            assertNull(service.login("user@example.com", "wrong-password", (Integer) null));
        }

        assertNotNull(service.login("user@example.com", "correct-password", (Integer) null));

        for (int i = 0; i < 4; i++) {
            assertNull(service.login("user@example.com", "wrong-password", (Integer) null));
        }
        assertNotNull(service.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testAccountLockedAfterFiveFailedAttempts() throws StorageException {
        var clock = new MutableClock(1_700_000_000_000L);
        var service = createLockoutLoginService(clock);
        for (int i = 0; i < 5; i++) {
            assertNull(service.login("user@example.com", "wrong-password", (Integer) null));
        }

        assertThrows(AccountLockedException.class, () ->
                service.login("user@example.com", "correct-password", (Integer) null));
    }

    @Test
    public void testAccountUnlocksAfterFifteenMinutes() throws StorageException {
        var clock = new MutableClock(1_700_000_000_000L);
        var service = createLockoutLoginService(clock);
        for (int i = 0; i < 5; i++) {
            assertNull(service.login("user@example.com", "wrong-password", (Integer) null));
        }

        clock.advanceMinutes(14);
        assertThrows(AccountLockedException.class, () ->
                service.login("user@example.com", "correct-password", (Integer) null));

        clock.advanceMinutes(1);
        assertNotNull(service.login("user@example.com", "correct-password", (Integer) null));
    }

}
