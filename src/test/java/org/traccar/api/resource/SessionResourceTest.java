package org.traccar.api.resource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.traccar.api.AuthErrorException;
import org.traccar.api.AuthErrorResponse;
import org.traccar.api.ResourceErrorHandler;
import org.traccar.api.security.AccountLockedException;
import org.traccar.api.security.LoginService;
import org.traccar.config.Config;
import org.traccar.helper.LogAction;
import org.traccar.helper.SessionHelper;
import org.traccar.model.User;
import org.traccar.storage.Storage;
import org.traccar.storage.StorageException;
import org.traccar.storage.query.Request;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

public class SessionResourceTest {

    private void inject(SessionResource resource, String name, Object value) throws ReflectiveOperationException {
        Field field = SessionResource.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(resource, value);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void testUnknownAccountAndIncorrectPassword(boolean accountExists) throws Exception {
        Config config = mock(Config.class);
        Storage storage = mock(Storage.class);
        if (accountExists) {
            User user = mock(User.class);
            when(storage.getObject(eq(User.class), any(Request.class))).thenReturn(user);
            when(user.isPasswordValid("incorrect-password")).thenReturn(false);
        }
        LoginService loginService = new LoginService(config, storage, null, null, null);
        LogAction logger = mock(LogAction.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        SessionResource resource = new SessionResource();
        inject(resource, "loginService", loginService);
        inject(resource, "actionLogger", logger);
        inject(resource, "request", request);

        AuthErrorException exception = assertThrows(AuthErrorException.class,
                () -> resource.add("user@example.com", "incorrect-password", null));
        Response response = new ResourceErrorHandler(config).toResponse(exception);

        assertEquals(401, response.getStatus());
        assertEquals(new AuthErrorResponse("AUTH_INVALID_CREDENTIALS", "Invalid email or password."),
                response.getEntity());
        verify(logger).failedLogin(request, LogAction.LoginContext.FORM);
        verifyNoMoreInteractions(logger);
    }

    @Test
    public void testMissingTotpCode() throws Exception {
        Config config = mock(Config.class);
        Storage storage = mock(Storage.class);
        User user = mock(User.class);
        when(user.isPasswordValid("correct-password")).thenReturn(true);
        when(user.getTotpKey()).thenReturn("JBSWY3DPEHPK3PXP");
        when(storage.getObject(eq(User.class), any(Request.class))).thenReturn(user);
        LoginService loginService = new LoginService(config, storage, null, null, null);
        LogAction logger = mock(LogAction.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        SessionResource resource = new SessionResource();
        inject(resource, "loginService", loginService);
        inject(resource, "actionLogger", logger);
        inject(resource, "request", request);

        AuthErrorException exception = assertThrows(AuthErrorException.class,
                () -> resource.add("user@example.com", "correct-password", null));
        Response response = new ResourceErrorHandler(config).toResponse(exception);

        assertEquals(401, response.getStatus());
        assertEquals("TOTP", response.getHeaderString("WWW-Authenticate"));
        assertEquals(new AuthErrorResponse("AUTH_MFA_REQUIRED", "A two-factor authentication code is required."),
                response.getEntity());
        verify(request, never()).getSession();
        verify(logger, never()).failedLogin(request, LogAction.LoginContext.FORM);
    }

    @Test
    public void testSuccessfulLogin() throws Exception {
        Config config = mock(Config.class);
        Storage storage = mock(Storage.class);
        User user = mock(User.class);
        when(user.getId()).thenReturn(42L);
        when(user.isPasswordValid("correct-password")).thenReturn(true);
        when(storage.getObject(eq(User.class), any(Request.class))).thenReturn(user);
        LoginService loginService = new LoginService(config, storage, null, null, null);
        LogAction logger = mock(LogAction.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        SessionResource resource = new SessionResource();
        inject(resource, "loginService", loginService);
        inject(resource, "actionLogger", logger);
        inject(resource, "request", request);

        assertSame(user, resource.add("user@example.com", "correct-password", null));

        verify(session).invalidate();
        verify(session).setAttribute(SessionHelper.USER_ID_KEY, 42L);
        verify(logger).login(request, 42L);
        verify(logger, never()).failedLogin(request, LogAction.LoginContext.FORM);
    }

    @Test
    public void testLockedAccountReturns403() throws StorageException, ReflectiveOperationException {
        LoginService loginService = mock(LoginService.class);
        LogAction logger = mock(LogAction.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        SessionResource resource = new SessionResource();
        inject(resource, "loginService", loginService);
        inject(resource, "actionLogger", logger);
        inject(resource, "request", request);

        when(loginService.login("user@example.com", "correct", (Integer) null))
                .thenThrow(new AccountLockedException());

        WebApplicationException ex = assertThrows(WebApplicationException.class,
                () -> resource.add("user@example.com", "correct", null));

        assertEquals(403, ex.getResponse().getStatus());
        assertEquals("Account is temporarily locked", ex.getResponse().getEntity());
        verify(logger).failedLogin(request);
    }

}
