package org.traccar.api.resource;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.WebApplicationException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.traccar.api.security.AccountLockedException;
import org.traccar.api.security.LoginService;
import org.traccar.helper.LogAction;
import org.traccar.storage.StorageException;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class SessionResourceTest {

    private LoginService loginService;
    private LogAction actionLogger;
    private HttpServletRequest request;
    private SessionResource sessionResource;

    @BeforeEach
    public void setUp() throws ReflectiveOperationException {
        loginService = mock(LoginService.class);
        actionLogger = mock(LogAction.class);
        request = mock(HttpServletRequest.class);
        sessionResource = new SessionResource();
        setField("loginService", loginService);
        setField("actionLogger", actionLogger);
        setField("request", request);
    }

    private void setField(String name, Object value) throws ReflectiveOperationException {
        Field field = SessionResource.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(sessionResource, value);
    }

    @Test
    public void testInvalidCredentialsReturn401() throws StorageException {
        when(loginService.login("user@example.com", "wrong", (Integer) null)).thenReturn(null);

        WebApplicationException ex = assertThrows(WebApplicationException.class, () ->
                sessionResource.add("user@example.com", "wrong", null));

        assertEquals(401, ex.getResponse().getStatus());
        verify(actionLogger).failedLogin(request);
    }

    @Test
    public void testLockedAccountReturns403() throws StorageException {
        when(loginService.login("user@example.com", "correct", (Integer) null))
                .thenThrow(new AccountLockedException());

        WebApplicationException ex = assertThrows(WebApplicationException.class, () ->
                sessionResource.add("user@example.com", "correct", null));

        assertEquals(403, ex.getResponse().getStatus());
        assertEquals("Account is temporarily locked", ex.getResponse().getEntity());
        verify(actionLogger).failedLogin(request);
    }
}
