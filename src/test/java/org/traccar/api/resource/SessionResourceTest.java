package org.traccar.api.resource;

import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.traccar.api.security.CodeRequiredException;
import org.traccar.api.security.LoginResult;
import org.traccar.api.security.LoginService;
import org.traccar.helper.LogAction;
import org.traccar.model.User;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.ws.rs.WebApplicationException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

public class SessionResourceTest {

    @Mock
    private LoginService loginService;
    @Mock
    private HttpServletRequest request;
    @Mock
    private LogAction actionLogger;
    @InjectMocks
    private SessionResource resource;

    @Test
    public void nullResultKeepsUnauthorizedResponseAndAuditsOnce() throws Exception {
        try (var mocks = MockitoAnnotations.openMocks(this)) {
            var error = assertThrows(WebApplicationException.class, () -> resource.add("test", "secret", null));
            assertEquals(401, error.getResponse().getStatus());
            verify(actionLogger).failedLogin(request, LogAction.LoginContext.FORM);
            verifyNoMoreInteractions(actionLogger);
        }
    }

    @Test
    public void totpChallengeDoesNotCountAsRejection() throws Exception {
        try (var mocks = MockitoAnnotations.openMocks(this)) {
            when(loginService.login("test", "secret", (Integer) null)).thenThrow(new CodeRequiredException());
            var error = assertThrows(WebApplicationException.class, () -> resource.add("test", "secret", null));
            assertEquals(401, error.getResponse().getStatus());
            assertEquals("TOTP", error.getResponse().getHeaderString("WWW-Authenticate"));
            verifyNoInteractions(actionLogger);
        }
    }

    @Test
    public void successOnlyLogsLogin() throws Exception {
        try (var mocks = MockitoAnnotations.openMocks(this)) {
            User user = new User();
            user.setId(42);
            when(loginService.login("test", "secret", (Integer) null)).thenReturn(new LoginResult(user));
            when(request.getSession()).thenReturn(mock(HttpSession.class));
            assertSame(user, resource.add("test", "secret", null));
            verify(actionLogger).login(request, 42);
            verifyNoMoreInteractions(actionLogger);
        }
    }
}
