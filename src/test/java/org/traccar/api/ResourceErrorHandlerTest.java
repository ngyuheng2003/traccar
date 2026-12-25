package org.traccar.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.helper.PasswordPolicy;
import org.traccar.helper.PasswordPolicyException;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class ResourceErrorHandlerTest {

    private ResourceErrorHandler createHandler(boolean showStackTraces) {
        Config config = mock(Config.class);
        when(config.getBoolean(Keys.WEB_SHOW_STACK_TRACES)).thenReturn(showStackTraces);
        return new ResourceErrorHandler(config);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void testInvalidCredentials(boolean showStackTraces) throws Exception {
        Response response = createHandler(showStackTraces).toResponse(AuthErrorException.invalidCredentials());

        assertEquals(401, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        ObjectMapper mapper = new ObjectMapper();
        assertEquals(mapper.readTree("""
                {"code":"AUTH_INVALID_CREDENTIALS","message":"Invalid email or password."}
                """), mapper.readTree(mapper.writeValueAsString(response.getEntity())));
    }

    @Test
    public void testWrappedAuthenticationError() {
        Response response = createHandler(true).toResponse(
                new CompletionException(new ExecutionException(AuthErrorException.invalidCredentials())));

        assertEquals(401, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        assertEquals("AUTH_INVALID_CREDENTIALS", ((AuthErrorResponse) response.getEntity()).code());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void testMfaRequired(boolean showStackTraces) throws Exception {
        Response response = createHandler(showStackTraces).toResponse(AuthErrorException.mfaRequired());

        assertEquals(401, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        assertEquals("TOTP", response.getHeaderString("WWW-Authenticate"));
        ObjectMapper mapper = new ObjectMapper();
        assertEquals(mapper.readTree("""
                {"code":"AUTH_MFA_REQUIRED","message":"A two-factor authentication code is required."}
                """), mapper.readTree(mapper.writeValueAsString(response.getEntity())));
    }

    @ParameterizedTest
    @ValueSource(ints = {401, 403})
    public void testUnrelatedWebError(int status) {
        Response response = createHandler(false).toResponse(new WebApplicationException(
                "Existing error", Response.status(status).header("X-Test", "preserved").build()));

        assertEquals(status, response.getStatus());
        assertEquals("preserved", response.getHeaderString("X-Test"));
        assertEquals("Existing error", response.getEntity());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void testPasswordPolicyError(boolean showStackTraces) throws Exception {
        PasswordPolicyException exception = assertThrows(PasswordPolicyException.class,
                () -> PasswordPolicy.validate("weak"));
        Response response = createHandler(showStackTraces).toResponse(exception);

        assertEquals(400, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        assertNull(response.getHeaderString("WWW-Authenticate"));
        ObjectMapper mapper = new ObjectMapper();
        assertEquals(mapper.readTree("""
                {"code":"INVALID_PASSWORD_FORMAT","message":"Password must be at least 8 characters and contain a digit"}
                """), mapper.readTree(mapper.writeValueAsString(response.getEntity())));
    }

    @Test
    public void testWrappedPasswordPolicyError() {
        Response response = createHandler(true).toResponse(
                new CompletionException(new ExecutionException(new PasswordPolicyException())));

        assertEquals(400, response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        assertEquals(new AuthErrorResponse("INVALID_PASSWORD_FORMAT", PasswordPolicy.MESSAGE), response.getEntity());
    }

    @Test
    public void testUnrelatedErrorWithPasswordPolicyMessage() {
        Response response = createHandler(false).toResponse(new IllegalArgumentException(PasswordPolicy.MESSAGE));

        assertEquals(400, response.getStatus());
        assertEquals(PasswordPolicy.MESSAGE, response.getEntity());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    public void testUnrelatedWrappedError(boolean showStackTraces) {
        Response response = createHandler(showStackTraces).toResponse(
                new CompletionException(new ExecutionException(new IllegalArgumentException("Existing error"))));

        assertEquals(400, response.getStatus());
        if (showStackTraces) {
            assertTrue(((String) response.getEntity()).startsWith("java.lang.IllegalArgumentException: Existing error"));
            assertTrue(((String) response.getEntity()).contains("at org.traccar.api.ResourceErrorHandlerTest"));
        } else {
            assertEquals("Existing error", response.getEntity());
        }
    }

}
