package org.traccar.api;

import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;

public final class AuthErrorException extends WebApplicationException {

    private final AuthErrorResponse error;

    private AuthErrorException(AuthErrorResponse error, Response response) {
        super(error.message(), response);
        this.error = error;
    }

    public static AuthErrorException invalidCredentials() {
        return new AuthErrorException(
                new AuthErrorResponse("AUTH_INVALID_CREDENTIALS", "Invalid email or password."),
                Response.status(Response.Status.UNAUTHORIZED).build());
    }

    public static AuthErrorException mfaRequired() {
        return new AuthErrorException(
                new AuthErrorResponse("AUTH_MFA_REQUIRED", "A two-factor authentication code is required."),
                Response.status(Response.Status.UNAUTHORIZED).header("WWW-Authenticate", "TOTP").build());
    }

    public AuthErrorResponse getError() {
        return error;
    }

}
