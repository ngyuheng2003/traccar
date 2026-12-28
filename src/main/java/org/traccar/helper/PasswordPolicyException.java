package org.traccar.helper;

public final class PasswordPolicyException extends IllegalArgumentException {

    public PasswordPolicyException() {
        super(PasswordPolicy.MESSAGE);
    }

}
