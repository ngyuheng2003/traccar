package org.traccar.helper;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class PasswordPolicyTest {

    @Test
    public void testValidPasswords() {
        assertTrue(PasswordPolicy.isValid("traccar1"));
        assertTrue(PasswordPolicy.isValid("12345678"));
        assertTrue(PasswordPolicy.isValid("secure password 2026"));
    }

    @Test
    public void testTooShort() {
        assertFalse(PasswordPolicy.isValid("1"));
        assertFalse(PasswordPolicy.isValid("abc1234"));
    }

    @Test
    public void testNoDigit() {
        assertFalse(PasswordPolicy.isValid("password"));
        assertFalse(PasswordPolicy.isValid("longpasswordwithoutdigits"));
    }

    @Test
    public void testEmptyOrNull() {
        assertFalse(PasswordPolicy.isValid(""));
        assertFalse(PasswordPolicy.isValid(null));
    }

    @Test
    public void testValidateThrowsWithMessage() {
        var exception = assertThrows(IllegalArgumentException.class, () -> PasswordPolicy.validate("weak"));
        assertEquals(PasswordPolicy.MESSAGE, exception.getMessage());
    }

    @Test
    public void testValidateAcceptsStrongPassword() {
        PasswordPolicy.validate("traccar123");
    }

}
