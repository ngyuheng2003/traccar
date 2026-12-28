package org.traccar.model;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class UserTest {

    private static User createUser() {
        User user = new User();
        user.setId(1);
        user.setName("user");
        user.setEmail("user@example.com");
        return user;
    }

    @Test
    public void testCompareIgnoresPasswordChanged() {
        User stored = createUser();
        stored.setPasswordChanged(new Date());
        User submitted = createUser();

        assertTrue(stored.compare(submitted));
    }

    @Test
    public void testCompareDetectsOtherChanges() {
        User stored = createUser();
        stored.setPasswordChanged(new Date());
        User submitted = createUser();
        submitted.setName("changed");

        assertFalse(stored.compare(submitted));
    }

    @Test
    public void testPlainPasswordKept() {
        User user = new User();
        user.setPassword("traccar123");
        assertEquals("traccar123", user.getPlainPassword());
        assertTrue(user.isPasswordValid("traccar123"));
        assertNull(user.getPassword());
    }

    @Test
    public void testNoPasswordSet() {
        User user = new User();
        user.setPassword("");
        assertNull(user.getPlainPassword());
        assertNull(user.getHashedPassword());
    }

    @Test
    public void testPlainPasswordNotInJson() throws Exception {
        User user = new User();
        user.setPassword("traccar123");
        String json = new ObjectMapper().writeValueAsString(user);
        assertFalse(json.contains("traccar123"));
        assertFalse(json.contains("plainPassword"));
    }

}
