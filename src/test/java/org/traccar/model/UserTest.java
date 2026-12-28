package org.traccar.model;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class UserTest {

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
