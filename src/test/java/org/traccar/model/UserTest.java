package org.traccar.model;

import org.junit.jupiter.api.Test;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertFalse;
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

}
