package org.traccar.helper.model;

import org.junit.jupiter.api.Test;
import org.traccar.model.User;

import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class UserUtilTest {

    @Test
    public void testMarkPasswordChangedTruncatesToSeconds() {
        User user = new User();
        long before = System.currentTimeMillis();
        UserUtil.markPasswordChanged(user);
        long after = System.currentTimeMillis();

        assertNotNull(user.getPasswordChanged());
        long changed = user.getPasswordChanged().getTime();
        assertEquals(0, changed % 1000);
        assertTrue(changed > before - 1000);
        assertTrue(changed <= after);
    }

    @Test
    public void testNotInvalidatedWithoutPasswordChange() {
        User user = new User();
        assertFalse(UserUtil.isInvalidatedByPasswordChange(user, new Date()));
        assertFalse(UserUtil.isInvalidatedByPasswordChange(user, null));
    }

    @Test
    public void testInvalidatedWhenIssuedBeforeChange() {
        User user = new User();
        user.setPasswordChanged(new Date(10_000));
        assertTrue(UserUtil.isInvalidatedByPasswordChange(user, new Date(9_999)));
    }

    @Test
    public void testNotInvalidatedWhenIssuedAtOrAfterChange() {
        User user = new User();
        user.setPasswordChanged(new Date(10_000));
        assertFalse(UserUtil.isInvalidatedByPasswordChange(user, new Date(10_000)));
        assertFalse(UserUtil.isInvalidatedByPasswordChange(user, new Date(10_001)));
    }

    @Test
    public void testLegacyIssueTimeInvalidatedAfterChange() {
        User user = new User();
        user.setPasswordChanged(new Date(10_000));
        assertTrue(UserUtil.isInvalidatedByPasswordChange(user, null));
    }

}
