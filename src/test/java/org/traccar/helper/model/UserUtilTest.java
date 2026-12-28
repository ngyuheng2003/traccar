package org.traccar.helper.model;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.traccar.model.User;
import org.traccar.storage.Storage;
import org.traccar.storage.query.Request;

import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;

public class UserUtilTest {

    @Test
    public void testMarkPasswordChangedRoundsUpToNextSecond() {
        User user = new User();
        long before = System.currentTimeMillis();
        UserUtil.markPasswordChanged(user);
        long after = System.currentTimeMillis();

        assertNotNull(user.getPasswordChanged());
        long changed = user.getPasswordChanged().getTime();
        assertEquals(0, changed % 1000);
        assertTrue(changed > before);
        assertTrue(changed <= after + 1000);
    }

    @Test
    public void testSavePasswordStoresHashBeforeChangeTime() throws Exception {
        Storage storage = mock(Storage.class);
        User user = new User();
        user.setId(1);
        user.setPassword("new-password1");

        UserUtil.savePassword(storage, user);

        ArgumentCaptor<Request> captor = ArgumentCaptor.forClass(Request.class);
        InOrder order = inOrder(storage);
        order.verify(storage, times(2)).updateObject(eq(user), captor.capture());
        assertEquals(List.of("hashedPassword", "salt"),
                captor.getAllValues().get(0).getColumns().getColumns(User.class, "get"));
        assertEquals(List.of("passwordChanged"),
                captor.getAllValues().get(1).getColumns().getColumns(User.class, "get"));
        assertNotNull(user.getPasswordChanged());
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
