package org.traccar.api;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.traccar.api.security.PermissionsService;
import org.traccar.api.security.UserPrincipal;
import org.traccar.broadcast.BroadcastService;
import org.traccar.config.Config;
import org.traccar.config.Keys;
import org.traccar.helper.LogAction;
import org.traccar.model.User;
import org.traccar.session.cache.CacheManager;
import org.traccar.storage.Storage;
import org.traccar.storage.query.Request;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.ws.rs.core.SecurityContext;
import java.lang.reflect.Field;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class BaseObjectResourceTest {

    private static final long CALLER_ID = 1;

    private Storage storage;
    private HttpSession session;

    @BeforeEach
    public void setUp() {
        storage = mock(Storage.class);
        session = mock(HttpSession.class);
    }

    private static void setField(Class<?> clazz, Object target, String name, Object value) throws Exception {
        Field field = clazz.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static User createUser(long id) {
        User user = new User();
        user.setId(id);
        user.setName("user" + id);
        user.setEmail("user" + id + "@example.com");
        return user;
    }

    private BaseObjectResource<User> createResource(long targetId, boolean invalidateOnPasswordChange)
            throws Exception {
        BaseObjectResource<User> resource = new BaseObjectResource<>(User.class) { };

        when(storage.getObject(eq(User.class), any())).thenReturn(createUser(targetId));

        PermissionsService permissionsService = mock(PermissionsService.class);
        when(permissionsService.getUser(CALLER_ID)).thenReturn(createUser(CALLER_ID));

        SecurityContext securityContext = mock(SecurityContext.class);
        when(securityContext.getUserPrincipal()).thenReturn(new UserPrincipal(CALLER_ID, null, null));

        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getSession(false)).thenReturn(session);

        Config config = new Config();
        config.setString(Keys.WEB_INVALIDATE_TOKENS_ON_PASSWORD_CHANGE, String.valueOf(invalidateOnPasswordChange));

        setField(BaseResource.class, resource, "securityContext", securityContext);
        setField(BaseResource.class, resource, "storage", storage);
        setField(BaseResource.class, resource, "permissionsService", permissionsService);
        setField(BaseObjectResource.class, resource, "cacheManager", mock(CacheManager.class));
        setField(BaseObjectResource.class, resource, "broadcastService", mock(BroadcastService.class));
        setField(BaseObjectResource.class, resource, "actionLogger", mock(LogAction.class));
        setField(BaseObjectResource.class, resource, "config", config);
        setField(BaseObjectResource.class, resource, "request", request);
        return resource;
    }

    private List<List<String>> updatedColumns(int expectedUpdates) throws Exception {
        ArgumentCaptor<Request> captor = ArgumentCaptor.forClass(Request.class);
        verify(storage, times(expectedUpdates)).updateObject(any(), captor.capture());
        return captor.getAllValues().stream()
                .map(request -> request.getColumns().getColumns(User.class, "get"))
                .toList();
    }

    @Test
    public void testEditWithoutPasswordDoesNotInvalidate() throws Exception {
        BaseObjectResource<User> resource = createResource(CALLER_ID, true);
        User entity = createUser(CALLER_ID);
        entity.setName("renamed");

        resource.update(entity);

        assertNull(entity.getPasswordChanged());
        List<List<String>> columns = updatedColumns(1);
        assertFalse(columns.get(0).contains("passwordChanged"));
        verify(session, never()).invalidate();
    }

    @Test
    public void testOwnPasswordChangeRecordsTimeAndEndsSession() throws Exception {
        BaseObjectResource<User> resource = createResource(CALLER_ID, true);
        User entity = createUser(CALLER_ID);
        entity.setPassword("new-password1");

        resource.update(entity);

        assertNotNull(entity.getPasswordChanged());
        List<List<String>> columns = updatedColumns(2);
        assertEquals(List.of("hashedPassword", "salt", "passwordChanged"), columns.get(1));
        verify(session).invalidate();
    }

    @Test
    public void testAdminChangingOtherPasswordKeepsAdminSession() throws Exception {
        BaseObjectResource<User> resource = createResource(2, true);
        User entity = createUser(2);
        entity.setPassword("new-password1");

        resource.update(entity);

        assertNotNull(entity.getPasswordChanged());
        assertTrue(updatedColumns(2).get(1).contains("passwordChanged"));
        verify(session, never()).invalidate();
    }

    @Test
    public void testPasswordChangeWithFeatureDisabledKeepsSession() throws Exception {
        BaseObjectResource<User> resource = createResource(CALLER_ID, false);
        User entity = createUser(CALLER_ID);
        entity.setPassword("new-password1");

        resource.update(entity);

        assertNotNull(entity.getPasswordChanged());
        verify(session, never()).invalidate();
    }

}
