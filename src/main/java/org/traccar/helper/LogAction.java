/*
 * Copyright 2017 - 2025 Anton Tananaev (anton@traccar.org)
 * Copyright 2017 Andrey Kunitsyn (andrey@traccar.org)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.traccar.helper;

import com.google.common.net.InetAddresses;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.traccar.model.Action;
import org.traccar.model.BaseModel;
import org.traccar.model.Device;
import org.traccar.model.Group;
import org.traccar.storage.Storage;
import org.traccar.storage.StorageException;
import org.traccar.storage.query.Columns;
import org.traccar.storage.query.Request;

import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import java.beans.Introspector;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Date;
import java.util.List;

public final class LogAction {

    private static final Logger LOGGER = LoggerFactory.getLogger(LogAction.class);

    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter
            .ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    public enum LoginContext {
        UNSPECIFIED, FORM
    }

    private static final int MAX_ADDRESS_LENGTH = 48;

    private final Storage storage;
    private final LoginFailureMonitor failureMonitor;

    @Inject
    public LogAction(Storage storage, LoginFailureMonitor failureMonitor) {
        this.storage = storage;
        this.failureMonitor = failureMonitor;
    }

    private static final String ACTION_CREATE = "create";
    private static final String ACTION_EDIT = "edit";
    private static final String ACTION_REMOVE = "remove";

    private static final String ACTION_LINK = "link";
    private static final String ACTION_UNLINK = "unlink";

    private static final String ACTION_LOGIN = "login";
    private static final String ACTION_LOGOUT = "logout";
    private static final String ACTION_DENIED = "denied";
    private static final String ACTION_RATE_LIMITED = "rateLimited";

    private static final String ACTION_ACCUMULATORS = "accumulators";
    private static final String ACTION_COMMAND = "command";
    private static final String ACTION_REPORT = "report";

    public void create(HttpServletRequest request, long userId, BaseModel object) {
        logObjectAction(request, ACTION_CREATE, userId, object.getClass(), object.getId());
    }

    public void edit(HttpServletRequest request, long userId, BaseModel object) {
        logObjectAction(request, ACTION_EDIT, userId, object.getClass(), object.getId());
    }

    public void remove(HttpServletRequest request, long userId, Class<?> clazz, long objectId) {
        logObjectAction(request, ACTION_REMOVE, userId, clazz, objectId);
    }

    public void link(
            HttpServletRequest request, long userId, Class<?> owner, long ownerId, Class<?> property, long propertyId) {
        logLinkAction(request, ACTION_LINK, userId, owner, ownerId, property, propertyId);
    }

    public void unlink(
            HttpServletRequest request, long userId, Class<?> owner, long ownerId, Class<?> property, long propertyId) {
        logLinkAction(request, ACTION_UNLINK, userId, owner, ownerId, property, propertyId);
    }

    public void login(HttpServletRequest request, long userId) {
        logLoginAction(request, ACTION_LOGIN, userId);
    }

    public void logout(HttpServletRequest request, long userId) {
        logLoginAction(request, ACTION_LOGOUT, userId);
    }

    public void token(HttpServletRequest request, long userId, long tokenId) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(ACTION_CREATE);
        action.setObjectType("token");
        action.setObjectId(tokenId);
        storeAction(action);
    }

    public void failedLogin(HttpServletRequest request) {
        failedLogin(request, LoginContext.UNSPECIFIED);
    }

    public void failedLogin(HttpServletRequest request, LoginContext context) {
        String address = auditAddress(WebHelper.retrieveRemoteAddress(request));
        boolean form = context == LoginContext.FORM;
        boolean warn = form && failureMonitor.recordFailure(address);

        Action action = new Action();
        action.setAddress(address);
        action.setActionType(ACTION_DENIED);
        if (form) {
            action.set("eventCategory", "authentication");
            action.set("authMethod", "form");
            action.set("outcome", "login_rejected");
        }
        storeAction(action);

        LOGGER.info("login failed from: {}", address != null ? address : "unknown");
        if (warn) {
            LOGGER.warn("Repeated login failures: eventCategory=authentication authMethod=form "
                    + "count={} windowSeconds={} address={}",
                    LoginFailureMonitor.THRESHOLD, LoginFailureMonitor.WINDOW_SECONDS, address);
        }
    }

    private static String auditAddress(String address) {
        // The resolver can return a raw proxy header. Accept only bounded IP literals, without scope IDs.
        if (address == null || address.length() > MAX_ADDRESS_LENGTH || address.contains("%")) {
            return null;
        }
        String value = address.trim();
        if (!InetAddresses.isInetAddress(value)) {
            return null;
        }
        return InetAddresses.toAddrString(InetAddresses.forString(value));
    }

    public void rateLimited(HttpServletRequest request, String path) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setActionType(ACTION_RATE_LIMITED);
        action.set("path", path);
        storeAction(action);

        LOGGER.warn(
                "rate limit exceeded from: {} on /{}",
                action.getAddress() == null || action.getAddress().isEmpty() ? "unknown" : action.getAddress(), path);
    }

    public void resetAccumulators(HttpServletRequest request, long userId, long deviceId) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(ACTION_ACCUMULATORS);
        action.setObjectType(Introspector.decapitalize(Device.class.getSimpleName()));
        action.setObjectId(deviceId);
        storeAction(action);
    }

    public void command(HttpServletRequest request, long userId, long groupId, long deviceId, String type) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(ACTION_COMMAND);
        if (groupId > 0) {
            action.setObjectType(Introspector.decapitalize(Group.class.getSimpleName()));
            action.setObjectId(groupId);
        } else {
            action.setObjectType(Introspector.decapitalize(Device.class.getSimpleName()));
            action.setObjectId(deviceId);
        }
        storeAction(action);
    }

    public void report(
            HttpServletRequest request, long userId, boolean scheduled, String report,
            Date from, Date to, List<Long> deviceIds, List<Long> groupIds) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(ACTION_REPORT);
        action.set("scheduled", scheduled ? true : null);
        action.set("type", report);
        action.set("from", DATE_FORMAT.format(from.toInstant()));
        action.set("to", DATE_FORMAT.format(to.toInstant()));
        action.set("devices", deviceIds.toString());
        action.set("groups", groupIds.toString());
        storeAction(action);
    }

    private void logObjectAction(
            HttpServletRequest request, String actionType, long userId, Class<?> clazz, long objectId) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(actionType);
        action.setObjectType(Introspector.decapitalize(clazz.getSimpleName()));
        action.setObjectId(objectId);
        storeAction(action);
    }

    private void logLinkAction(
            HttpServletRequest request, String actionType,
            long userId, Class<?> owner, long ownerId, Class<?> property, long propertyId) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(actionType);
        action.setObjectType(Introspector.decapitalize(property.getSimpleName()));
        action.setObjectId(propertyId);
        action.set("ownerType", Introspector.decapitalize(owner.getSimpleName()));
        action.set("ownerId", ownerId);
        storeAction(action);
    }

    private void logLoginAction(
            HttpServletRequest request, String actionType, long userId) {
        Action action = new Action();
        action.setAddress(WebHelper.retrieveRemoteAddress(request));
        action.setUserId(userId);
        action.setActionType(actionType);
        storeAction(action);
    }

    private void storeAction(Action action) {
        try {
            storage.addObject(action, new Request(new Columns.Exclude("id")));
        } catch (StorageException e) {
            LOGGER.warn("Failed to store action {}", action.getActionType());
        }
    }

}
