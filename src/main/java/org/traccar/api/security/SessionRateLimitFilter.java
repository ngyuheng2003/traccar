/*
 * Copyright 2026 Anton Tananaev (anton@traccar.org)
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
package org.traccar.api.security;

import org.traccar.helper.LogAction;
import org.traccar.helper.WebHelper;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.Map;

@Priority(Priorities.AUTHENTICATION - 1)
public class SessionRateLimitFilter implements ContainerRequestFilter {

    private final SessionRateLimiter rateLimiter;
    private final LogAction actionLogger;

    @Context
    private HttpServletRequest request;

    @Inject
    public SessionRateLimitFilter(SessionRateLimiter rateLimiter, LogAction actionLogger) {
        this.rateLimiter = rateLimiter;
        this.actionLogger = actionLogger;
    }

    SessionRateLimitFilter(
            SessionRateLimiter rateLimiter, LogAction actionLogger, HttpServletRequest request) {
        this.rateLimiter = rateLimiter;
        this.actionLogger = actionLogger;
        this.request = request;
    }

    @Override
    public void filter(ContainerRequestContext requestContext) {
        String path = requestContext.getUriInfo().getPath();
        if (path.startsWith("/")) {
            path = path.substring(1);
        }
        if (!"session".equals(path) && !"session/token".equals(path)) {
            return;
        }

        String clientIp = WebHelper.retrieveRemoteAddress(request);
        long retryAfterSeconds = rateLimiter.tryAcquire(clientIp);
        if (retryAfterSeconds > 0) {
            if (actionLogger != null) {
                actionLogger.rateLimited(request, path);
            }
            requestContext.abortWith(Response.status(Response.Status.TOO_MANY_REQUESTS)
                    .header("Retry-After", retryAfterSeconds)
                    .type(MediaType.APPLICATION_JSON_TYPE)
                    .entity(Map.of(
                            "message", "Too many requests",
                            "retryAfter", retryAfterSeconds))
                    .build());
        }
    }

}
