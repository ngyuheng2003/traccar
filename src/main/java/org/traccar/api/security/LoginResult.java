package org.traccar.api.security;

import org.traccar.model.User;

import java.util.Date;

public class LoginResult {

    private final User user;
    private final Date expiration;
    private final Long tokenId;
    private final Date loginTime;

    public LoginResult(User user, Date loginTime) {
        this(user, null, null, loginTime);
    }

    /**
     * @param loginTime time of the original credential check (password, LDAP or OpenID login). Tokens and
     *                  sessions derived from this login keep this time, so they cannot outlive a password change.
     *                  Null for credentials issued before login times were recorded.
     */
    public LoginResult(User user, Date expiration, Long tokenId, Date loginTime) {
        this.user = user;
        this.expiration = expiration;
        this.tokenId = tokenId;
        this.loginTime = loginTime;
    }

    public User getUser() {
        return user;
    }

    public Date getExpiration() {
        return expiration;
    }

    public Long getTokenId() {
        return tokenId;
    }

    public Date getLoginTime() {
        return loginTime;
    }

}
